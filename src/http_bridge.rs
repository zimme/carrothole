//! Bounded HTTP/1 forwarding for one admitted reliable stream.
//!
//! Route lookup and lease revalidation belong to the caller. This bridge accepts one
//! immutable exact-host route and an origin connector supplied by that caller; request
//! data cannot select an origin. Origin TLS, when used, must be established by the
//! connector with normal certificate and hostname verification.

mod websocket;
use crate::quic::CancelToken;
use crate::stream::ReliableStream;
use crate::transport::CloseReason;
use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_LENGTH, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::error::Error;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until, timeout};
pub(crate) use websocket::UpgradeSlot;

const MAX_METHOD_BYTES: usize = 20;
const MAX_PATH_BYTES: usize = 8 * 1024;
const MAX_HEADER_COUNT: usize = 100;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

type BoxError = Box<dyn Error + Send + Sync>;
pub(crate) type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;

#[derive(Clone)]
pub(crate) struct RequestBytesIn(pub(crate) std::sync::Arc<std::sync::atomic::AtomicU64>);

struct CountedIncoming {
    inner: Incoming,
    counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Body for CountedIncoming {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(ref frame))) = result
            && let Some(data) = frame.data_ref()
        {
            self.counter
                .fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A validated public hostname and the fixed origin endpoint for its route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpRoute {
    public_host: String,
    websocket: bool,
    forward_client_ip: bool,
    origin: Origin,
}

impl HttpRoute {
    /// Validate DNS names up front; this type never carries a viewer-selected target.
    pub fn new(
        public_host: &str,
        scheme: OriginScheme,
        origin_host: &str,
        port: u16,
    ) -> Result<Self, HttpError> {
        let public_host = canonical_dns_name(public_host)?;
        let origin_host = canonical_origin_host(origin_host)?;
        if port == 0 {
            return Err(HttpError::InvalidRoute);
        }
        Ok(Self {
            public_host,
            websocket: false,
            forward_client_ip: false,
            origin: Origin {
                scheme,
                host: origin_host,
                port,
            },
        })
    }

    pub fn with_websocket(mut self, enabled: bool) -> Self {
        self.websocket = enabled;
        self
    }

    pub fn with_forward_client_ip(mut self, enabled: bool) -> Self {
        self.forward_client_ip = enabled;
        self
    }

    pub fn public_host(&self) -> &str {
        &self.public_host
    }
}

/// Transport that the caller must establish with verified TLS for `Https`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginScheme {
    Http,
    Https,
}

/// An origin endpoint derived only from a route, never from request data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Origin {
    scheme: OriginScheme,
    host: String,
    port: u16,
}

impl Origin {
    pub fn scheme(&self) -> OriginScheme {
        self.scheme
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Limits applied to both stream directions. Body bytes are capped while streaming;
/// headers and request targets are rejected before connecting to the origin.
#[derive(Clone, Copy, Debug)]
pub struct HttpLimits {
    pub body_bytes: u64,
    pub idle_timeout: Duration,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            body_bytes: MAX_BODY_BYTES,
            idle_timeout: Duration::from_secs(300),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpError {
    InvalidRoute,
    InvalidHost,
    HostMismatch,
    InvalidRequest,
    ForbiddenMethod,
    RequestTooLarge,
    InvalidHeaders,
    Cancelled(CloseReason),
    ServiceBusy,
    OriginUnavailable,
    Protocol,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidRoute => "invalid HTTP route",
            Self::InvalidHost => "invalid HTTP host",
            Self::HostMismatch => "HTTP host does not match route",
            Self::InvalidRequest => "invalid HTTP request",
            Self::ForbiddenMethod => "HTTP method is not allowed",
            Self::RequestTooLarge => "HTTP request exceeds limits",
            Self::InvalidHeaders => "HTTP headers are invalid or exceed limits",
            Self::Cancelled(_) => "HTTP forwarding cancelled",
            Self::ServiceBusy => "HTTP route capacity saturated",
            Self::OriginUnavailable => "HTTP origin unavailable",
            Self::Protocol => "HTTP forwarding protocol error",
        })
    }
}
impl Error for HttpError {}

/// Serve one HTTP/1 request on an admitted stream and forward it to its fixed origin.
/// The generic connector owns address policy and TLS verification. The stream and origin
/// use bounded idle timeouts; the body ceiling is enforced without buffering.
pub async fn bridge_http1<S, C, CFut, O>(
    stream: S,
    route: HttpRoute,
    connect: C,
    limits: HttpLimits,
    mut cancel: CancelToken,
) -> Result<(), HttpError>
where
    S: ReliableStream,
    C: Fn(Origin) -> CFut + Clone + Send + Sync + 'static,
    CFut: Future<Output = io::Result<O>> + Send + 'static,
    O: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    if limits.body_bytes == 0 || limits.body_bytes > MAX_BODY_BYTES || limits.idle_timeout.is_zero()
    {
        return Err(HttpError::InvalidRoute);
    }
    let connect_for_request = connect.clone();
    let request_cancel = cancel.clone();
    let upgrade = UpgradeSlot::default();
    let slot = upgrade.clone();
    let service = service_fn(move |mut request: Request<Incoming>| {
        request.extensions_mut().insert(slot.clone());
        let connector = connect_for_request.clone();
        let route = route.clone();
        let mut cancel = request_cancel.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                forward_request(request, route, connector, limits, &mut cancel).await,
            )
        }
    });
    let io = IdleTimeout::new(stream, limits.idle_timeout);
    let connection = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades();
    tokio::select! {
        biased;
        reason = cancel.cancelled() => Err(HttpError::Cancelled(reason)),
        result = connection => { result.map_err(|_| HttpError::Protocol)?; upgrade.finish().await; Ok(()) },
    }
}

pub(crate) async fn forward_request<C, CFut, O>(
    request: Request<Incoming>,
    route: HttpRoute,
    connect: C,
    limits: HttpLimits,
    cancel: &mut CancelToken,
) -> Response<ProxyBody>
where
    C: Fn(Origin) -> CFut,
    CFut: Future<Output = io::Result<O>>,
    O: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    match forward_request_inner(request, route, connect, limits, cancel).await {
        Ok(response) => response,
        Err(HttpError::HostMismatch) => empty_response(StatusCode::MISDIRECTED_REQUEST),
        Err(HttpError::InvalidHost) => empty_response(StatusCode::BAD_REQUEST),
        Err(HttpError::ForbiddenMethod) => empty_response(StatusCode::METHOD_NOT_ALLOWED),
        Err(HttpError::RequestTooLarge) => empty_response(StatusCode::PAYLOAD_TOO_LARGE),
        Err(HttpError::InvalidHeaders | HttpError::InvalidRequest | HttpError::InvalidRoute) => {
            empty_response(StatusCode::BAD_REQUEST)
        }
        Err(HttpError::Cancelled(_)) => empty_response(StatusCode::BAD_GATEWAY),
        Err(HttpError::ServiceBusy) => service_unavailable_response(),
        Err(HttpError::OriginUnavailable | HttpError::Protocol) => {
            empty_response(StatusCode::BAD_GATEWAY)
        }
    }
}

async fn forward_request_inner<C, CFut, O>(
    mut request: Request<Incoming>,
    route: HttpRoute,
    connect: C,
    limits: HttpLimits,
    cancel: &mut CancelToken,
) -> Result<Response<ProxyBody>, HttpError>
where
    C: Fn(Origin) -> CFut,
    CFut: Future<Output = io::Result<O>>,
    O: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    validate_request(&request, &route, limits.body_bytes)?;
    let upgrade = websocket::Handshake::parse(&mut request)?;
    sanitize_request_headers(
        request.headers_mut(),
        &route.public_host,
        &route.origin,
        route.forward_client_ip,
    )?;
    if upgrade.is_some() {
        websocket::restore(request.headers_mut());
    }
    validate_headers(request.headers())?;
    let is_head = request.method() == Method::HEAD;
    // Preserve the validated origin-form target. The low-level HTTP/1 sender
    // writes the URI verbatim and the next hop rejects absolute-form requests.
    let bytes_in_counter = request
        .extensions()
        .get::<RequestBytesIn>()
        .map(|ext| ext.0.clone());
    let (parts, incoming) = request.into_parts();
    let limit = usize::try_from(limits.body_bytes).map_err(|_| HttpError::RequestTooLarge)?;
    let body = if let Some(counter) = bytes_in_counter {
        Limited::new(
            CountedIncoming {
                inner: incoming,
                counter,
            },
            limit,
        )
        .boxed_unsync()
    } else {
        Limited::new(incoming, limit).boxed_unsync()
    };
    let outgoing = Request::from_parts(parts, body);
    let origin_io = tokio::select! {
        biased;
        reason = cancel.cancelled() => return Err(HttpError::Cancelled(reason)),
        result = timeout(limits.idle_timeout.min(CONNECT_TIMEOUT), connect(route.origin.clone())) => {
            result.map_err(|_| HttpError::OriginUnavailable)?.map_err(|err| {
                if err.kind() == io::ErrorKind::WouldBlock {
                    HttpError::ServiceBusy
                } else {
                    HttpError::OriginUnavailable
                }
            })?
        },
    };
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(
        IdleTimeout::new(origin_io, limits.idle_timeout),
    ))
    .await
    .map_err(|_| HttpError::OriginUnavailable)?;
    let mut stop = cancel.clone();
    let task = ConnectionTask(Some(tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = stop.cancelled() => {},
            _ = connection.with_upgrades() => {},
        }
    })));
    let response = tokio::select! {
        biased;
        reason = cancel.cancelled() => return Err(HttpError::Cancelled(reason)),
        result = sender.send_request(outgoing) => result.map_err(|_| HttpError::OriginUnavailable)?,
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return upgrade.ok_or(HttpError::Protocol)?.accept(
            response,
            task,
            cancel.clone(),
            limits.idle_timeout,
        );
    }
    let (mut parts, body) = response.into_parts();
    if validate_headers(&parts.headers).is_err()
        || parts.headers.get_all(CONTENT_LENGTH).iter().count() > 1
        || sanitize_response_headers(&mut parts.headers).is_err()
        || validate_headers(&parts.headers).is_err()
    {
        return Err(HttpError::InvalidHeaders);
    }
    if !is_head
        && parts.status != StatusCode::NOT_MODIFIED
        && parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > limits.body_bytes)
    {
        return Err(HttpError::Protocol);
    }
    parts.headers.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    let no_body = is_head
        || parts.status == StatusCode::NO_CONTENT
        || parts.status == StatusCode::RESET_CONTENT
        || parts.status == StatusCode::NOT_MODIFIED
        || parts.status.is_informational();
    let body = if no_body {
        task.abort();
        Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed_unsync()
    } else {
        let body = Limited::new(
            body,
            usize::try_from(limits.body_bytes).map_err(|_| HttpError::RequestTooLarge)?,
        )
        .boxed_unsync();
        ManagedBody {
            body,
            connection: Some(task),
        }
        .boxed_unsync()
    };
    Ok(Response::from_parts(parts, body))
}

fn validate_request<B>(
    request: &Request<B>,
    route: &HttpRoute,
    body_limit: u64,
) -> Result<(), HttpError> {
    let method = request.method().as_str();
    if method.len() > MAX_METHOD_BYTES
        || !method.bytes().all(|b| {
            b.is_ascii_uppercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
    {
        return Err(HttpError::InvalidRequest);
    }
    if method == "CONNECT" || method == "TRACE" {
        return Err(HttpError::ForbiddenMethod);
    }
    let path = request
        .uri()
        .path_and_query()
        .ok_or(HttpError::InvalidRequest)?;
    if request.uri().authority().is_some()
        || request.uri().scheme().is_some()
        || path.as_str().len() > MAX_PATH_BYTES
        || !path.as_str().starts_with('/')
    {
        return Err(HttpError::InvalidRequest);
    }
    let hosts = request.headers().get_all(HOST);
    if hosts.iter().count() != 1 {
        return Err(HttpError::InvalidHost);
    }
    let raw = hosts
        .iter()
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(HttpError::InvalidHost)?;
    let host = exact_public_host(raw)?;
    if !host.eq_ignore_ascii_case(&route.public_host) {
        return Err(HttpError::HostMismatch);
    }
    validate_headers(request.headers())?;
    if (request.method() == Method::GET || request.method() == Method::HEAD)
        && (request.headers().contains_key(TRANSFER_ENCODING)
            || request
                .headers()
                .get(CONTENT_LENGTH)
                .is_some_and(|v| v != "0"))
    {
        return Err(HttpError::InvalidRequest);
    }
    if request.headers().get_all(CONTENT_LENGTH).iter().count() > 1 {
        return Err(HttpError::InvalidHeaders);
    }
    if let Some(value) = request.headers().get(CONTENT_LENGTH) {
        let length: u64 = value
            .to_str()
            .map_err(|_| HttpError::InvalidHeaders)?
            .parse()
            .map_err(|_| HttpError::InvalidHeaders)?;
        if length > body_limit {
            return Err(HttpError::RequestTooLarge);
        }
    }
    if request.headers().contains_key(UPGRADE) && !route.websocket {
        return Err(HttpError::ForbiddenMethod);
    }
    Ok(())
}

pub(crate) fn exact_public_host(authority: &str) -> Result<&str, HttpError> {
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || authority.bytes().filter(|byte| *byte == b':').count() > 1
    {
        return Err(HttpError::InvalidHost);
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(HttpError::InvalidHost);
        }
        let port_number: u16 = port.parse().map_err(|_| HttpError::InvalidHost)?;
        if port_number != 443 || port != "443" {
            return Err(HttpError::HostMismatch);
        }
        Ok(host)
    } else {
        Ok(authority)
    }
}

fn canonical_dns_name(value: &str) -> Result<String, HttpError> {
    if value.is_empty() || value.len() > 253 || !value.is_ascii() {
        return Err(HttpError::InvalidRoute);
    }
    let value = value.strip_suffix('.').unwrap_or(value);
    let name = value.to_ascii_lowercase();
    if name.is_empty()
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err(HttpError::InvalidRoute);
    }
    Ok(name)
}

fn canonical_origin_host(value: &str) -> Result<String, HttpError> {
    match value.parse::<IpAddr>() {
        Ok(ip) => Ok(ip.to_string()),
        Err(_) => canonical_dns_name(value),
    }
}

fn validate_headers(headers: &HeaderMap) -> Result<(), HttpError> {
    if headers.len() > MAX_HEADER_COUNT {
        return Err(HttpError::InvalidHeaders);
    }
    let bytes = headers
        .iter()
        .try_fold(0usize, |total, (name, value)| {
            total.checked_add(name.as_str().len() + value.as_bytes().len() + 4)
        })
        .ok_or(HttpError::InvalidHeaders)?;
    if bytes > MAX_HEADER_BYTES {
        return Err(HttpError::InvalidHeaders);
    }
    Ok(())
}

fn trusted_single_client_ip(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all("x-forwarded-for").iter();
    let only = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = only.to_str().ok()?.trim();
    if text.is_empty() || text.contains(',') || text.chars().any(char::is_whitespace) {
        return None;
    }
    let addr: std::net::IpAddr = text.parse().ok()?;
    Some(addr.to_string())
}

fn sanitize_request_headers(
    headers: &mut HeaderMap,
    public_host: &str,
    origin: &Origin,
    forward_client_ip: bool,
) -> Result<(), HttpError> {
    let client_ip = forward_client_ip
        .then(|| trusted_single_client_ip(headers))
        .flatten();
    let connection_fields = connection_nominees(headers)?;
    for name in connection_fields {
        headers.remove(name);
    }
    for name in [
        CONNECTION,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
    headers.remove(HOST);
    let remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_internal_or_forwarding(name))
        .cloned()
        .collect();
    for name in remove {
        headers.remove(name);
    }
    let host = match origin.scheme {
        OriginScheme::Http => public_host.to_owned(),
        OriginScheme::Https => {
            if origin.host.contains(':') {
                format!("[{}]:{}", origin.host, origin.port)
            } else if origin.port == 443 {
                origin.host.clone()
            } else {
                format!("{}:{}", origin.host, origin.port)
            }
        }
    };
    headers.insert(
        HOST,
        HeaderValue::from_str(&host).map_err(|_| HttpError::InvalidHeaders)?,
    );
    headers.insert(
        HeaderName::from_static("x-forwarded-host"),
        HeaderValue::from_str(public_host).map_err(|_| HttpError::InvalidHeaders)?,
    );
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    if let Some(ip) = client_ip {
        let value = HeaderValue::from_str(&ip).map_err(|_| HttpError::InvalidHeaders)?;
        headers.insert(HeaderName::from_static("x-forwarded-for"), value.clone());
        headers.insert(HeaderName::from_static("x-real-ip"), value);
    }
    Ok(())
}

fn sanitize_response_headers(headers: &mut HeaderMap) -> Result<(), HttpError> {
    let connection_fields = connection_nominees(headers)?;
    for name in connection_fields {
        headers.remove(name);
    }
    for name in [
        CONNECTION,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
    let remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_internal_or_forwarding(name))
        .cloned()
        .collect();
    for name in remove {
        headers.remove(name);
    }
    Ok(())
}

fn connection_nominees(headers: &HeaderMap) -> Result<Vec<HeaderName>, HttpError> {
    let mut names = Vec::new();
    for value in headers.get_all(CONNECTION) {
        let text = value.to_str().map_err(|_| HttpError::InvalidHeaders)?;
        for token in text.split(',') {
            let token = token.trim();
            if token.is_empty() {
                return Err(HttpError::InvalidHeaders);
            }
            names.push(
                HeaderName::from_bytes(token.as_bytes()).map_err(|_| HttpError::InvalidHeaders)?,
            );
        }
    }
    Ok(names)
}

fn is_internal_or_forwarding(name: &HeaderName) -> bool {
    let name = name.as_str();
    name.starts_with("x-carrothole-")
        || name.starts_with("x-forwarded-")
        || matches!(
            name,
            "forwarded"
                | "x-real-ip"
                | "true-client-ip"
                | "cf-connecting-ip"
                | "x-client-ip"
                | "x-originating-ip"
                | "via"
        )
}

pub(crate) fn empty_response(status: StatusCode) -> Response<ProxyBody> {
    let mut response = Response::new(
        Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

pub(crate) fn service_unavailable_response() -> Response<ProxyBody> {
    let mut response = empty_response(StatusCode::SERVICE_UNAVAILABLE);
    response
        .headers_mut()
        .insert(http::header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

struct ManagedBody<B> {
    body: B,
    connection: Option<ConnectionTask>,
}
impl<B: Body + Unpin> Body for ManagedBody<B> {
    type Data = B::Data;
    type Error = B::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        let result = Pin::new(&mut this.body).poll_frame(cx);
        if matches!(result, Poll::Ready(None))
            && let Some(task) = this.connection.take()
        {
            task.abort();
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
impl<B> Drop for ManagedBody<B> {
    fn drop(&mut self) {
        self.connection.take();
    }
}

struct ConnectionTask(Option<tokio::task::JoinHandle<()>>);
impl ConnectionTask {
    fn abort(mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}
impl Drop for ConnectionTask {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

/// Reset an idle deadline on each successful read or write, so SSE can remain open while
/// events continue arriving without extending the deadline for a stalled connection.
struct IdleTimeout<S> {
    inner: Pin<Box<S>>,
    sleep: Pin<Box<Sleep>>,
    duration: Duration,
}
impl<S> IdleTimeout<S> {
    fn new(inner: S, duration: Duration) -> Self {
        Self {
            inner: Box::pin(inner),
            sleep: Box::pin(sleep_until(Instant::now() + duration)),
            duration,
        }
    }
    fn refresh(&mut self) {
        self.sleep.as_mut().reset(Instant::now() + self.duration);
    }
    fn timed_out(&mut self, cx: &mut Context<'_>) -> bool {
        self.sleep.as_mut().poll(cx).is_ready()
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for IdleTimeout<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.timed_out(cx) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "idle timeout")));
        }
        let before = buf.filled().len();
        match self.inner.as_mut().poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() > before => {
                self.refresh();
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTimeout<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.timed_out(cx) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "idle timeout")));
        }
        match self.inner.as_mut().poll_write(cx, bytes) {
            Poll::Ready(Ok(n)) if n > 0 => {
                self.refresh();
                Poll::Ready(Ok(n))
            }
            result => result,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.timed_out(cx) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "idle timeout")));
        }
        match self.inner.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.refresh();
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.timed_out(cx) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "idle timeout")));
        }
        match self.inner.as_mut().poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                self.refresh();
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_request_headers_strips_proxy_spoofing_and_via() {
        let mut headers = HeaderMap::new();
        for (name, val) in [
            ("host", "api.example.test"),
            ("true-client-ip", "203.0.113.10"),
            ("cf-connecting-ip", "203.0.113.11"),
            ("x-client-ip", "203.0.113.12"),
            ("x-originating-ip", "203.0.113.13"),
            ("via", "1.1 edge-proxy"),
            ("x-real-ip", "203.0.113.14"),
            ("forwarded", "for=203.0.113.15"),
            ("x-forwarded-for", "203.0.113.16"),
            ("x-carrothole-internal", "secret"),
            ("x-app-header", "keep-me"),
        ] {
            if let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(val),
            ) {
                headers.insert(n, v);
            }
        }
        let origin = Origin {
            scheme: OriginScheme::Http,
            host: "127.0.0.1".into(),
            port: 8080,
        };
        assert!(sanitize_request_headers(&mut headers, "api.example.test", &origin, false).is_ok());
        for stripped in [
            "true-client-ip",
            "cf-connecting-ip",
            "x-client-ip",
            "x-originating-ip",
            "via",
            "x-real-ip",
            "forwarded",
            "x-forwarded-for",
            "x-carrothole-internal",
        ] {
            assert!(
                !headers.contains_key(stripped),
                "header not stripped: {stripped}"
            );
        }
        assert_eq!(
            headers.get("x-app-header").and_then(|v| v.to_str().ok()),
            Some("keep-me")
        );
        assert_eq!(
            headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok()),
            Some("api.example.test")
        );
        assert_eq!(
            headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok()),
            Some("https")
        );
    }

    #[test]
    fn forward_client_ip_accepts_only_a_single_valid_x_forwarded_for_ip() {
        let origin = Origin {
            scheme: OriginScheme::Http,
            host: "127.0.0.1".into(),
            port: 8123,
        };
        for valid in ["203.0.113.42", "2001:0db8::1"] {
            let expected = valid.parse::<std::net::IpAddr>().unwrap().to_string();
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", HeaderValue::from_str(valid).unwrap());
            headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.9"));
            headers.insert("true-client-ip", HeaderValue::from_static("198.51.100.10"));
            headers.insert(
                "cf-connecting-ip",
                HeaderValue::from_static("198.51.100.11"),
            );
            headers.insert("forwarded", HeaderValue::from_static("for=198.51.100.12"));
            headers.insert("via", HeaderValue::from_static("1.1 spoof"));
            headers.insert("x-carrothole-internal", HeaderValue::from_static("secret"));
            sanitize_request_headers(&mut headers, "ha.example.test", &origin, true).unwrap();
            assert_eq!(
                headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
                Some(expected.as_str())
            );
            assert_eq!(
                headers.get("x-real-ip").and_then(|v| v.to_str().ok()),
                Some(expected.as_str())
            );
            for stripped in [
                "true-client-ip",
                "cf-connecting-ip",
                "forwarded",
                "via",
                "x-carrothole-internal",
            ] {
                assert!(!headers.contains_key(stripped), "leaked {stripped}");
            }
        }

        // Comma-separated lists, malformed values, and duplicate headers fail closed.
        let mut comma = HeaderMap::new();
        comma.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.1, 198.51.100.2"),
        );
        sanitize_request_headers(&mut comma, "ha.example.test", &origin, true).unwrap();
        assert!(!comma.contains_key("x-forwarded-for"));
        assert!(!comma.contains_key("x-real-ip"));

        let mut bad = HeaderMap::new();
        bad.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        sanitize_request_headers(&mut bad, "ha.example.test", &origin, true).unwrap();
        assert!(!bad.contains_key("x-forwarded-for"));
        assert!(!bad.contains_key("x-real-ip"));

        let mut dup = HeaderMap::new();
        dup.append("x-forwarded-for", HeaderValue::from_static("203.0.113.1"));
        dup.append("x-forwarded-for", HeaderValue::from_static("203.0.113.2"));
        sanitize_request_headers(&mut dup, "ha.example.test", &origin, true).unwrap();
        assert!(!dup.contains_key("x-forwarded-for"));
        assert!(!dup.contains_key("x-real-ip"));
    }

    #[test]
    fn sanitize_request_headers_preserves_public_host_for_http_origins_only() {
        let http_origin = Origin {
            scheme: OriginScheme::Http,
            host: "127.0.0.1".into(),
            port: 2283,
        };
        let mut http_headers = HeaderMap::new();
        sanitize_request_headers(
            &mut http_headers,
            "photos.example.test",
            &http_origin,
            false,
        )
        .unwrap();
        assert_eq!(
            http_headers.get(HOST).and_then(|v| v.to_str().ok()),
            Some("photos.example.test")
        );
        assert_eq!(
            http_headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok()),
            Some("photos.example.test")
        );

        for (port, expected) in [(443, "origin.internal"), (8443, "origin.internal:8443")] {
            let https_origin = Origin {
                scheme: OriginScheme::Https,
                host: "origin.internal".into(),
                port,
            };
            let mut https_headers = HeaderMap::new();
            sanitize_request_headers(
                &mut https_headers,
                "photos.example.test",
                &https_origin,
                false,
            )
            .unwrap();
            assert_eq!(
                https_headers.get(HOST).and_then(|v| v.to_str().ok()),
                Some(expected)
            );
            assert_eq!(
                https_headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.to_str().ok()),
                Some("photos.example.test")
            );
        }
    }
}
