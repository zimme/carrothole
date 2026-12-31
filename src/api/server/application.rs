//! Exact-host application routing. The session task owns each lease.
use super::listener::{
    DispatchState, POLICY_CHECK_INTERVAL, PolicyWatch, Routes, Runtime, lease_seconds,
    matches_attachment,
};
use crate::client::commands::Publication;
use crate::{
    http_bridge::{self, HttpLimits, HttpRoute, OriginScheme},
    policy::{Authorization, Destination, PublicBinding, RequestId},
    quic::{CancelToken, cancel_pair},
    routes::lease_ended,
    stream::{ReliableSession, ReliableStream, StreamError},
};
use http_body_util::BodyExt;
use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    io,
    net::Ipv4Addr,
    num::NonZeroU16,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Notify, oneshot, watch},
    time::Instant,
};

const REPLACE_DRAIN_GRACE: Duration = Duration::from_secs(5);
const STREAM_OPEN_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_OPEN_FALLBACK_POLL: Duration = Duration::from_millis(20);
const MAX_PENDING_STREAM_OPENS: usize = 256;

pub(super) struct Registry {
    routes: Mutex<HashMap<String, Weak<Lease>>>,
    site: OnceLock<Weak<super::Management>>,
    stream_released: Notify,
    pending_opens: Arc<tokio::sync::Semaphore>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
            site: OnceLock::new(),
            stream_released: Notify::new(),
            pending_opens: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_STREAM_OPENS)),
        }
    }
}
type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

trait HttpSessionRuntime: Send + Sync {
    fn dispatch_state<'a>(&'a self, auth: &'a Authorization) -> BoxFuture<'a, DispatchState>;
    fn open<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn ReliableStream>, StreamError>>;
    fn site(&self) -> &Arc<super::Management>;
    fn notify_stream_released(&self) {
        self.site().application.stream_released.notify_one();
    }
}

impl<S: ReliableSession + 'static> HttpSessionRuntime for Runtime<S> {
    fn dispatch_state<'a>(&'a self, auth: &'a Authorization) -> BoxFuture<'a, DispatchState> {
        Box::pin(Runtime::dispatch_state(self, auth))
    }

    fn open<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn ReliableStream>, StreamError>> {
        Box::pin(async move {
            self.session
                .open()
                .await
                .map(|stream| Box::new(stream) as Box<dyn ReliableStream>)
        })
    }

    fn site(&self) -> &Arc<super::Management> {
        &self.site
    }
}

struct Gate {
    id: [u8; 32],
    state: Mutex<Option<Publication>>,
}
impl Gate {
    fn update(&self, id: &[u8; 32], next: Option<Publication>) {
        if self.id == *id
            && let Ok(mut state) = self.state.lock()
        {
            *state = next;
        }
    }
    fn status(&self) -> Option<Publication> {
        self.state
            .lock()
            .map(|state| *state)
            .unwrap_or(Some(Publication::Blocked))
    }
}
struct Lease {
    gate: Gate,
    runtime: Arc<dyn HttpSessionRuntime>,
    auth: Authorization,
    cancel: CancelToken,
    dynamic_http: bool,
    in_flight: AtomicUsize,
    drained: Notify,
}
impl Lease {
    fn enter_in_flight(self: &Arc<Self>) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        InFlightGuard(Arc::clone(self))
    }

    async fn wait_drained(&self) {
        loop {
            let notified = self.drained.notified();
            if self.in_flight.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}
struct InFlightGuard(Arc<Lease>);
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.runtime.notify_stream_released();
        if self.0.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}
struct BodyTelemetry {
    site: Arc<super::Management>,
    target: (RequestId, crate::identity::EnrollmentId),
}
struct GuardedBody {
    body: http_bridge::ProxyBody,
    _guard: InFlightGuard,
    telemetry: BodyTelemetry,
    _active: super::metrics::HttpActiveGuard,
}
impl hyper::body::Body for GuardedBody {
    type Data = bytes::Bytes;
    type Error = <http_bridge::ProxyBody as hyper::body::Body>::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(ref frame))) = result
            && let Some(data) = frame.data_ref()
        {
            self.telemetry.site.metrics.record_http_bytes_out(
                Some(self.telemetry.target),
                data.len() as u64,
                super::metrics::unix_now(),
            );
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}
struct Registration(Arc<Lease>, Arc<super::Management>, String);
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut map) = self.1.application.routes.lock()
            && map
                .get(&self.2)
                .is_some_and(|entry| entry.ptr_eq(&Arc::downgrade(&self.0)))
        {
            map.remove(&self.2);
        }
    }
}
impl<S: ReliableSession + 'static> Runtime<S> {
    pub(super) async fn attach_http(
        &self,
        id: RequestId,
        hostname: String,
        local: NonZeroU16,
        private_ip: Option<Ipv4Addr>,
        routes: &mut Routes,
    ) -> Option<u64> {
        if !self.site.application_enabled || !routes.can_attach(&id) {
            return None;
        }
        let runtime = Arc::new(self.clone());
        let started = Instant::now();
        let (trigger, cancel) = cancel_pair();
        let (registration, seconds) = self
            .check(move |store, h, now| {
                let auth = store.authorization(&id, now).ok()?;
                let PublicBinding::Http(host) = auth.public() else {
                    return None;
                };
                if auth.enrollment() != h.enrollment()
                    || host.as_str() != hostname
                    || !matches_attachment(auth.destination(), Destination::Http, local, private_ip)
                {
                    return None;
                }
                // The store lock serializes all publishers. Readers recheck durable
                // readiness under that same lock before opening a stream. Never
                // hold the application registry lock during a SQLite operation.
                let dynamic_http = store
                    .reader()
                    .query_row(
                        "SELECT dynamic_http FROM grants WHERE id = ?1",
                        [auth.grant().as_bytes().as_slice()],
                        |row| row.get::<_, bool>(0),
                    )
                    .ok()?;
                let site = runtime.site.clone();
                let lease = Arc::new(Lease {
                    gate: Gate {
                        id: super::provision::publication_id(id.as_bytes(), h.generation().get()),
                        state: Mutex::new(
                            (dynamic_http && site.integrated).then_some(Publication::Pending),
                        ),
                    },
                    runtime: runtime.clone(),
                    auth,
                    cancel,
                    dynamic_http,
                    in_flight: AtomicUsize::new(0),
                    drained: Notify::new(),
                });
                {
                    let _ = site.application.site.set(Arc::downgrade(&site));
                    let mut map = site.application.routes.lock().ok()?;
                    if map.contains_key(&hostname) || !h.is_current() {
                        return None;
                    }
                    map.insert(hostname.clone(), Arc::downgrade(&lease));
                }
                let registration = Registration(lease, site, hostname);
                let auth = &registration.0.auth;
                store.reserve_runtime_route(auth, h, now).ok()?;
                let reservation = store.activate_route(auth, h, true, true, now).ok()?;
                let seconds = lease_seconds(auth, &reservation, now);
                (seconds > 0).then_some((registration, seconds))
            })
            .await?;
        let auth = registration.0.auth.clone();
        self.install_http_worker(registration, trigger, auth, started, seconds, routes);
        Some(seconds)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn stage_replace_http(
        &self,
        predecessor: RequestId,
        operation: crate::policy::OperationId,
        name: String,
        expected_zone: String,
        local: NonZeroU16,
        private_ip: Option<Ipv4Addr>,
        routes: &mut Routes,
    ) -> Option<(RequestId, String)> {
        if !self.site.application_enabled
            || !routes.is_active_route(&predecessor)
            || expected_zone != self.site.zone
            || name.contains('.')
            || private_ip.is_some_and(|ip| !ip.is_private())
        {
            return None;
        }
        let host = crate::policy::Hostname::parse(&format!("{name}.{expected_zone}")).ok()?;
        let hostname = host.as_str().to_owned();
        let ip = private_ip.unwrap_or(Ipv4Addr::LOCALHOST);
        let spec = crate::policy::RouteSpec {
            public: crate::policy::PublicRequest::Http(Some(host)),
            destination: Destination::Http((ip, local.get()).into()),
            persistent: true,
            private_network: private_ip.is_some(),
            lifetime: 3600,
        };
        let reserved = self.site.reserved.clone();
        let verified = self
            .check(move |store, h, now| {
                let mut spec = spec;
                spec.lifetime = store.wire_route_lifetime(
                    h.enrollment(),
                    Some(&operation),
                    &spec,
                    &reserved,
                    now,
                );
                store
                    .validate_http_replacement(
                        h.device(),
                        h,
                        &predecessor,
                        &operation,
                        spec,
                        &reserved,
                        now,
                    )
                    .ok()
            })
            .await?;
        if verified.as_str() != hostname {
            return None;
        }
        let new_id = RequestId::random(&mut crate::identity::OsEntropy).ok()?;
        if new_id == predecessor
            || !routes.stage_replacement(
                new_id,
                predecessor,
                operation,
                hostname.clone(),
                local,
                private_ip,
            )
        {
            return None;
        }
        Some((new_id, hostname))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn replace_http(
        &self,
        predecessor: RequestId,
        new_id: RequestId,
        operation: crate::policy::OperationId,
        hostname: String,
        local: NonZeroU16,
        private_ip: Option<Ipv4Addr>,
        routes: &mut Routes,
    ) -> Option<u64> {
        if !self.site.application_enabled
            || !routes.is_active_route(&predecessor)
            || private_ip.is_some_and(|ip| !ip.is_private())
            || !routes.take_replacement(
                &new_id,
                &predecessor,
                &operation,
                &hostname,
                local,
                private_ip,
            )
        {
            return None;
        }
        let host = crate::policy::Hostname::parse(&hostname).ok()?;
        let ip = private_ip.unwrap_or(Ipv4Addr::LOCALHOST);
        let spec = crate::policy::RouteSpec {
            public: crate::policy::PublicRequest::Http(Some(host)),
            destination: Destination::Http((ip, local.get()).into()),
            persistent: true,
            private_network: private_ip.is_some(),
            lifetime: 3600,
        };
        let runtime = Arc::new(self.clone());
        let started = Instant::now();
        let (trigger, cancel) = cancel_pair();
        let (registration, seconds) = self
            .check(move |store, h, now| {
                let site = runtime.site.clone();
                {
                    let _ = site.application.site.set(Arc::downgrade(&site));
                    let map = site.application.routes.lock().ok()?;
                    let current_owner = map
                        .get(&hostname)
                        .and_then(Weak::upgrade)
                        .is_some_and(|entry| entry.auth.request() == &predecessor);
                    if !current_owner || !h.is_current() {
                        return None;
                    }
                }
                let mut spec = spec;
                spec.lifetime = store.wire_route_lifetime(
                    h.enrollment(),
                    Some(&operation),
                    &spec,
                    &site.reserved,
                    now,
                );
                let (auth, reservation) = store
                    .replace_http_route_with_id(
                        h.device(),
                        h,
                        &predecessor,
                        &operation,
                        spec,
                        &site.reserved,
                        now,
                        &mut crate::identity::OsEntropy,
                        Some(new_id),
                    )
                    .ok()?;
                let seconds = lease_seconds(&auth, &reservation, now);
                if seconds == 0 || !h.is_current() {
                    return None;
                }
                let dynamic_http = store
                    .reader()
                    .query_row(
                        "SELECT dynamic_http FROM grants WHERE id = ?1",
                        [auth.grant().as_bytes().as_slice()],
                        |row| row.get::<_, bool>(0),
                    )
                    .ok()?;
                let lease = Arc::new(Lease {
                    gate: Gate {
                        id: super::provision::publication_id(
                            new_id.as_bytes(),
                            h.generation().get(),
                        ),
                        state: Mutex::new(None),
                    },
                    runtime: runtime.clone(),
                    auth,
                    cancel,
                    dynamic_http,
                    in_flight: AtomicUsize::new(0),
                    drained: Notify::new(),
                });
                {
                    let mut map = site.application.routes.lock().ok()?;
                    map.insert(hostname.clone(), Arc::downgrade(&lease));
                }
                Some((Registration(lease, site, hostname), seconds))
            })
            .await?;
        let auth = registration.0.auth.clone();
        let successor_cancel = registration.0.cancel.clone();
        self.install_http_worker(registration, trigger, auth, started, seconds, routes);
        routes.retire_replaced(&predecessor, successor_cancel).await;
        Some(seconds)
    }

    fn install_http_worker(
        &self,
        registration: Registration,
        trigger: crate::quic::CancelTrigger,
        auth: Authorization,
        started: Instant,
        seconds: u64,
        routes: &mut Routes,
    ) {
        let mut cancel = registration.0.cancel.clone();
        let lease = registration.0.clone();
        let (drain_tx, drain_rx) = oneshot::channel::<CancelToken>();
        let (deadline, expires) = watch::channel(started + Duration::from_secs(seconds));
        let trigger = Arc::new(trigger);
        self.site.metrics.register_cancel(*auth.request(), &trigger);
        self.site.metrics.notify_event();
        let task_trigger = trigger.clone();
        let activity = self
            .site
            .activity
            .track(&auth, &self.handle, &cancel, expires.clone());
        let runtime = self.clone();
        let task = tokio::spawn(async move {
            let _activity = activity;
            let check_policy = async {
                let mut policy = PolicyWatch::new(Instant::now());
                let mut checks = tokio::time::interval(POLICY_CHECK_INTERVAL);
                checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    checks.tick().await;
                    let state = runtime.dispatch_state(&registration.0.auth).await;
                    if !policy.keep(state, Instant::now()) {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = lease_ended(expires.clone()) => {},
                _ = check_policy => {},
                Ok(mut successor_cancel) = drain_rx => {
                    tokio::select! {
                        biased;
                        _ = successor_cancel.cancelled() => {},
                        _ = lease.wait_drained() => {},
                        _ = lease_ended(expires) => {},
                        _ = tokio::time::sleep(REPLACE_DRAIN_GRACE) => {},
                    }
                    super::record(super::Event::RouteStopped);
                }
            }
            task_trigger.cancel(crate::transport::CloseReason::RouteGone);
            let site = registration.1.clone();
            drop(registration);
            site.metrics.notify_event();
        });
        routes.install_drainable(auth, trigger, deadline, drain_tx, task);
    }
}
fn viewer_route(
    name: &str,
    dynamic_http: bool,
    persistent: bool,
    websocket_hosts: &BTreeSet<String>,
    forward_client_ip: bool,
) -> Option<HttpRoute> {
    let route = HttpRoute::new(name, OriginScheme::Http, name, 80).ok()?;
    let allow_ws = (!dynamic_http && websocket_hosts.contains(name))
        || (dynamic_http && persistent && websocket_hosts.contains(name));
    Some(
        route
            .with_websocket(allow_ws)
            .with_forward_client_ip(forward_client_ip),
    )
}

enum ResolveOutcome {
    Ready(Arc<Lease>, HttpRoute, InFlightGuard),
    Busy,
    NotFound,
}

impl Registry {
    pub(super) fn publication(&self, name: &str) -> Option<Publication> {
        let lease = self
            .routes
            .lock()
            .ok()
            .and_then(|map| map.get(name)?.upgrade());
        match lease {
            Some(lease) => lease.gate.status(),
            None => Some(Publication::Blocked),
        }
    }
    pub(super) fn publish(&self, intent: &crate::provision::Intent, result: Option<Publication>) {
        if let Some(lease) = self
            .routes
            .lock()
            .ok()
            .and_then(|map| map.get(&intent.hostname)?.upgrade())
        {
            lease.gate.update(&intent.id, result);
        }
    }

    fn current_entry(
        &self,
        name: &str,
        websocket_hosts: &BTreeSet<String>,
        forward_client_ip: bool,
    ) -> Option<(Arc<Lease>, HttpRoute, InFlightGuard)> {
        let lease = self.routes.lock().ok()?.get(name)?.upgrade()?;
        lease.gate.status().is_none().then_some(())?;
        let route = viewer_route(
            name,
            lease.dynamic_http,
            lease.auth.persistent(),
            websocket_hosts,
            forward_client_ip,
        )?;
        let guard = lease.enter_in_flight();
        Some((lease, route, guard))
    }

    async fn resolve_live(
        &self,
        name: &str,
        websocket_hosts: &BTreeSet<String>,
        forward_client_ip: bool,
    ) -> ResolveOutcome {
        for _ in 0..3 {
            let Some((lease, route, guard)) =
                self.current_entry(name, websocket_hosts, forward_client_ip)
            else {
                return ResolveOutcome::NotFound;
            };
            if !lease.cancel.is_cancelled() {
                match lease.runtime.dispatch_state(&lease.auth).await {
                    DispatchState::Current => {
                        return ResolveOutcome::Ready(lease, route, guard);
                    }
                    DispatchState::Busy => return ResolveOutcome::Busy,
                    DispatchState::Denied => {}
                }
            }
            drop(guard);
            let replaced = self
                .routes
                .lock()
                .ok()
                .and_then(|map| map.get(name)?.upgrade())
                .is_some_and(|next| !Arc::ptr_eq(&next, &lease));
            if !replaced {
                return ResolveOutcome::NotFound;
            }
        }
        ResolveOutcome::NotFound
    }

    fn successor_candidate(
        &self,
        name: &str,
        previous: &Arc<Lease>,
    ) -> Option<(Arc<Lease>, InFlightGuard)> {
        let next = self.routes.lock().ok()?.get(name)?.upgrade()?;
        if Arc::ptr_eq(&next, previous) || next.gate.status().is_some() {
            return None;
        }
        let guard = next.enter_in_flight();
        Some((next, guard))
    }

    async fn open_stream_with_wait(
        &self,
        lease: &Arc<Lease>,
        timeout: Duration,
    ) -> Result<Box<dyn ReliableStream>, io::Error> {
        match lease.runtime.open().await {
            Ok(stream) => return Ok(stream),
            Err(StreamError::LimitExceeded) => {}
            Err(_) => return Err(io::ErrorKind::ConnectionAborted.into()),
        }
        let _waiter = self
            .pending_opens
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        let deadline = Instant::now() + timeout;
        let mut cancel = lease.cancel.clone();
        loop {
            let mut notified = std::pin::pin!(self.stream_released.notified());
            notified.as_mut().enable();
            if cancel.is_cancelled() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            match lease.runtime.dispatch_state(&lease.auth).await {
                DispatchState::Current => match lease.runtime.open().await {
                    Ok(stream) => return Ok(stream),
                    Err(StreamError::LimitExceeded) => {}
                    Err(_) => return Err(io::ErrorKind::ConnectionAborted.into()),
                },
                DispatchState::Busy => {}
                DispatchState::Denied => return Err(io::ErrorKind::PermissionDenied.into()),
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let wake = (Instant::now() + STREAM_OPEN_FALLBACK_POLL).min(deadline);
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(io::ErrorKind::PermissionDenied.into()),
                _ = notified.as_mut() => {},
                _ = tokio::time::sleep_until(wake) => {},
            }
        }
    }

    pub(super) async fn serve(
        &self,
        mut req: http::Request<hyper::body::Incoming>,
        websocket_hosts: &BTreeSet<String>,
        forward_client_ip: bool,
    ) -> http::Response<http_bridge::ProxyBody> {
        let started = Instant::now();
        let fallback_site = self.site.get().and_then(Weak::upgrade);
        let Some(name) = req
            .headers()
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(|raw| http_bridge::exact_public_host(raw).ok())
            .map(str::to_ascii_lowercase)
        else {
            if let Some(site) = fallback_site {
                let ttfb_us = started.elapsed().as_micros() as u64;
                site.metrics.record_http_response(
                    None,
                    404,
                    ttfb_us,
                    0,
                    super::metrics::unix_now(),
                );
            }
            return http_bridge::empty_response(http::StatusCode::NOT_FOUND);
        };
        let (lease, route, guard) = match self
            .resolve_live(&name, websocket_hosts, forward_client_ip)
            .await
        {
            ResolveOutcome::Ready(lease, route, guard) => (lease, route, guard),
            ResolveOutcome::Busy => {
                if let Some(site) = fallback_site {
                    let ttfb_us = started.elapsed().as_micros() as u64;
                    site.metrics.record_http_response(
                        None,
                        503,
                        ttfb_us,
                        0,
                        super::metrics::unix_now(),
                    );
                }
                return http_bridge::service_unavailable_response();
            }
            ResolveOutcome::NotFound => {
                if let Some(site) = fallback_site {
                    let ttfb_us = started.elapsed().as_micros() as u64;
                    site.metrics.record_http_response(
                        None,
                        404,
                        ttfb_us,
                        0,
                        super::metrics::unix_now(),
                    );
                }
                return http_bridge::empty_response(http::StatusCode::NOT_FOUND);
            }
        };
        let site = lease.runtime.site().clone();
        let target = (*lease.auth.request(), *lease.auth.enrollment());
        let active_guard = site.metrics.enter_http(Some(target));
        let bytes_in_counter = Arc::new(AtomicU64::new(0));
        req.extensions_mut()
            .insert(http_bridge::RequestBytesIn(bytes_in_counter.clone()));
        let mut cancel = lease.cancel.clone();
        let active = Arc::new(Mutex::new((lease, guard)));
        let for_stream = active.clone();
        let registry = self;
        let host_name = name.clone();
        let mut response = http_bridge::forward_request(
            req,
            route,
            move |_| {
                let active = for_stream.clone();
                let host_name = host_name.clone();
                async move {
                    let check_state = |lease: &Arc<Lease>| {
                        let lease = lease.clone();
                        async move {
                            if lease.cancel.is_cancelled() {
                                DispatchState::Denied
                            } else {
                                lease.runtime.dispatch_state(&lease.auth).await
                            }
                        }
                    };
                    let mut current = active
                        .lock()
                        .map_err(|_| io::ErrorKind::PermissionDenied)?
                        .0
                        .clone();
                    match check_state(&current).await {
                        DispatchState::Current => {}
                        DispatchState::Busy => return Err(io::ErrorKind::WouldBlock.into()),
                        DispatchState::Denied => {
                            let Some((next, next_guard)) =
                                registry.successor_candidate(&host_name, &current)
                            else {
                                return Err(io::ErrorKind::PermissionDenied.into());
                            };
                            match check_state(&next).await {
                                DispatchState::Current => {}
                                DispatchState::Busy => {
                                    return Err(io::ErrorKind::WouldBlock.into());
                                }
                                DispatchState::Denied => {
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                }
                            }
                            if let Ok(mut slot) = active.lock() {
                                *slot = (next.clone(), next_guard);
                            }
                            current = next;
                        }
                    }
                    let mut stream = match registry
                        .open_stream_with_wait(&current, STREAM_OPEN_WAIT_TIMEOUT)
                        .await
                    {
                        Ok(stream) => stream,
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            let Some((next, next_guard)) =
                                registry.successor_candidate(&host_name, &current)
                            else {
                                return Err(err);
                            };
                            match check_state(&next).await {
                                DispatchState::Current => {}
                                DispatchState::Busy => {
                                    return Err(io::ErrorKind::WouldBlock.into());
                                }
                                DispatchState::Denied => {
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                }
                            }
                            if let Ok(mut slot) = active.lock() {
                                *slot = (next.clone(), next_guard);
                            }
                            current = next;
                            registry
                                .open_stream_with_wait(&current, STREAM_OPEN_WAIT_TIMEOUT)
                                .await?
                        }
                        Err(err) => return Err(err),
                    };
                    match check_state(&current).await {
                        DispatchState::Current => {}
                        DispatchState::Busy => return Err(io::ErrorKind::WouldBlock.into()),
                        DispatchState::Denied => {
                            let Some((next, next_guard)) =
                                registry.successor_candidate(&host_name, &current)
                            else {
                                return Err(io::ErrorKind::PermissionDenied.into());
                            };
                            match check_state(&next).await {
                                DispatchState::Current => {}
                                DispatchState::Busy => {
                                    return Err(io::ErrorKind::WouldBlock.into());
                                }
                                DispatchState::Denied => {
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                }
                            }
                            if let Ok(mut slot) = active.lock() {
                                *slot = (next.clone(), next_guard);
                            }
                            current = next;
                            stream = registry
                                .open_stream_with_wait(&current, STREAM_OPEN_WAIT_TIMEOUT)
                                .await?;
                            match check_state(&current).await {
                                DispatchState::Current => {}
                                DispatchState::Busy => {
                                    return Err(io::ErrorKind::WouldBlock.into());
                                }
                                DispatchState::Denied => {
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                }
                            }
                        }
                    }
                    let mut bytes = [0; 22];
                    bytes[..4].copy_from_slice(b"BHH1");
                    bytes[4..20].copy_from_slice(current.auth.request().as_bytes());
                    bytes[20..].copy_from_slice(&80u16.to_be_bytes());
                    stream.write_all(&bytes).await?;
                    Ok(stream)
                }
            },
            HttpLimits::default(),
            &mut cancel,
        )
        .await;
        let final_lease = active.lock().ok().map(|slot| slot.0.clone());
        let final_target = final_lease
            .as_ref()
            .map(|l| (*l.auth.request(), *l.auth.enrollment()))
            .unwrap_or(target);
        let bytes_in = bytes_in_counter.load(Ordering::Relaxed);
        let ttfb_us = started.elapsed().as_micros() as u64;
        let now = super::metrics::unix_now();
        // An authorization loss during stream open is a retired route. Preserve
        // genuine upstream failures while the exact route remains authorized.
        if response.status() == http::StatusCode::BAD_GATEWAY {
            let lost = match final_lease {
                Some(ref lease) => {
                    lease.cancel.is_cancelled()
                        || lease.runtime.dispatch_state(&lease.auth).await == DispatchState::Denied
                }
                None => true,
            };
            if lost {
                site.metrics
                    .record_http_response(Some(final_target), 404, ttfb_us, bytes_in, now);
                drop(active_guard);
                return http_bridge::empty_response(http::StatusCode::NOT_FOUND);
            }
        }
        site.metrics.record_http_response(
            Some(final_target),
            response.status().as_u16(),
            ttfb_us,
            bytes_in,
            now,
        );
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        if let Ok(slot) = active.lock() {
            let guard = slot.0.enter_in_flight();
            drop(slot);
            return response.map(|body| {
                GuardedBody {
                    body,
                    _guard: guard,
                    telemetry: BodyTelemetry {
                        site,
                        target: final_target,
                    },
                    _active: active_guard,
                }
                .boxed_unsync()
            });
        }
        response
    }
}

// These runtime bindings own an exact-host registration or an opt-in loopback
// listener. Provider-owned resources need an independent cleanup proof.
pub(super) async fn retire_disconnected(site: &Arc<super::Management>) -> io::Result<()> {
    let archive_retention_secs =
        (site.archive_retention_days > 0).then(|| site.archive_retention_days * 86_400);
    let site = site.clone();
    tokio::task::spawn_blocking(move || {
        let mut store = site
            .database
            .store
            .lock()
            .map_err(|_| io::Error::other("store unavailable"))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| io::Error::other("clock unavailable"))?
            .as_secs();
        retire(
            &mut store,
            now,
            archive_retention_secs,
            |binding| match binding {
                PublicBinding::Http(host) => site
                    .application
                    .routes
                    .lock()
                    .is_ok_and(|map| !map.contains_key(host.as_str())),
                PublicBinding::Udp(port) => site
                    .udp_exposure
                    .address(port.get())
                    .is_some_and(|ip| std::net::UdpSocket::bind((ip, port.get())).is_ok()),
                PublicBinding::Tcp(port) => site
                    .tcp_exposure
                    .address(port.get())
                    .is_some_and(|ip| std::net::TcpListener::bind((ip, port.get())).is_ok()),
            },
        )
        .map_err(|_| io::Error::other("route reservation cleanup failed"))
    })
    .await
    .map_err(|_| io::Error::other("route cleanup worker failed"))?
}

fn retire(
    store: &mut crate::store::Store,
    now: u64,
    archive_retention_secs: Option<u64>,
    removed: impl Fn(&PublicBinding) -> bool,
) -> Result<(), crate::policy::PolicyError> {
    use crate::policy::WorkKind;
    // Leave the owner recovery path available if the clock needs confirmation.
    match store.sweep_policy_with_archive_retention(now, archive_retention_secs) {
        Err(crate::policy::PolicyError::ClockJump) => return Ok(()),
        result => result?,
    }
    let pending = store.policy_work()?;
    if !pending.iter().any(|item| item.kind == WorkKind::Cleanup) {
        return Ok(());
    }
    let reservations: HashMap<_, _> = store
        .route_reservations()?
        .into_iter()
        .map(|r| (r.request, r))
        .collect();
    for item in pending
        .into_iter()
        .filter(|item| item.kind == WorkKind::Cleanup)
    {
        let Some(id) = item.request else { continue };
        let Some(reservation) = reservations.get(&id) else {
            store.complete_policy_work(item.seq)?;
            continue;
        };
        if removed(&reservation.public) {
            store.complete_route_cleanup(item.seq, now, true)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::StreamBudget;

    struct DummyStream {
        _permit: crate::quic::StreamPermit,
        release_notify: Arc<Notify>,
    }

    impl Drop for DummyStream {
        fn drop(&mut self) {
            self.release_notify.notify_one();
        }
    }

    impl tokio::io::AsyncRead for DummyStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for DummyStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl ReliableStream for DummyStream {
        fn reset(&mut self, _reason: crate::transport::CloseReason) {}
    }

    struct MockRuntime {
        budget: Arc<StreamBudget>,
        release_notify: Arc<Notify>,
        state: DispatchState,
    }

    impl HttpSessionRuntime for MockRuntime {
        fn dispatch_state<'a>(&'a self, _auth: &'a Authorization) -> BoxFuture<'a, DispatchState> {
            let state = self.state;
            Box::pin(async move { state })
        }

        fn open<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn ReliableStream>, StreamError>> {
            let budget = self.budget.clone();
            let release_notify = self.release_notify.clone();
            Box::pin(async move {
                let permit = budget.try_acquire().ok_or(StreamError::LimitExceeded)?;
                Ok(Box::new(DummyStream {
                    _permit: permit,
                    release_notify,
                }) as Box<dyn ReliableStream>)
            })
        }

        fn site(&self) -> &Arc<super::super::Management> {
            unreachable!("site() is unused in unit tests")
        }

        fn notify_stream_released(&self) {}
    }

    fn test_lease_with_state(
        budget: Arc<StreamBudget>,
        state: DispatchState,
    ) -> (Arc<Lease>, crate::quic::CancelTrigger) {
        let release_notify = Arc::new(Notify::new());
        let (trigger, cancel) = cancel_pair();
        let auth = Authorization {
            version: 1,
            request: RequestId::from_bytes([1; 16]),
            digest: crate::owner::ObjectDigest([0; 32]),
            enrollment: crate::identity::EnrollmentId([2; 16]),
            grant: crate::policy::GrantId::from_bytes([3; 16]),
            policy_revision: 1,
            public: PublicBinding::Http(
                crate::policy::Hostname::parse("app.example.test").unwrap(),
            ),
            destination: Destination::Http("127.0.0.1:3000".parse().unwrap()),
            persistent: true,
            expires_at: 2_000_000_000,
        };
        let lease = Arc::new(Lease {
            gate: Gate {
                id: [0; 32],
                state: Mutex::new(None),
            },
            runtime: Arc::new(MockRuntime {
                budget,
                release_notify,
                state,
            }),
            auth,
            cancel,
            dynamic_http: false,
            in_flight: AtomicUsize::new(0),
            drained: Notify::new(),
        });
        (lease, trigger)
    }

    fn test_lease(budget: Arc<StreamBudget>) -> (Arc<Lease>, crate::quic::CancelTrigger) {
        test_lease_with_state(budget, DispatchState::Current)
    }

    #[test]
    fn trusted_http_cannot_inherit_a_viewer_websocket_allowlist() {
        let name = "api.dev.example.com";
        let allowlist = BTreeSet::from([name.to_owned()]);
        let plain_route = HttpRoute::new(name, OriginScheme::Http, name, 80).unwrap();

        assert_eq!(
            viewer_route(name, true, false, &allowlist, false),
            Some(plain_route.clone())
        );
        assert_eq!(
            viewer_route(name, true, true, &allowlist, false),
            Some(plain_route.clone().with_websocket(true)),
        );
        assert_eq!(
            viewer_route(name, false, false, &allowlist, false),
            Some(plain_route.clone().with_websocket(true)),
        );
        assert_eq!(
            viewer_route(name, false, false, &BTreeSet::new(), true),
            Some(plain_route.with_forward_client_ip(true))
        );
    }

    #[tokio::test]
    async fn open_stream_with_wait_queues_burst_until_slots_free() {
        let registry = Arc::new(Registry::default());
        let budget = StreamBudget::new(2);
        let (lease, _trigger) = test_lease(budget);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let registry = registry.clone();
            let lease = lease.clone();
            tasks.spawn(async move {
                let stream = registry
                    .open_stream_with_wait(&lease, Duration::from_secs(2))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
                drop(stream);
                registry.stream_released.notify_one();
            });
        }
        let mut done = 0;
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
            done += 1;
        }
        assert_eq!(done, 12);
    }

    #[tokio::test]
    async fn open_stream_with_wait_returns_would_block_on_timeout_and_queue_saturation() {
        let registry = Registry::default();
        let budget = StreamBudget::new(1);
        let (lease, _trigger) = test_lease(budget);
        let held = registry
            .open_stream_with_wait(&lease, Duration::from_secs(1))
            .await
            .unwrap();
        let err = match registry
            .open_stream_with_wait(&lease, Duration::from_millis(50))
            .await
        {
            Ok(_) => panic!("expected timeout saturation error"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // Exhaust all pending waiter slots and verify immediate WouldBlock.
        let permits: Vec<_> = (0..MAX_PENDING_STREAM_OPENS)
            .map(|_| registry.pending_opens.clone().try_acquire_owned().unwrap())
            .collect();
        let saturated = match registry
            .open_stream_with_wait(&lease, Duration::from_secs(5))
            .await
        {
            Ok(_) => panic!("expected queue-full saturation error"),
            Err(err) => err,
        };
        assert_eq!(saturated.kind(), io::ErrorKind::WouldBlock);
        drop(permits);
        drop(held);
    }

    #[tokio::test]
    async fn open_stream_with_wait_aborts_immediately_on_cancel() {
        let registry = Arc::new(Registry::default());
        let budget = StreamBudget::new(1);
        let (lease, trigger) = test_lease(budget);
        let held = registry
            .open_stream_with_wait(&lease, Duration::from_secs(1))
            .await
            .unwrap();
        let reg = registry.clone();
        let l = lease.clone();
        let waiter =
            tokio::spawn(
                async move { reg.open_stream_with_wait(&l, Duration::from_secs(10)).await },
            );
        tokio::time::sleep(Duration::from_millis(20)).await;
        trigger.cancel(crate::transport::CloseReason::Cancelled);
        let err = match tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap()
        {
            Ok(_) => panic!("expected cancellation error"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        drop(held);
    }

    #[tokio::test]
    async fn busy_dispatch_state_returns_busy_and_would_block_not_not_found() {
        let registry = Registry::default();
        let (lease, _trigger) = test_lease_with_state(StreamBudget::new(1), DispatchState::Busy);
        registry
            .routes
            .lock()
            .unwrap()
            .insert("app.example.test".to_owned(), Arc::downgrade(&lease));
        assert!(matches!(
            registry
                .resolve_live("app.example.test", &BTreeSet::new(), false)
                .await,
            ResolveOutcome::Busy
        ));

        let (busy_open_lease, _trigger2) =
            test_lease_with_state(StreamBudget::new(1), DispatchState::Current);
        let held = busy_open_lease.runtime.open().await.unwrap();
        let busy_wait_lease = Arc::new(Lease {
            gate: Gate {
                id: [0; 32],
                state: Mutex::new(None),
            },
            runtime: Arc::new(MockRuntime {
                budget: StreamBudget::new(1),
                release_notify: Arc::new(Notify::new()),
                state: DispatchState::Busy,
            }),
            auth: busy_open_lease.auth.clone(),
            cancel: busy_open_lease.cancel.clone(),
            dynamic_http: false,
            in_flight: AtomicUsize::new(0),
            drained: Notify::new(),
        });
        let held_inner = busy_wait_lease.runtime.open().await.unwrap();
        let err = match registry
            .open_stream_with_wait(&busy_wait_lease, Duration::from_millis(50))
            .await
        {
            Ok(_) => panic!("expected WouldBlock while dispatch_state stays Busy"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop((held, held_inner));
    }
}

#[test]
fn publication_is_bound_to_the_attached_request_and_generation() {
    let gate = Gate {
        id: [1; 32],
        state: Mutex::new(Some(Publication::Pending)),
    };
    gate.update(&[2; 32], None);
    assert_eq!(gate.status(), Some(Publication::Pending));
    gate.update(&[1; 32], Some(Publication::Blocked));
    assert_eq!(gate.status(), Some(Publication::Blocked));
    gate.update(&[1; 32], None);
    assert!(gate.status().is_none());
}
