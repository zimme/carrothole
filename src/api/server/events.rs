//! Authenticated Server-Sent Events (SSE) stream for live dashboard updates.

use super::{
    Management,
    devices::serialize::{device_summaries, overview_value, render_presence, render_suggestions},
    enrollment, owner,
};
use crate::http_bridge::ProxyBody;
use crate::identity::OsEntropy;
use crate::owner::ReadSession;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use serde_json::{Map, Value, json};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tokio::time::Instant;

pub(super) const MAX_SSE_SUBSCRIBERS: usize = 8;
const MAX_SSE_LIFETIME: Duration = Duration::from_secs(15 * 60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const DEBOUNCE_INTERVAL: Duration = Duration::from_secs(1);

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct SseBody {
    rx: mpsc::Receiver<Bytes>,
    _permit: OwnedSemaphorePermit,
    _task: AbortOnDrop,
}

impl Body for SseBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn boxed(res: Response<Full<Bytes>>) -> Response<ProxyBody> {
    res.map(|body| body.map_err(|never| match never {}).boxed_unsync())
}

fn unix_now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn build_sse_payload(
    store: &crate::store::Store,
    site: &Management,
    session: &ReadSession,
    now: u64,
) -> Option<String> {
    let overview = overview_value(
        store,
        &site.owner,
        session,
        &site.activity,
        &site.application,
        now,
    )?;
    let metrics = site.metrics.snapshot(
        site.sessions.active_sessions(),
        site.sessions.pending_sessions(),
        now,
    );
    let presence_map = site.sessions.all_presence();
    let mut presence = Map::new();
    for (enrollment, snapshot) in &presence_map {
        presence.insert(enrollment.to_string(), render_presence(Some(snapshot)));
    }
    let mut all_enrollments = store.dashboard_enrollments(session, now, 1024 + 1).ok()?;
    let devices_truncated = all_enrollments.len() > 100;
    all_enrollments.truncate(1024);
    let mut devices = device_summaries(store, &all_enrollments, &presence_map, now)?;
    let pending_review_count = devices
        .iter()
        .filter(|item| {
            item.get("status").and_then(Value::as_str) == Some("pending")
                || item
                    .get("pendingRequests")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n > 0)
        })
        .count() as u64;
    let active_device_count = devices
        .iter()
        .filter(|item| item.get("status").and_then(Value::as_str) == Some("active"))
        .count() as u64;
    devices.truncate(100);
    let suggestions = render_suggestions(
        &site.websocket_hosts,
        &site.tcp_exposure,
        &site.udp_exposure,
        site.reserved.trusted_http_zone(),
    );
    let payload = json!({
        "overview": overview,
        "metrics": metrics,
        "presence": Value::Object(presence),
        "devices": devices,
        "devicesTruncated": devices_truncated,
        "suggestions": suggestions,
        "pendingReviewCount": pending_review_count,
        "activeDeviceCount": active_device_count,
    });
    serde_json::to_string(&payload).ok()
}

fn format_event(event: &str, data: &str) -> Bytes {
    Bytes::from(format!("event: {event}\ndata: {data}\n\n"))
}

pub(super) async fn stream(
    site: &Arc<Management>,
    req: Request<Incoming>,
    shutdown: watch::Receiver<bool>,
) -> Response<ProxyBody> {
    stream_with_config(
        site,
        req,
        shutdown,
        KEEPALIVE_INTERVAL,
        DEBOUNCE_INTERVAL,
        MAX_SSE_LIFETIME,
    )
    .await
}

async fn stream_with_config(
    site: &Arc<Management>,
    req: Request<Incoming>,
    mut shutdown: watch::Receiver<bool>,
    keepalive_interval: Duration,
    debounce_interval: Duration,
    max_lifetime: Duration,
) -> Response<ProxyBody> {
    if req.method() != Method::GET {
        let mut res = enrollment::error(405, "invalid-request");
        res.headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("GET"));
        return boxed(res);
    }
    if req.uri().query().is_some() || req.uri().authority().is_some() {
        return boxed(enrollment::error(404, "not-found"));
    }
    if !owner::no_body(&req) {
        return boxed(enrollment::error(400, "invalid-request"));
    }
    if let Err(err) = owner::check_sec_fetch_site(&req) {
        return boxed(err);
    }
    if let Err(err) = owner::check_optional_origin(&req, site.owner.relying_party().origin()) {
        return boxed(err);
    }
    let Some(cookie) = owner::cookie_token(&req) else {
        return boxed(enrollment::error(401, "unauthorized"));
    };
    if *shutdown.borrow() {
        let mut res = enrollment::error(503, "busy");
        res.headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
        return boxed(res);
    }
    let Some(now) = unix_now() else {
        return boxed(enrollment::error(500, "internal"));
    };

    let site_for_auth = site.clone();
    let auth_result = site
        .database
        .run_value(move |store| {
            let (checked, session_id) = match site_for_auth.owner.authenticate_read_id(
                store,
                Some(&cookie),
                now,
                &mut OsEntropy,
            ) {
                Ok(pair) => pair,
                Err(err) => return Err(owner::owner_status(err)),
            };
            let Some(initial) = build_sse_payload(store, &site_for_auth, &checked.session, now)
            else {
                return Err(enrollment::error(500, "internal"));
            };
            Ok((checked, session_id, initial))
        })
        .await;

    let (checked, session_id, initial_json) = match auth_result {
        Ok(Ok(values)) => values,
        Ok(Err(err_res)) | Err(err_res) => return boxed(err_res),
    };

    let remaining_secs = checked.session.expires_at().saturating_sub(now);
    if remaining_secs == 0 {
        return boxed(enrollment::error(401, "unauthorized"));
    }

    let Ok(permit) = site.sse_subscribers.clone().try_acquire_owned() else {
        let mut res = enrollment::error(503, "busy");
        res.headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
        return boxed(res);
    };

    let (tx, rx) = mpsc::channel(16);
    if tx
        .try_send(format_event("snapshot", &initial_json))
        .is_err()
    {
        return boxed(enrollment::error(500, "internal"));
    }

    let session = Arc::new(checked.session);
    let stream_lifetime = Duration::from_secs(remaining_secs).min(max_lifetime);
    let stream_deadline = Instant::now() + stream_lifetime;
    let site_for_task = site.clone();
    let rotated = checked.rotated;

    let task = tokio::spawn(async move {
        let mut events_rx = site_for_task.metrics.subscribe_events();
        let _ = events_rx.borrow_and_update();
        let mut keepalive = tokio::time::interval(keepalive_interval);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        keepalive.tick().await;

        let mut pending_update = false;
        let mut last_push = Instant::now();
        let debounce_sleep = tokio::time::sleep(Duration::from_secs(86_400));
        tokio::pin!(debounce_sleep);
        let deadline_sleep = tokio::time::sleep_until(stream_deadline);
        tokio::pin!(deadline_sleep);

        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = tx.closed() => break,
                _ = &mut deadline_sleep => break,
                _ = keepalive.tick() => {
                    let Some(tick_now) = unix_now() else {
                        break;
                    };
                    let site_ref = site_for_task.clone();
                    let session_ref = session.clone();
                    let tick_result = site_for_task
                        .database
                        .run_value(move |store| {
                            match site_ref
                                .owner
                                .session_is_active(store, &session_id, tick_now)
                            {
                                Ok(false) => (false, None),
                                Ok(true) => (
                                    true,
                                    build_sse_payload(store, &site_ref, &session_ref, tick_now),
                                ),
                                Err(_) => (true, None),
                            }
                        })
                        .await;
                    let (active, payload) = tick_result.unwrap_or((true, None));
                    if !active {
                        let _ = tx.send(format_event("expired", "{}")).await;
                        break;
                    }
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        break;
                    }
                    if let Some(json_data) = payload {
                        if tx.send(format_event("update", &json_data)).await.is_err() {
                            break;
                        }
                        pending_update = false;
                        last_push = Instant::now();
                    }
                }
                changed = events_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    if last_push.elapsed() >= debounce_interval {
                        if !push_update(&site_for_task, &session, session_id, &tx).await {
                            break;
                        }
                        pending_update = false;
                        last_push = Instant::now();
                    } else if !pending_update {
                        pending_update = true;
                        debounce_sleep.as_mut().reset(last_push + debounce_interval);
                    }
                }
                _ = &mut debounce_sleep, if pending_update => {
                    pending_update = false;
                    if !push_update(&site_for_task, &session, session_id, &tx).await {
                        break;
                    }
                    last_push = Instant::now();
                }
            }
        }
    });

    let body = SseBody {
        rx,
        _permit: permit,
        _task: AbortOnDrop(task),
    }
    .boxed_unsync();

    let mut res = Response::new(body);
    *res.status_mut() = StatusCode::OK;
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        header::HeaderValue::from_static("no"),
    );
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        header::HeaderValue::from_static("same-origin"),
    );
    if let Some(token) = rotated {
        let cookie_str = crate::owner::session_cookie(&token, remaining_secs);
        if let Ok(val) = header::HeaderValue::from_str(&cookie_str) {
            headers.append(header::SET_COOKIE, val);
        }
    }
    res
}

async fn push_update(
    site: &Arc<Management>,
    session: &Arc<ReadSession>,
    session_id: [u8; 16],
    tx: &mpsc::Sender<Bytes>,
) -> bool {
    let Some(now) = unix_now() else {
        return false;
    };
    let site_ref = site.clone();
    let session_ref = session.clone();
    let update = site
        .database
        .run_value(move |store| {
            let active = site_ref
                .owner
                .session_is_active(store, &session_id, now)
                .ok()?;
            if !active {
                return Some(None);
            }
            Some(build_sse_payload(store, &site_ref, &session_ref, now).map(Some))
        })
        .await;
    match update {
        Ok(Some(None)) => {
            let _ = tx.send(format_event("expired", "{}")).await;
            false
        }
        Ok(Some(Some(Some(json_data)))) => {
            tx.send(format_event("update", &json_data)).await.is_ok()
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server::Database;
    use crate::identity::{
        Entropy, EntropyUnavailable, HostIdentity, OwnerKeyCommitment, SEED_LEN, SystemClock,
    };
    use crate::owner::{OwnerAuthority, RelyingParty, SessionToken};
    use crate::session::SessionOwner;
    use crate::store::open_host_state;
    use http_body_util::Empty;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use rusqlite::params;
    use std::convert::Infallible;
    use std::sync::Mutex;

    struct FixedEntropy(u8);
    impl Entropy for FixedEntropy {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
            buf.fill(self.0);
            Ok(())
        }
    }

    fn test_site(name: &str) -> (Arc<Management>, std::path::PathBuf, String, [u8; 16], u64) {
        let dir =
            std::env::temp_dir().join(format!("carrothole-sse-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_dir = dir.join("state");
        let mut state =
            open_host_state(&state_dir, &mut FixedEntropy(7), Duration::from_secs(1)).unwrap();
        let owner_key = HostIdentity::from_seed(&zeroize::Zeroizing::new([9; SEED_LEN])).unwrap();
        let rp = RelyingParty::for_management_host("carrothole.example.com").unwrap();
        let now = unix_now().unwrap();
        let (owner, _) = OwnerAuthority::bootstrap(
            &mut state.store,
            OwnerKeyCommitment::from_public_key(&owner_key.public_key()),
            rp,
            now,
        )
        .unwrap();

        let cred_id = vec![0x42u8; 24];
        let cred_pk = vec![0x24u8; 32];
        let session_id = [0x11u8; 16];
        let mut ent = FixedEntropy(5);
        let token = SessionToken::parse(&"ab".repeat(32)).unwrap();
        let csrf_digest = [0x33u8; 32];
        let rotated_at = now.saturating_sub(crate::owner::SESSION_ROTATE + 10);
        let expires_at = now + 3600;
        let _ = &mut ent;
        state
            .store
            .transaction(|tx| {
                let conn = tx.connection();
                conn.execute(
                    "INSERT INTO owner_credentials (id, algorithm, public_key, sign_count, status, created_at)
                     VALUES (?1, -8, ?2, 0, 'active', ?3)",
                    params![cred_id, cred_pk, now as i64],
                )?;
                conn.execute(
                    "INSERT INTO owner_sessions (id, token_hash, csrf_hash, credential, created_at, last_seen, rotated_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7)",
                    params![
                        session_id.as_slice(),
                        token.digest().as_slice(),
                        csrf_digest.as_slice(),
                        cred_id,
                        now as i64,
                        rotated_at as i64,
                        expires_at as i64,
                    ],
                )?;
                Ok::<_, crate::store::StoreError>(())
            })
            .unwrap();

        let database = Database::new(state.store);
        let sessions = Arc::new(SessionOwner::new(
            database.store.clone(),
            Duration::from_secs(1),
            Box::new(SystemClock),
        ));
        let reserved = crate::policy::Reserved::new(
            crate::policy::Hostname::parse("example.com").unwrap(),
            crate::policy::Hostname::parse("carrothole.example.com").unwrap(),
            Default::default(),
            Default::default(),
        );
        let site = Arc::new(Management {
            metrics: Default::default(),
            provision: None,
            wss: None,
            application: Default::default(),
            application_enabled: false,
            integrated: false,
            activity: Default::default(),
            forward_client_ip: false,
            archive_retention_days: 30,
            websocket_hosts: Default::default(),
            tcp_exposure: Default::default(),
            udp_exposure: Default::default(),
            udp: Default::default(),
            route_jobs: Arc::new(tokio::sync::Semaphore::new(8)),
            owner: Arc::new(owner),
            readers: tokio::sync::Semaphore::new(8),
            sse_subscribers: Arc::new(tokio::sync::Semaphore::new(MAX_SSE_SUBSCRIBERS)),
            pages: Default::default(),
            route_pages: Default::default(),
            identity: Arc::new(state.identity),
            database,
            sessions,
            limiter: Mutex::new(crate::api::PreAuthLimiter::new()),
            started: std::time::Instant::now(),
            host: "carrothole.example.com".into(),
            descriptor: Bytes::new(),
            quic_discovery: None,
            zone: "example.com".into(),
            reserved,
        });
        let cookie = format!("{}={}", crate::owner::SESSION_COOKIE, token.expose());
        (site, dir, cookie, session_id, now)
    }

    async fn connect_sse(
        site: Arc<Management>,
        shutdown: watch::Receiver<bool>,
        req: Request<Empty<Bytes>>,
        keepalive: Duration,
        debounce: Duration,
    ) -> (
        Response<Incoming>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let service = service_fn(move |incoming: Request<Incoming>| {
                let site = site.clone();
                let shutdown = shutdown.clone();
                async move {
                    Ok::<_, Infallible>(
                        stream_with_config(
                            &site,
                            incoming,
                            shutdown,
                            keepalive,
                            debounce,
                            Duration::from_secs(60),
                        )
                        .await,
                    )
                }
            });
            let _ = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let response = sender.send_request(req).await.unwrap();
        (response, server_task, conn_task)
    }

    #[tokio::test]
    async fn sse_authenticates_once_rotates_only_on_connect_and_revokes_on_tick() {
        let (site, dir, cookie, session_id, _) = test_site("non-rotate-revoke");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Missing Origin is permitted on GET when Sec-Fetch-Site is same-origin.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/events")
            .header(header::COOKIE, &cookie)
            .header("sec-fetch-site", "same-origin")
            .body(Empty::new())
            .unwrap();

        let (mut res, server_task, conn_task) = connect_sse(
            site.clone(),
            shutdown_rx.clone(),
            req,
            Duration::from_millis(40),
            Duration::from_millis(20),
        )
        .await;

        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/event-stream; charset=utf-8"
        );
        assert_eq!(
            res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(res.headers().get("x-accel-buffering").unwrap(), "no");
        assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(res.headers().get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(
            res.headers().get("cross-origin-resource-policy").unwrap(),
            "same-origin"
        );
        // Connect rotated the stale session token and emitted Set-Cookie once.
        let set_cookie = res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(set_cookie.starts_with(crate::owner::SESSION_COOKIE));

        // Initial frame must be event: snapshot.
        let first = res.body_mut().frame().await.unwrap().unwrap();
        let first_text = std::str::from_utf8(first.data_ref().unwrap()).unwrap();
        assert!(first_text.starts_with("event: snapshot\ndata: "));
        let data_json: Value = serde_json::from_str(
            first_text
                .strip_prefix("event: snapshot\ndata: ")
                .unwrap()
                .trim(),
        )
        .unwrap();
        assert!(data_json.get("overview").is_some());
        assert!(data_json.get("metrics").is_some());
        assert!(data_json.get("presence").is_some());
        assert!(data_json.get("devices").unwrap().is_array());
        assert_eq!(data_json.get("devicesTruncated").unwrap(), false);
        assert!(data_json.get("suggestions").unwrap().is_object());
        assert_eq!(data_json.get("pendingReviewCount").unwrap(), 0);
        assert_eq!(data_json.get("activeDeviceCount").unwrap(), 0);

        // Capture token_hash after connect rotation, then wait through an idle keepalive tick.
        let hash_after_connect: Vec<u8> = site
            .database
            .store
            .lock()
            .unwrap()
            .reader()
            .query_row(
                "SELECT token_hash FROM owner_sessions WHERE id = ?1",
                [session_id.as_slice()],
                |r| r.get(0),
            )
            .unwrap();

        let keepalive_frame = tokio::time::timeout(Duration::from_secs(2), res.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            keepalive_frame.data_ref().unwrap().as_ref(),
            b": keepalive\n\n"
        );

        let idle_update_frame =
            tokio::time::timeout(Duration::from_secs(2), res.body_mut().frame())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        let idle_update_text = std::str::from_utf8(idle_update_frame.data_ref().unwrap()).unwrap();
        assert!(idle_update_text.starts_with("event: update\ndata: "));
        let idle_json: Value = serde_json::from_str(
            idle_update_text
                .strip_prefix("event: update\ndata: ")
                .unwrap()
                .trim(),
        )
        .unwrap();
        assert!(idle_json.get("metrics").is_some());
        assert!(idle_json.get("devices").unwrap().is_array());
        assert_eq!(idle_json.get("pendingReviewCount").unwrap(), 0);

        let hash_after_keepalive: Vec<u8> = site
            .database
            .store
            .lock()
            .unwrap()
            .reader()
            .query_row(
                "SELECT token_hash FROM owner_sessions WHERE id = ?1",
                [session_id.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            hash_after_connect, hash_after_keepalive,
            "SSE keepalive must never rotate token_hash"
        );

        // State change emits debounced event: update.
        site.metrics.notify_event();
        let update_frame = tokio::time::timeout(Duration::from_secs(2), res.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let update_text = std::str::from_utf8(update_frame.data_ref().unwrap()).unwrap();
        assert!(update_text.starts_with("event: update\ndata: "));

        // Deleting the session mid-stream causes the next tick to emit event: expired and close.
        site.database
            .store
            .lock()
            .unwrap()
            .reader()
            .execute(
                "DELETE FROM owner_sessions WHERE id = ?1",
                [session_id.as_slice()],
            )
            .unwrap();

        let mut saw_expired = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(1), res.body_mut().frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref()
                        && std::str::from_utf8(data)
                            .unwrap_or("")
                            .contains("event: expired")
                    {
                        saw_expired = true;
                    }
                }
                Ok(None) => break,
                _ => break,
            }
        }
        assert!(saw_expired, "revoked session must emit event: expired");

        drop(shutdown_tx);
        let _ = server_task.await;
        let _ = conn_task.await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn sse_enforces_subscriber_cap_security_checks_and_shutdown_drain() {
        let (site, dir, cookie, _, _) = test_site("cap-and-shutdown");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Reject cross-site Sec-Fetch-Site and wrong Origin.
        for (origin, sec_fetch, expected_status) in [
            (Some("https://evil.example"), None, StatusCode::FORBIDDEN),
            (None, Some("cross-site"), StatusCode::FORBIDDEN),
        ] {
            let mut builder = Request::builder()
                .method(Method::GET)
                .uri("/api/v1/owner/events")
                .header(header::COOKIE, &cookie);
            if let Some(o) = origin {
                builder = builder.header(header::ORIGIN, o);
            }
            if let Some(s) = sec_fetch {
                builder = builder.header("sec-fetch-site", s);
            }
            let (res, server_task, conn_task) = connect_sse(
                site.clone(),
                shutdown_rx.clone(),
                builder.body(Empty::new()).unwrap(),
                Duration::from_secs(15),
                Duration::from_secs(1),
            )
            .await;
            assert_eq!(res.status(), expected_status);
            let _ = server_task.await;
            let _ = conn_task.await;
        }

        // Reject non-GET, query string, and body.
        for (method, uri, content_len, expected) in [
            (
                Method::POST,
                "/api/v1/owner/events",
                None,
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (
                Method::GET,
                "/api/v1/owner/events?x=1",
                None,
                StatusCode::NOT_FOUND,
            ),
            (
                Method::GET,
                "/api/v1/owner/events",
                Some("1"),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let mut builder = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, &cookie);
            if let Some(len) = content_len {
                builder = builder.header(header::CONTENT_LENGTH, len);
            }
            let (res, server_task, conn_task) = connect_sse(
                site.clone(),
                shutdown_rx.clone(),
                builder.body(Empty::new()).unwrap(),
                Duration::from_secs(15),
                Duration::from_secs(1),
            )
            .await;
            assert_eq!(res.status(), expected);
            let _ = server_task.await;
            let _ = conn_task.await;
        }

        // Open MAX_SSE_SUBSCRIBERS (8) concurrent streams; 9th must get 503 + Retry-After: 5.
        let mut active = Vec::new();
        let mut current_cookie = cookie.clone();
        for _ in 0..MAX_SSE_SUBSCRIBERS {
            let req = Request::builder()
                .method(Method::GET)
                .uri("/api/v1/owner/events")
                .header(header::COOKIE, &current_cookie)
                .body(Empty::new())
                .unwrap();
            let pair = connect_sse(
                site.clone(),
                shutdown_rx.clone(),
                req,
                Duration::from_secs(15),
                Duration::from_secs(1),
            )
            .await;
            assert_eq!(pair.0.status(), StatusCode::OK);
            if let Some(rotated_cookie) = pair.0.headers().get(header::SET_COOKIE) {
                current_cookie = rotated_cookie
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_owned();
            }
            active.push(pair);
        }

        let ninth_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/events")
            .header(header::COOKIE, &current_cookie)
            .body(Empty::new())
            .unwrap();
        let (ninth_res, ninth_srv, ninth_conn) = connect_sse(
            site.clone(),
            shutdown_rx.clone(),
            ninth_req,
            Duration::from_secs(15),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(ninth_res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(ninth_res.headers().get(header::RETRY_AFTER).unwrap(), "5");
        let _ = ninth_srv.await;
        let _ = ninth_conn.await;

        // Shutdown closes all 8 active streams immediately.
        shutdown_tx.send_replace(true);
        for (mut res, srv, conn) in active {
            let ended = tokio::time::timeout(Duration::from_secs(1), async {
                while let Some(Ok(_)) = res.body_mut().frame().await {}
            })
            .await;
            assert!(ended.is_ok(), "SSE stream must close promptly on shutdown");
            let _ = srv.await;
            let _ = conn.await;
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn sse_payload_includes_devices_and_pending_review_counts() {
        let (site, dir, cookie, _, now) = test_site("devices-counts");
        let enr_pending = crate::identity::EnrollmentId([0xa1; 16]);
        let enr_active_req = crate::identity::EnrollmentId([0xa2; 16]);
        let enr_active_idle = crate::identity::EnrollmentId([0xa3; 16]);
        let dev1 = HostIdentity::from_seed(&zeroize::Zeroizing::new([21; SEED_LEN]))
            .unwrap()
            .public_key();
        let dev2 = HostIdentity::from_seed(&zeroize::Zeroizing::new([22; SEED_LEN]))
            .unwrap()
            .public_key();
        let dev3 = HostIdentity::from_seed(&zeroize::Zeroizing::new([23; SEED_LEN]))
            .unwrap()
            .public_key();
        let grant_id = [0x51u8; 16];
        let req_id = [0x61u8; 16];
        let req_digest = [0x71u8; 32];

        site.database
            .store
            .lock()
            .unwrap()
            .transaction(|tx| {
                let conn = tx.connection();
                conn.execute(
                    "INSERT INTO enrollments (id, public_key, label, status, created_at, expires_at, revision)
                     VALUES (?1, ?2, 'new-laptop', 'pending', ?3, ?4, 0)",
                    params![
                        enr_pending.as_bytes().as_slice(),
                        dev1.as_bytes().as_slice(),
                        now as i64,
                        (now + 600) as i64,
                    ],
                )?;
                conn.execute(
                    "INSERT INTO enrollments (id, public_key, label, status, created_at, revision)
                     VALUES (?1, ?2, 'app-box', 'active', ?3, 1)",
                    params![
                        enr_active_req.as_bytes().as_slice(),
                        dev2.as_bytes().as_slice(),
                        now as i64,
                    ],
                )?;
                conn.execute(
                    "INSERT INTO enrollments (id, public_key, label, status, created_at, revision)
                     VALUES (?1, ?2, 'idle-box', 'active', ?3, 1)",
                    params![
                        enr_active_idle.as_bytes().as_slice(),
                        dev3.as_bytes().as_slice(),
                        now as i64,
                    ],
                )?;
                conn.execute(
                    "INSERT INTO grants (id, enrollment, revision, status, protocol, hostname,
                         consent, private_network, persistent, max_lifetime, quota, created_at, expires_at)
                     VALUES (?1, ?2, 1, 'active', 'http', 'app.example.com', 'confirm', 0, 0, 3600, 1, ?3, ?4)",
                    params![
                        grant_id.as_slice(),
                        enr_active_req.as_bytes().as_slice(),
                        now as i64,
                        (now + 3600) as i64,
                    ],
                )?;
                conn.execute(
                    "INSERT INTO route_requests (id, digest, enrollment, grant_id, operation, intent,
                         policy_revision, protocol, hostname, scheme, address, port, private_network,
                         persistent, lifetime, status, created_at, confirm_by, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?1, ?2, 1, 'http', 'app.example.com', 'http',
                         x'7f000001', 8080, 0, 0, 3600, 'awaiting', ?5, ?6, ?7)",
                    params![
                        req_id.as_slice(),
                        req_digest.as_slice(),
                        enr_active_req.as_bytes().as_slice(),
                        grant_id.as_slice(),
                        now as i64,
                        (now + 600) as i64,
                        (now + 3600) as i64,
                    ],
                )?;
                Ok::<_, crate::store::StoreError>(())
            })
            .unwrap();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/events")
            .header(header::COOKIE, &cookie)
            .header("sec-fetch-site", "same-origin")
            .body(Empty::new())
            .unwrap();
        let (mut res, server_task, conn_task) = connect_sse(
            site.clone(),
            shutdown_rx,
            req,
            Duration::from_secs(15),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get("x-accel-buffering").unwrap(), "no");

        let mut first_text = String::new();
        while !first_text.ends_with("\n\n") {
            let chunk = tokio::time::timeout(Duration::from_secs(2), res.body_mut().frame())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            first_text.push_str(std::str::from_utf8(chunk.data_ref().unwrap()).unwrap());
        }
        let data_json: Value = serde_json::from_str(
            first_text
                .strip_prefix("event: snapshot\ndata: ")
                .unwrap()
                .trim(),
        )
        .unwrap();
        assert_eq!(data_json["devices"].as_array().unwrap().len(), 3);
        assert_eq!(data_json["devicesTruncated"], false);
        assert_eq!(data_json["pendingReviewCount"], 2);
        assert_eq!(data_json["activeDeviceCount"], 2);
        assert!(data_json["suggestions"]["http"].is_array());
        assert!(data_json["suggestions"]["tcp"].is_array());
        assert!(data_json["suggestions"]["udp"].is_array());

        drop(res);
        drop(_shutdown_tx);
        let _ = server_task.await;
        let _ = conn_task.await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
