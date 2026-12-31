//! Every read and continuation authenticates again. A cursor selects only a bounded,
//! immutable snapshot held by this process and expires after one minute.

mod commands;
pub(super) mod serialize;

use commands::{ArchiveInput, Command, CreateGrantInput, WriteInput, command, create_grant};
use serialize::{
    activity_page, device_summaries, overview, render_grant, render_route_request,
    render_suggestions,
};

use super::{
    Management,
    enrollment::{decode, error, render, reply},
    owner,
};
use crate::{
    identity::{EnrollmentId, OsEntropy, hex},
    owner::{SessionToken, session_cookie},
    policy::PolicyError,
};
use bytes::Bytes;
use http::{Method, Request, Response, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(super) type Output = Response<Full<Bytes>>;
const LIST: &str = "/api/v1/owner/enrollments";
const ACTIVITY: &str = "/api/v1/owner/activity";
const METRICS: &str = "/api/v1/owner/metrics";
pub(super) const START: &str = "/api/v1/owner/commands/challenges";
const ITEMS: usize = 1024;
const SNAPSHOTS: usize = 8;
const ROUTE_SNAPSHOTS: usize = 4;
const MAX_ROUTE_SNAPSHOT_ITEMS: usize = 4_352;
const TTL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Pages(Vec<Snapshot>);
struct Snapshot {
    born: Instant,
    tag: String,
    next: String,
    offset: usize,
    filter: Option<String>,
    items: Vec<Value>,
}
fn opaque() -> Option<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(hex(&bytes))
}
pub(super) fn invalid() -> Output {
    error(400, "invalid-request")
}
pub(super) fn internal() -> Output {
    error(500, "internal")
}

#[derive(Default)]
struct Query {
    limit: Option<usize>,
    status: Option<String>,
    token: Option<String>,
}
impl Query {
    fn parse(raw: Option<&str>) -> Option<Self> {
        let mut query = Self::default();
        if let Some(raw) = raw {
            for pair in raw.split('&') {
                let (name, value) = pair.split_once('=')?;
                match name {
                    "limit"
                        if query.limit.is_none() && value.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        let n = value.parse().ok()?;
                        if !(1..=100).contains(&n) {
                            return None;
                        }
                        query.limit = Some(n)
                    }
                    "status"
                        if query.status.is_none()
                            && matches!(value, "pending" | "expired" | "active" | "revoked") =>
                    {
                        query.status = Some(value.to_owned())
                    }
                    "pageToken" if query.token.is_none() && decode::<16>(value).is_some() => {
                        query.token = Some(value.to_owned())
                    }
                    _ => return None,
                }
            }
        }
        Some(query)
    }
}
impl Pages {
    fn page(
        &mut self,
        query: Query,
        suggestions: &Value,
        load: impl FnOnce() -> Option<Vec<Value>>,
    ) -> Output {
        self.0.retain(|entry| entry.born.elapsed() < TTL);
        let Some(next) = opaque() else {
            return internal();
        };
        let mut snapshot = if let Some(token) = query.token {
            let Some(index) = self
                .0
                .iter()
                .position(|s| s.next == token && s.filter == query.status)
            else {
                return invalid();
            };
            self.0.swap_remove(index)
        } else {
            let Some(tag) = opaque() else {
                return internal();
            };
            let Some(mut items) = load() else {
                return internal();
            };
            if items.len() > ITEMS {
                return error(503, "busy");
            }
            if let Some(status) = &query.status {
                items.retain(|i| i["status"] == *status);
            }
            Snapshot {
                born: Instant::now(),
                tag,
                next: String::new(),
                offset: 0,
                filter: query.status,
                items,
            }
        };
        let end = (snapshot.offset + query.limit.unwrap_or(50)).min(snapshot.items.len());
        let more = end < snapshot.items.len();
        let body = json!({"suggestions":suggestions,"items":snapshot.items[snapshot.offset..end],"snapshot":snapshot.tag,"nextPageToken":more.then_some(&next)});
        if more {
            if self.0.len() >= SNAPSHOTS {
                return error(503, "busy");
            }
            snapshot.offset = end;
            snapshot.next = next;
            self.0.push(snapshot);
        }
        reply(200, body)
    }
}

#[derive(Default)]
pub(super) struct RoutePages(Vec<RouteSnapshot>);
struct RouteSnapshot {
    born: Instant,
    tag: String,
    next: String,
    enrollment: String,
    limit: usize,
    offset: usize,
    items: Vec<Value>,
}

#[derive(Default)]
struct RouteQuery {
    limit: Option<usize>,
    token: Option<String>,
}

impl RouteQuery {
    fn parse(raw: Option<&str>) -> Option<Self> {
        let mut query = Self::default();
        if let Some(raw) = raw {
            for pair in raw.split('&') {
                let (name, value) = pair.split_once('=')?;
                match name {
                    "limit"
                        if query.limit.is_none() && value.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        let limit = value.parse().ok()?;
                        if !(1..=100).contains(&limit) {
                            return None;
                        }
                        query.limit = Some(limit);
                    }
                    "pageToken" if query.token.is_none() && decode::<16>(value).is_some() => {
                        query.token = Some(value.to_owned());
                    }
                    _ => return None,
                }
            }
        }
        Some(query)
    }
}

impl RoutePages {
    fn page(
        &mut self,
        enrollment: &EnrollmentId,
        query: RouteQuery,
        load: impl FnOnce() -> Option<Vec<Value>>,
    ) -> Output {
        self.0.retain(|entry| entry.born.elapsed() < TTL);
        let enrollment = enrollment.to_string();
        let limit = query.limit.unwrap_or(50);
        let Some(next) = opaque() else {
            return internal();
        };
        let mut snapshot =
            if let Some(token) = query.token {
                let Some(index) = self.0.iter().position(|s| {
                    s.next == token && s.enrollment == enrollment && s.limit == limit
                }) else {
                    return invalid();
                };
                self.0.swap_remove(index)
            } else {
                let Some(tag) = opaque() else {
                    return internal();
                };
                let Some(items) = load() else {
                    return internal();
                };
                if items.len() > MAX_ROUTE_SNAPSHOT_ITEMS {
                    return error(503, "busy");
                }
                RouteSnapshot {
                    born: Instant::now(),
                    tag,
                    next: String::new(),
                    enrollment,
                    limit,
                    offset: 0,
                    items,
                }
            };
        let end = (snapshot.offset + limit).min(snapshot.items.len());
        let more = end < snapshot.items.len();
        let body = json!({
            "items":snapshot.items[snapshot.offset..end],
            "snapshot":snapshot.tag,
            "nextPageToken":more.then_some(&next)
        });
        if more {
            if self.0.len() >= ROUTE_SNAPSHOTS {
                return error(503, "busy");
            }
            snapshot.offset = end;
            snapshot.next = next;
            self.0.push(snapshot);
        }
        reply(200, body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ActivityQuery {
    pub limit: usize,
    pub offset: usize,
    pub actor: Option<String>,
    pub q: Option<String>,
}

impl Default for ActivityQuery {
    fn default() -> Self {
        Self {
            limit: 25,
            offset: 0,
            actor: None,
            q: None,
        }
    }
}

fn decode_activity_search(raw: &str) -> Option<String> {
    if raw.len() > 64 * 3 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len().min(64));
    let mut i = 0;
    while i < bytes.len() {
        let byte = if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            i += 3;
            (hi << 4) | lo
        } else {
            let b = bytes[i];
            i += 1;
            b
        };
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')) {
            return None;
        }
        if decoded.len() >= 64 {
            return None;
        }
        decoded.push(byte);
    }
    String::from_utf8(decoded).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl ActivityQuery {
    pub(super) fn parse(raw: Option<&str>) -> Option<Self> {
        let mut query = Self::default();
        let mut seen_limit = false;
        let mut seen_offset = false;
        let mut seen_actor = false;
        let mut seen_q = false;
        if let Some(raw) = raw {
            for pair in raw.split('&') {
                let (name, value) = pair.split_once('=')?;
                match name {
                    "limit"
                        if !seen_limit
                            && !value.is_empty()
                            && value.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        let n = value.parse::<usize>().ok()?;
                        if !(1..=100).contains(&n) {
                            return None;
                        }
                        query.limit = n;
                        seen_limit = true;
                    }
                    "offset"
                        if !seen_offset
                            && !value.is_empty()
                            && value.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        let n = value.parse::<usize>().ok()?;
                        if n > 10_000 {
                            return None;
                        }
                        query.offset = n;
                        seen_offset = true;
                    }
                    "actor"
                        if !seen_actor && matches!(value, "owner-key" | "passkey" | "device") =>
                    {
                        query.actor = Some(value.to_owned());
                        seen_actor = true;
                    }
                    "q" if !seen_q => {
                        let decoded = decode_activity_search(value)?;
                        if !decoded.is_empty() {
                            query.q = Some(decoded);
                        }
                        seen_q = true;
                    }
                    _ => return None,
                }
            }
        }
        Some(query)
    }
}

pub(super) fn policy_error(failure: PolicyError) -> Output {
    match failure {
        PolicyError::NotFound => error(404, "not-found"),
        PolicyError::Expired => error(410, "expired"),
        PolicyError::WrongAction | PolicyError::WrongSubject | PolicyError::SignerRevoked => {
            error(403, "unauthorized")
        }
        PolicyError::StaleRevision
        | PolicyError::AlreadyDecided
        | PolicyError::Revoked
        | PolicyError::NotActive
        | PolicyError::ClockJump => error(409, "conflict"),
        _ => internal(),
    }
}

fn rotated(mut result: Output, token: Option<SessionToken>, remaining: u64) -> Output {
    if let Some(token) = token
        && let Ok(value) = header::HeaderValue::from_str(&session_cookie(&token, remaining))
    {
        result.headers_mut().insert(header::SET_COOKIE, value);
    }
    result
}

pub(super) async fn handle(site: &Arc<Management>, req: Request<Incoming>) -> Output {
    if let Err(response) = owner::check_sec_fetch_site(&req) {
        return response;
    }
    let Some(cookie) = owner::cookie_token(&req) else {
        return error(401, "unauthorized");
    };
    let path = req.uri().path().to_owned();
    let query_text = req.uri().query().map(str::to_owned);
    let route_list =
        path.starts_with("/api/v1/owner/enrollments/") && path.ends_with("/route-requests");
    let grants_list = path.starts_with("/api/v1/owner/enrollments/") && path.ends_with("/grants");
    let allows_query = req.method() == Method::GET
        && (path == LIST || route_list || grants_list || path == ACTIVITY);
    if req.uri().query().is_some() && !allows_query {
        return invalid();
    }
    let include_ended_grants = if grants_list {
        match req.uri().query() {
            None | Some("includeEnded=false") => false,
            Some("includeEnded=true") => true,
            _ => return invalid(),
        }
    } else {
        false
    };
    let (query, activity_query) = if path == ACTIVITY {
        let Some(aq) = ActivityQuery::parse(req.uri().query()) else {
            return invalid();
        };
        (None, Some(aq))
    } else if route_list || grants_list {
        (None, None)
    } else {
        let Some(query) = Query::parse(req.uri().query()) else {
            return invalid();
        };
        (Some(query), None)
    };
    let write = if req.method() == Method::POST {
        if !owner::json_body(&req) {
            return invalid();
        }
        let Some(origin) = owner::has_single_header(&req, header::ORIGIN).map(str::to_owned) else {
            return error(403, "wrong-origin");
        };
        let Some(csrf) =
            owner::has_single_header(&req, header::HeaderName::from_static("x-carrothole-csrf"))
                .map(str::to_owned)
        else {
            return error(403, "csrf");
        };
        let Ok(Ok(body)) = tokio::time::timeout(
            Duration::from_secs(5),
            Limited::new(req.into_body(), 32768).collect(),
        )
        .await
        else {
            return invalid();
        };
        let body = body.to_bytes();
        let input = if path.ends_with("/grants") {
            serde_json::from_slice::<CreateGrantInput>(&body)
                .ok()
                .map(WriteInput::CreateGrant)
        } else if path.ends_with("/archive") {
            serde_json::from_slice::<ArchiveInput>(&body)
                .ok()
                .map(WriteInput::Archive)
        } else {
            serde_json::from_slice::<Command>(&body)
                .ok()
                .map(WriteInput::Command)
        };
        let Some(input) = input else { return invalid() };
        Some((origin, csrf, input))
    } else if req.method() == Method::GET && owner::no_body(&req) {
        None
    } else {
        return invalid();
    };

    let stopped_route_id = if write.is_some() {
        path.strip_prefix("/api/v1/owner/route-requests/")
            .and_then(|s| s.strip_suffix("/stop"))
            .and_then(crate::policy::RequestId::parse)
    } else {
        None
    };
    let is_mutation = write.is_some() && path != START;
    let authority = site.owner.clone();
    let archive_retention_days = site.archive_retention_days;
    let activity = site.activity.clone();
    let registry = site.application.clone();
    let reserved = site.reserved.clone();
    let site_for_metrics = if path == METRICS {
        Some(site.clone())
    } else {
        None
    };
    let presence = if path == LIST {
        Some(site.sessions.all_presence())
    } else {
        None
    };
    let suggestions = if path == LIST {
        render_suggestions(
            &site.websocket_hosts,
            &site.tcp_exposure,
            &site.udp_exposure,
            reserved.trusted_http_zone(),
        )
    } else {
        Value::Null
    };
    let pages: Arc<Mutex<Pages>> = site.pages.clone();
    let route_pages: Arc<Mutex<RoutePages>> = site.route_pages.clone();
    let response = site
        .database
        .run(move |store| {
            let Ok(clock) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                return internal();
            };
            let now = clock.as_secs();

            if let Some((origin, csrf, input)) = write {
                let checked = match authority.authenticate_write(
                    store,
                    Some(&cookie),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(c) => c,
                    Err(e) => return owner::owner_status(e),
                };
                let output = match input {
                    WriteInput::Command(input) => command(
                        &authority,
                        store,
                        &checked.session,
                        &path,
                        input,
                        &reserved,
                        now,
                    ),
                    WriteInput::CreateGrant(input) => {
                        let Some(id) = path
                            .strip_prefix("/api/v1/owner/enrollments/")
                            .and_then(|s| s.strip_suffix("/grants"))
                            .and_then(EnrollmentId::parse)
                        else {
                            return invalid();
                        };
                        create_grant(
                            &authority,
                            store,
                            &checked.session,
                            &id,
                            input,
                            &reserved,
                            now,
                        )
                    }
                    WriteInput::Archive(input) => {
                        if let Some(id) = path
                            .strip_prefix("/api/v1/owner/enrollments/")
                            .and_then(|s| s.strip_suffix("/archive"))
                            .and_then(EnrollmentId::parse)
                        {
                            match store.set_enrollment_archived(
                                &checked.session,
                                &id,
                                input.archived,
                                now,
                            ) {
                                Ok(view) => reply(200, render(&view)),
                                Err(err) => policy_error(err),
                            }
                        } else if let Some(id) = path
                            .strip_prefix("/api/v1/owner/grants/")
                            .and_then(|s| s.strip_suffix("/archive"))
                            .and_then(crate::policy::GrantId::parse)
                        {
                            match store.set_grant_archived(
                                &checked.session,
                                &id,
                                input.archived,
                                now,
                            ) {
                                Ok(view) => reply(200, render_grant(&view)),
                                Err(err) => policy_error(err),
                            }
                        } else if let Some(id) = path
                            .strip_prefix("/api/v1/owner/route-requests/")
                            .and_then(|s| s.strip_suffix("/archive"))
                            .and_then(crate::policy::RequestId::parse)
                        {
                            match store.set_route_request_archived(
                                &checked.session,
                                &id,
                                input.archived,
                                now,
                            ) {
                                Ok(view) => reply(200, render_route_request(&view)),
                                Err(err) => policy_error(err),
                            }
                        } else {
                            invalid()
                        }
                    }
                };
                return rotated(
                    output,
                    checked.rotated,
                    checked.session.expires_at().saturating_sub(now),
                );
            }
            let checked = match authority.authenticate(store, Some(&cookie), now, &mut OsEntropy) {
                Ok(c) => c,
                Err(e) => return owner::owner_status(e),
            };
            let output = if path == "/api/v1/owner/overview" {
                overview(
                    store,
                    &authority,
                    &checked.session,
                    &activity,
                    &registry,
                    archive_retention_days,
                    now,
                )
            } else if path == METRICS {
                match site_for_metrics {
                    Some(site_ref) => {
                        let snapshot = site_ref.metrics.snapshot(
                            site_ref.sessions.active_sessions(),
                            site_ref.sessions.pending_sessions(),
                            now,
                        );
                        match serde_json::to_value(snapshot) {
                            Ok(body) => reply(200, body),
                            Err(_) => internal(),
                        }
                    }
                    None => internal(),
                }
            } else if path == ACTIVITY {
                match activity_query
                    .as_ref()
                    .and_then(|q| activity_page(store, q))
                {
                    Some(body) => reply(200, body),
                    None => internal(),
                }
            } else if path == LIST {
                let (Some(query), Some(presence)) = (query, presence) else {
                    return invalid();
                };
                match pages.lock() {
                    Ok(mut pages) => pages.page(query, &suggestions, || {
                        store
                            .dashboard_enrollments(&checked.session, now, ITEMS + 1)
                            .ok()
                            .and_then(|items| device_summaries(store, &items, &presence, now))
                    }),
                    Err(_) => internal(),
                }
            } else if route_list {
                let Some(route_query) = RouteQuery::parse(query_text.as_deref()) else {
                    return invalid();
                };
                let Some(id) = path
                    .strip_prefix("/api/v1/owner/enrollments/")
                    .and_then(|s| s.strip_suffix("/route-requests"))
                    .and_then(EnrollmentId::parse)
                else {
                    return invalid();
                };
                match store.dashboard_enrollment(&checked.session, &id, now) {
                    Err(crate::store::EnrollmentError::NotFound) => error(404, "not-found"),
                    Err(_) => internal(),
                    Ok(_) => match route_pages.lock() {
                        Ok(mut pages) => pages.page(&id, route_query, || {
                            store
                                .dashboard_route_requests(&checked.session, &id, now)
                                .ok()
                                .map(|items| items.iter().map(render_route_request).collect())
                        }),
                        Err(_) => internal(),
                    },
                }
            } else if let Some(id) = path
                .strip_prefix("/api/v1/owner/enrollments/")
                .and_then(|s| s.strip_suffix("/grants"))
                .and_then(EnrollmentId::parse)
            {
                match store.dashboard_grants_with_ended(
                    &checked.session,
                    &id,
                    include_ended_grants,
                    now,
                ) {
                    Ok(grants) => {
                        reply(200, Value::Array(grants.iter().map(render_grant).collect()))
                    }
                    Err(PolicyError::NotFound) => error(404, "not-found"),
                    Err(_) => internal(),
                }
            } else if let Some(id) = path
                .strip_prefix("/api/v1/owner/enrollments/")
                .and_then(EnrollmentId::parse)
            {
                match store.dashboard_enrollment(&checked.session, &id, now) {
                    Ok(item) => reply(200, render(&item)),
                    Err(crate::store::EnrollmentError::NotFound) => error(404, "not-found"),
                    Err(_) => internal(),
                }
            } else {
                error(404, "not-found")
            };
            rotated(
                output,
                checked.rotated,
                checked.session.expires_at().saturating_sub(now),
            )
        })
        .await;
    if is_mutation && response.status().is_success() {
        if let Some(id) = stopped_route_id {
            site.metrics.cancel_route(&id);
            let _ = crate::api::server::application::retire_disconnected(site).await;
        }
        site.metrics.notify_event();
    }
    response
}

/// Only the worker holds a strong entry. Neither dashboard reads nor durable
/// reservations can keep a listener or a session alive.
#[derive(Default)]
pub(super) struct Activity(
    Mutex<std::collections::HashMap<crate::policy::RequestId, std::sync::Weak<Worker>>>,
);

pub(super) struct Worker {
    session: std::sync::Weak<crate::session::SessionHandle>,
    cancel: crate::quic::CancelToken,
    deadline: tokio::sync::watch::Receiver<tokio::time::Instant>,
    until: u64,
}

impl Activity {
    pub(super) fn track(
        &self,
        auth: &crate::policy::Authorization,
        session: &Arc<crate::session::SessionHandle>,
        cancel: &crate::quic::CancelToken,
        deadline: tokio::sync::watch::Receiver<tokio::time::Instant>,
    ) -> Arc<Worker> {
        let worker = Arc::new(Worker {
            session: Arc::downgrade(session),
            cancel: cancel.clone(),
            deadline,
            until: auth.expires_at(),
        });
        if let Ok(mut map) = self.0.lock() {
            map.retain(|_, entry| entry.strong_count() > 0);
            map.insert(*auth.request(), Arc::downgrade(&worker));
        }
        worker
    }

    pub(super) fn serving(
        &self,
        request: crate::policy::RequestId,
        generation: Option<u64>,
        now: u64,
    ) -> bool {
        let Some(worker) = self
            .0
            .lock()
            .ok()
            .and_then(|map| map.get(&request)?.upgrade())
        else {
            return false;
        };
        !worker.cancel.is_cancelled()
            && now < worker.until
            && tokio::time::Instant::now() < *worker.deadline.borrow()
            && worker.session.upgrade().is_some_and(|session| {
                session.is_current() && Some(session.generation().get()) == generation
            })
    }
}

#[cfg(test)]
mod tests {
    use super::commands::{Command, initial_grants};
    use super::serialize::{overview_value, render_suggestions};
    use super::*;
    use crate::owner::OwnerAuthority;
    use crate::policy::{GrantScope, PortRange};
    use http_body_util::BodyExt;

    #[test]
    fn enrollment_suggestions_report_each_truncated_list() {
        use crate::config::PortExposure;

        let limit = crate::policy::MAX_INITIAL_GRANTS;
        let hosts = |count| (0..count).map(|n| format!("app{n}.example.com")).collect();
        let ports = |count| PortExposure::Public((31000..).take(count).collect());

        assert_eq!(
            render_suggestions(&hosts(limit), &ports(limit), &ports(limit), None)["truncated"],
            false
        );
        for (http, tcp, udp, kind) in [
            (limit + 1, limit, limit, "http"),
            (limit, limit + 1, limit, "tcp"),
            (limit, limit, limit + 1, "udp"),
        ] {
            let suggestions = render_suggestions(&hosts(http), &ports(tcp), &ports(udp), None);
            assert_eq!(suggestions["truncated"], true);
            assert_eq!(suggestions[kind].as_array().unwrap().len(), limit);
        }
    }

    #[test]
    fn enrollment_permission_input_is_bounded_and_strict() {
        let grant = json!({"scope":{"protocol":"tcp","ports":{"first":31001,"last":31001}},
            "consent":"automatic","privateNetwork":false,"persistent":true,
            "maxLifetimeSeconds":3600,"quota":1,"expiresAt":1800000000});
        let parse = |values: Vec<Value>| {
            let input: Command = serde_json::from_value(json!({"verifier":"passkey",
                "action":"enrollment.approve","subject":"00","expectedRevision":0,
                "initialGrants":values}))
            .ok()?;
            initial_grants(&input.initial_grants)
        };
        let parsed = parse(vec![grant.clone()]).unwrap();
        assert_eq!(
            parsed[0].scope,
            GrantScope::Tcp(PortRange::new(31001, 31001).unwrap())
        );
        assert!(parsed[0].persistent);
        assert!(parse(vec![grant.clone(); 17]).is_none());
        let mut bad = grant;
        bad["permission"] = json!("all");
        assert!(parse(vec![bad]).is_none());
    }

    #[tokio::test]
    async fn snapshots_are_immutable_query_bound_and_single_use() {
        let mut pages = Pages::default();
        for bad in [
            "limit=0",
            "limit=101",
            "limit=1&limit=2",
            "status=bogus",
            "pageToken=guess",
            "limit=2&extra=1",
        ] {
            assert!(Query::parse(Some(bad)).is_none());
        }
        let query = Query::parse(Some("limit=1&status=active")).unwrap();
        let reply = pages.page(query, &Value::Null, || {
            Some(vec![
                json!({"id":1,"status":"active"}),
                json!({"id":2,"status":"active"}),
            ])
        });
        let first: Value =
            serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let token = first["nextPageToken"].as_str().unwrap();
        let query = |filter: &str| {
            Query::parse(Some(&format!("pageToken={token}&status={filter}"))).unwrap()
        };
        assert_eq!(
            pages
                .page(query("pending"), &Value::Null, || panic!())
                .status(),
            400
        );
        let reply = pages.page(query("active"), &Value::Null, || panic!());
        let next: Value =
            serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(first["snapshot"], next["snapshot"]);
        assert_eq!(next["items"][0]["id"], 2);
        assert!(next["nextPageToken"].is_null());
        assert_eq!(
            pages
                .page(query("active"), &Value::Null, || panic!())
                .status(),
            400
        );
    }

    #[test]
    fn activity_query_validates_bounds_and_safe_search_characters() {
        assert_eq!(
            ActivityQuery::parse(None),
            Some(ActivityQuery {
                limit: 25,
                offset: 0,
                actor: None,
                q: None,
            })
        );
        assert_eq!(
            ActivityQuery::parse(Some("limit=10&offset=50&actor=passkey&q=enr_01:ab-2.3")),
            Some(ActivityQuery {
                limit: 10,
                offset: 50,
                actor: Some("passkey".into()),
                q: Some("enr_01:ab-2.3".into()),
            })
        );
        assert_eq!(
            ActivityQuery::parse(Some("q=failed%3Abad-origin")),
            Some(ActivityQuery {
                limit: 25,
                offset: 0,
                actor: None,
                q: Some("failed:bad-origin".into()),
            })
        );
        assert_eq!(
            ActivityQuery::parse(Some("q=enr_01%3aab-2.3")),
            Some(ActivityQuery {
                limit: 25,
                offset: 0,
                actor: None,
                q: Some("enr_01:ab-2.3".into()),
            })
        );
        for bad in [
            "",
            "limit=0",
            "limit=101",
            "limit=10&limit=20",
            "offset=10001",
            "offset=-1",
            "offset=1&offset=2",
            "actor=admin",
            "actor=device&actor=passkey",
            "q=bad%20query",
            "q=bad%25",
            "q=bad%3C",
            "q=bad%5C",
            "q=bad%ZZ",
            "q=bad%2",
            "q=bad%",
            "q=a+b",
            "q=a'b",
            "q=a;b",
            "q=a&q=b",
            &format!("q={}", "x".repeat(65)),
            &format!("q={}", "%3A".repeat(65)),
            "unknown=1",
        ] {
            assert_eq!(
                ActivityQuery::parse(Some(bad)),
                None,
                "should reject {bad:?}"
            );
        }
        assert!(ActivityQuery::parse(Some(&format!("q={}", "x".repeat(64)))).is_some());
        assert_eq!(
            ActivityQuery::parse(Some(&format!("q={}", "%3A".repeat(64)))),
            Some(ActivityQuery {
                limit: 25,
                offset: 0,
                actor: None,
                q: Some(":".repeat(64)),
            })
        );
    }

    #[test]
    fn activity_page_and_presence_and_overview_serialize_accurately() {
        use crate::identity::{
            EnrollmentId, Entropy, EntropyUnavailable, HostIdentity, OwnerKeyCommitment, SEED_LEN,
            SystemClock,
        };
        use crate::owner::{ObjectDigest, OwnerAuthority, RelyingParty};
        use crate::policy::RequestId;
        use crate::session::SessionOwner;
        use crate::store::open_host_state;
        use crate::transport::{SessionId, Transport};
        use rusqlite::params;

        struct Fixed(u8);
        impl Entropy for Fixed {
            fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
                buf.fill(self.0);
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("carrothole-dev-ser-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state =
            open_host_state(&dir.join("state"), &mut Fixed(3), Duration::from_secs(1)).unwrap();
        let owner_key = HostIdentity::from_seed(&zeroize::Zeroizing::new([9; SEED_LEN])).unwrap();
        let rp = RelyingParty::for_management_host("carrothole.example.com").unwrap();
        let now = 1_800_000_000u64;
        let (owner, _) = OwnerAuthority::bootstrap(
            &mut state.store,
            OwnerKeyCommitment::from_public_key(&owner_key.public_key()),
            rp,
            now,
        )
        .unwrap();

        let enr1 = EnrollmentId([0xaa; 16]);
        let enr2 = EnrollmentId([0xbb; 16]);
        let dev1 = HostIdentity::from_seed(&zeroize::Zeroizing::new([11; SEED_LEN]))
            .unwrap()
            .public_key();
        let dev2 = HostIdentity::from_seed(&zeroize::Zeroizing::new([12; SEED_LEN]))
            .unwrap()
            .public_key();
        let grant_id = [0x21u8; 16];
        let req_id = RequestId::from_bytes([0x31; 16]);
        let req_digest = ObjectDigest([0x41; 32]);

        state
            .store
            .transaction(|tx| {
                let conn = tx.connection();
                conn.execute(
                    "INSERT INTO enrollments (id, public_key, label, status, created_at, revision)
                     VALUES (?1, ?2, 'online-box', 'active', 1, 2)",
                    params![enr1.as_bytes().as_slice(), dev1.as_bytes().as_slice()],
                )?;
                conn.execute(
                    "INSERT INTO enrollments (id, public_key, label, status, created_at, revision)
                     VALUES (?1, ?2, 'offline-box', 'active', 1, 0)",
                    params![enr2.as_bytes().as_slice(), dev2.as_bytes().as_slice()],
                )?;
                conn.execute(
                    "INSERT INTO grants (id, enrollment, revision, status, protocol, hostname,
                         consent, private_network, persistent, max_lifetime, quota, created_at, expires_at)
                     VALUES (?1, ?2, 1, 'active', 'http', 'app.example.com', 'automatic', 0, 1, 3600, 1, 1, ?3)",
                    params![grant_id.as_slice(), enr1.as_bytes().as_slice(), (now + 3600) as i64],
                )?;
                conn.execute(
                    "INSERT INTO route_requests (id, digest, enrollment, grant_id, operation, intent,
                         policy_revision, protocol, hostname, scheme, address, port, private_network,
                         persistent, lifetime, status, created_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?1, ?2, 2, 'http', 'app.example.com', 'http',
                         x'7f000001', 8080, 0, 1, 3600, 'approved', 1, ?5)",
                    params![
                        req_id.as_bytes().as_slice(),
                        req_digest.as_bytes().as_slice(),
                        enr1.as_bytes().as_slice(),
                        grant_id.as_slice(),
                        (now + 3600) as i64,
                    ],
                )?;
                conn.execute(
                    "INSERT INTO route_reservations (request, protocol, hostname, persistent, state,
                         session_generation, local_bound, ingress_verified, lease_expires_at)
                     VALUES (?1, 'http', 'app.example.com', 1, 'ready', 1, 1, 1, NULL)",
                    params![req_id.as_bytes().as_slice()],
                )?;
                for (at, event, actor, enr) in [
                    (100i64, "grant-created", "passkey", enr1),
                    (101, "route-approved", "device", enr1),
                    (102, "route-stopped", "owner-key", enr2),
                    (103, "route_special", "passkey", enr2),
                ] {
                    conn.execute(
                        "INSERT INTO policy_audit (at, event, actor, enrollment, subject, revision)
                         VALUES (?1, ?2, ?3, ?4, ?5, 1)",
                        params![
                            at,
                            event,
                            actor,
                            enr.as_bytes().as_slice(),
                            req_digest.as_bytes().as_slice(),
                        ],
                    )?;
                }
                Ok::<_, crate::store::StoreError>(())
            })
            .unwrap();

        // Check activity_page filtering, pagination, and underscore escaping.
        let all = activity_page(&state.store, &ActivityQuery::default()).unwrap();
        assert_eq!(all["total"], 4);
        assert_eq!(all["items"][0]["event"], "route_special");

        let by_actor = activity_page(
            &state.store,
            &ActivityQuery::parse(Some("actor=device")).unwrap(),
        )
        .unwrap();
        assert_eq!(by_actor["total"], 1);
        assert_eq!(by_actor["items"][0]["event"], "route-approved");

        let by_enr = activity_page(
            &state.store,
            &ActivityQuery::parse(Some(&format!("q={enr1}&limit=1&offset=1"))).unwrap(),
        )
        .unwrap();
        assert_eq!(by_enr["total"], 2);
        assert_eq!(by_enr["items"].as_array().unwrap().len(), 1);
        assert_eq!(by_enr["items"][0]["event"], "grant-created");

        // '_' must match literal '_' (route_special), not arbitrary single char (route-stopped).
        let literal_underscore = activity_page(
            &state.store,
            &ActivityQuery::parse(Some("q=route_")).unwrap(),
        )
        .unwrap();
        assert_eq!(literal_underscore["total"], 1);
        assert_eq!(literal_underscore["items"][0]["event"], "route_special");

        let dummy_session = make_read_session_for_test(&mut state.store, &owner, now);

        // Check presence on device_summaries.
        let store_arc = Arc::new(Mutex::new(state.store));
        let sessions = SessionOwner::new(
            store_arc.clone(),
            Duration::from_secs(1),
            Box::new(SystemClock),
        );
        let issued = sessions
            .issue_with_transport(enr1, dev1, SessionId::new([9; 16]).unwrap(), Transport::Wss)
            .unwrap();
        assert!(issued.handle.activate().unwrap().is_none());
        let presence = sessions.all_presence();

        let store_guard = store_arc.lock().unwrap();
        let views = vec![
            crate::store::EnrollmentView {
                id: enr1,
                label: "online-box".into(),
                device: host_key_for_test(&store_guard, &enr1),
                phrase: crate::identity::verification_phrase(
                    store_guard.host_key(),
                    &host_key_for_test(&store_guard, &enr1),
                ),
                status: crate::store::EnrollmentStatus::Active,
                created_at: 1,
                revision: 2,
                archived_at: None,
            },
            crate::store::EnrollmentView {
                id: enr2,
                label: "offline-box".into(),
                device: dev2.clone(),
                phrase: crate::identity::verification_phrase(store_guard.host_key(), &dev2),
                status: crate::store::EnrollmentStatus::Active,
                created_at: 1,
                revision: 0,
                archived_at: None,
            },
        ];
        let summaries = device_summaries(&store_guard, &views, &presence, now).unwrap();
        assert_eq!(summaries[0]["presence"]["online"], true);
        assert_eq!(summaries[0]["presence"]["transport"], "wss");
        assert!(summaries[0]["presence"]["connectedAt"].is_u64());
        assert_eq!(summaries[1]["presence"]["online"], false);
        assert!(summaries[1]["presence"]["transport"].is_null());

        // Check overview_value reservation stoppable metadata.
        let activity = Activity::default();
        let registry = crate::api::server::application::Registry::default();
        let ov = overview_value(
            &store_guard,
            &owner,
            &dummy_session,
            &activity,
            &registry,
            now,
        )
        .unwrap();
        let res = &ov["reservations"][0];
        assert_eq!(res["requestId"], req_id.to_string());
        assert_eq!(res["digest"], hex(req_digest.as_bytes()));
        assert_eq!(res["revision"], 2);
        assert_eq!(res["status"], "approved");
        assert_eq!(res["stoppable"], true);

        drop(store_guard);
        drop(issued);
        drop(sessions);
        drop(store_arc);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn host_key_for_test(
        store: &crate::store::Store,
        id: &EnrollmentId,
    ) -> crate::identity::PublicKey {
        let bytes: Vec<u8> = store
            .reader()
            .query_row(
                "SELECT public_key FROM enrollments WHERE id = ?1",
                [id.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        crate::identity::PublicKey::from_slice(&bytes).unwrap()
    }

    fn make_read_session_for_test(
        store: &mut crate::store::Store,
        authority: &OwnerAuthority,
        now: u64,
    ) -> crate::owner::ReadSession {
        use crate::identity::{Entropy, EntropyUnavailable};
        struct Dummy(u8);
        impl Entropy for Dummy {
            fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
                buf.fill(self.0);
                Ok(())
            }
        }
        let token = crate::owner::SessionToken::parse(&"cc".repeat(32)).unwrap();
        store
            .transaction(|tx| {
                let conn = tx.connection();
                conn.execute(
                    "INSERT INTO owner_credentials (id, algorithm, public_key, sign_count, status, created_at)
                     VALUES (x'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', -8, x'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 0, 'active', ?1)",
                    [now as i64],
                )?;
                conn.execute(
                    "INSERT INTO owner_sessions (id, token_hash, csrf_hash, credential, created_at, last_seen, rotated_at, expires_at)
                     VALUES (x'12121212121212121212121212121212', ?1, x'3434343434343434343434343434343434343434343434343434343434343434',
                             x'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?2, ?2, ?2, ?3)",
                    rusqlite::params![token.digest().as_slice(), now as i64, (now + 3600) as i64],
                )?;
                Ok::<_, crate::store::StoreError>(())
            })
            .unwrap();
        authority
            .authenticate(store, Some(&token.expose()), now, &mut Dummy(1))
            .unwrap()
            .session
    }
}
