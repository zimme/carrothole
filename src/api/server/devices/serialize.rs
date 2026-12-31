use super::{Activity, ActivityQuery, Output, internal};
use crate::api::server::enrollment::{render, reply};
use crate::{
    identity::{EnrollmentId, hex},
    owner::OwnerAuthority,
    policy::{GrantScope, Hostname},
    session::PresenceSnapshot,
    store::Store,
    transport::Transport,
};
use serde_json::{Value, json};
use std::collections::HashMap;

pub(super) fn render_grant(grant: &crate::policy::GrantView) -> Value {
    let scope = match &grant.spec.scope {
        GrantScope::Http(hostname) => json!({"protocol":"http","hostname":hostname.as_str()}),
        GrantScope::HttpDynamic(zone) => json!({"protocol":"http-dynamic","zone":zone.as_str()}),
        GrantScope::Tcp(ports) => {
            json!({"protocol":"tcp","ports":{"first":ports.low().get(),"last":ports.high().get()}})
        }
        GrantScope::Udp(ports) => {
            json!({"protocol":"udp","ports":{"first":ports.low().get(),"last":ports.high().get()}})
        }
    };
    json!({
        "id":grant.id.to_string(), "enrollmentId":grant.enrollment.to_string(),
        "digest":hex(grant.digest.as_bytes()), "revision":grant.revision,
        "status":match grant.status { crate::policy::GrantStatus::Active => "active", crate::policy::GrantStatus::Expired => "expired", crate::policy::GrantStatus::Revoked => "revoked" },
        "scope":scope,
        "consent":match grant.spec.consent { crate::Consent::Automatic => "automatic", crate::Consent::Confirm => "confirm" },
        "privateNetwork":grant.spec.private_network, "persistent":grant.spec.persistent,
        "maxLifetimeSeconds":grant.spec.max_lifetime, "quota":grant.spec.quota,
        "createdAt":grant.created_at, "expiresAt":grant.spec.expires_at,
        "archivedAt":grant.archived_at
    })
}

pub(super) fn render_route_request(request: &crate::policy::RouteRequestView) -> Value {
    let public = match &request.public {
        crate::policy::PublicBinding::Http(hostname) => {
            json!({"protocol":"http","hostname":hostname.as_str()})
        }
        crate::policy::PublicBinding::Tcp(port) => json!({"protocol":"tcp","port":port.get()}),
        crate::policy::PublicBinding::Udp(port) => json!({"protocol":"udp","port":port.get()}),
    };
    let destination = match &request.destination {
        crate::policy::Destination::Http(address) => json!({
            "scheme":"http","address":address.ip().to_string(),"port":address.port()
        }),
        crate::policy::Destination::Https {
            address,
            server_name,
            trust_root,
        } => json!({
            "scheme":"https","address":address.ip().to_string(),"port":address.port(),
            "serverName":server_name.as_str(),"trustRootSha256":hex(&trust_root.0)
        }),
        crate::policy::Destination::Tcp(address) => json!({
            "scheme":"tcp","address":address.ip().to_string(),"port":address.port()
        }),
        crate::policy::Destination::Udp(address) => json!({
            "scheme":"udp","address":address.ip().to_string(),"port":address.port()
        }),
    };
    json!({
        "id":request.id.to_string(), "digest":hex(request.digest.as_bytes()),
        "enrollmentId":request.enrollment.to_string(), "grantId":request.grant.to_string(),
        "operationId":request.operation.to_string(), "policyRevision":request.policy_revision,
        "public":public, "destination":destination,
        "privateNetwork":request.private_network, "persistent":request.persistent,
        "lifetimeSeconds":request.lifetime,
        "status":match request.status {
            crate::policy::RequestStatus::Awaiting => "awaiting",
            crate::policy::RequestStatus::Denied => "denied",
            crate::policy::RequestStatus::Approved => "approved",
            crate::policy::RequestStatus::Expired => "expired",
            crate::policy::RequestStatus::Revoked => "revoked",
            crate::policy::RequestStatus::Released => "released",
        },
        "createdAt":request.created_at, "confirmBy":request.confirm_by,
        "expiresAt":request.expires_at, "archivedAt":request.archived_at
    })
}

pub(in crate::api::server) fn render_suggestions(
    websocket_hosts: &std::collections::BTreeSet<String>,
    tcp: &crate::config::PortExposure,
    udp: &crate::config::PortExposure,
    trusted_http_zone: Option<&Hostname>,
) -> Value {
    let limit = crate::policy::MAX_INITIAL_GRANTS;
    let ports = |policy: &crate::config::PortExposure| match policy {
        crate::config::PortExposure::Public(set) => (
            set.iter().copied().take(limit).collect::<Vec<_>>(),
            set.len() > limit,
        ),
        _ => (Vec::new(), false),
    };
    let (tcp, tcp_truncated) = ports(tcp);
    let (udp, udp_truncated) = ports(udp);
    json!({
        "http":websocket_hosts.iter().take(limit).collect::<Vec<_>>(),
        "tcp":tcp,
        "udp":udp,
        "trustedHttpZone":trusted_http_zone.map(Hostname::as_str),
        "truncated":websocket_hosts.len() > limit || tcp_truncated || udp_truncated,
    })
}

pub(crate) fn render_presence(presence: Option<&PresenceSnapshot>) -> Value {
    match presence {
        Some(snapshot) => {
            let transport = match snapshot.transport {
                Transport::Quic => "quic",
                Transport::Wss => "wss",
            };
            json!({
                "online": true,
                "transport": transport,
                "connectedAt": snapshot.connected_at,
                "lastSeenAt": snapshot.last_seen_at,
            })
        }
        None => json!({
            "online": false,
            "transport": null,
            "connectedAt": null,
            "lastSeenAt": null,
        }),
    }
}

/// Reservations are durable state. A ready row alone never proves live dispatch.
// Count only live permissions and actionable requests in the authenticated
// enrollment snapshot. Never include a destination or grant terms in this list.
pub(in crate::api::server) fn device_summaries(
    store: &Store,
    items: &[crate::store::EnrollmentView],
    presence: &HashMap<EnrollmentId, PresenceSnapshot>,
    now: u64,
) -> Option<Vec<Value>> {
    let now = i64::try_from(now).ok()?;
    let mut statement = store
        .reader()
        .prepare(
            "SELECT g.enrollment, COUNT(DISTINCT g.id), COUNT(r.id)
         FROM grants g LEFT JOIN route_requests r
           ON r.grant_id = g.id AND r.enrollment = g.enrollment
           AND r.status = 'awaiting' AND r.confirm_by > ?1 AND r.expires_at > ?1
         WHERE g.status = 'active' AND g.expires_at > ?1
         GROUP BY g.enrollment",
        )
        .ok()?;
    let mut counts = std::collections::HashMap::new();
    let mut rows = statement.query([now]).ok()?;
    while let Some(row) = rows.next().ok()? {
        let id = row.get::<_, [u8; 16]>(0).ok()?;
        counts.insert(id, (row.get::<_, u32>(1).ok()?, row.get::<_, u32>(2).ok()?));
    }
    Some(
        items
            .iter()
            .map(|item| {
                let mut view = render(item);
                view["presence"] = render_presence(presence.get(&item.id));
                if item.status == crate::store::EnrollmentStatus::Active {
                    let (grants, pending) =
                        counts.get(item.id.as_bytes()).copied().unwrap_or_default();
                    view["activeGrants"] = json!(grants);
                    view["pendingRequests"] = json!(pending);
                }
                view
            })
            .collect(),
    )
}

pub(crate) fn overview_value(
    store: &Store,
    authority: &OwnerAuthority,
    session: &crate::owner::ReadSession,
    activity: &Activity,
    registry: &crate::api::server::application::Registry,
    now: u64,
) -> Option<Value> {
    let audit = authority.audit_log(store, session, 20).ok()?;
    let events: Vec<_> = audit
        .into_iter()
        .map(|record| {
            json!({
                "at":record.at,"event":record.event,"action":record.action
            })
        })
        .collect();
    let mut statement = store
        .reader()
        .prepare(
            "SELECT rr.protocol, rr.hostname, rr.public_port, rr.persistent, rr.state,
                rr.request, rr.session_generation, rr.lease_expires_at, e.label,
                req.digest, e.revision, req.status
         FROM route_reservations rr
         JOIN route_requests req ON req.id = rr.request
         JOIN enrollments e ON e.id = req.enrollment
         ORDER BY rr.persistent DESC, rr.request LIMIT 101",
        )
        .ok()?;
    let rows = statement
        .query_map([], |row| {
            let protocol: String = row.get(0)?;
            let hostname: Option<String> = row.get(1)?;
            let port: Option<u16> = row.get(2)?;
            let persistent: bool = row.get(3)?;
            let raw_state: String = row.get(4)?;
            let request = crate::policy::RequestId::from_bytes(row.get(5)?);
            let generation = row
                .get::<_, Option<i64>>(6)?
                .and_then(|n| u64::try_from(n).ok());
            let expiry = row
                .get::<_, Option<i64>>(7)?
                .and_then(|n| u64::try_from(n).ok());
            let device: String = row.get(8)?;
            let digest: [u8; 32] = row.get(9)?;
            let revision = u64::try_from(row.get::<_, i64>(10)?).unwrap_or(0);
            let req_status: String = row.get(11)?;
            let stoppable =
                (req_status == "awaiting" || req_status == "approved") && raw_state != "retiring";
            let serving = raw_state == "ready"
                && (persistent || expiry.is_some_and(|until| now < until))
                && activity.serving(request, generation, now);
            let (state, serving) = match hostname
                .as_deref()
                .filter(|_| serving)
                .and_then(|name| registry.publication(name))
            {
                Some(crate::client::commands::Publication::Pending) => ("provisioning", false),
                Some(crate::client::commands::Publication::Blocked) => ("failed", false),
                None => (raw_state.as_str(), serving),
            };
            Ok(json!({
                "requestId": request.to_string(),
                "digest": hex(&digest),
                "revision": revision,
                "status": req_status,
                "stoppable": stoppable,
                "protocol": protocol,
                "hostname": hostname,
                "port": port,
                "persistent": persistent,
                "state": state,
                "serving": serving,
                "device": device,
            }))
        })
        .ok()?;
    let mut items = rows.collect::<Result<Vec<_>, _>>().ok()?;
    let truncated = items.len() > 100;
    items.truncate(100);
    Some(json!({"reservations":items,"truncated":truncated,"events":events}))
}

pub(super) fn overview(
    store: &Store,
    authority: &OwnerAuthority,
    session: &crate::owner::ReadSession,
    activity: &Activity,
    registry: &crate::api::server::application::Registry,
    archive_retention_days: u64,
    now: u64,
) -> Output {
    match overview_value(store, authority, session, activity, registry, now) {
        Some(mut body) => {
            body["archiveRetentionDays"] = json!(archive_retention_days);
            reply(200, body)
        }
        None => internal(),
    }
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('%');
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

pub(super) fn activity_page(store: &Store, query: &ActivityQuery) -> Option<Value> {
    let mut clauses: Vec<&'static str> = Vec::new();
    let mut params_vec: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(actor) = &query.actor {
        clauses.push("actor = ?");
        params_vec.push(rusqlite::types::Value::Text(actor.clone()));
    }
    if let Some(q) = &query.q {
        let pattern = escape_like(q);
        clauses.push(
            "(event LIKE ? ESCAPE '\\' OR ('enr_' || lower(hex(enrollment))) LIKE ? ESCAPE '\\')",
        );
        params_vec.push(rusqlite::types::Value::Text(pattern.clone()));
        params_vec.push(rusqlite::types::Value::Text(pattern));
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let count_sql = format!("SELECT COUNT(*) FROM policy_audit{where_sql}");
    let total: i64 = store
        .reader()
        .query_row(
            &count_sql,
            rusqlite::params_from_iter(params_vec.iter()),
            |r| r.get(0),
        )
        .ok()?;
    let total = u64::try_from(total).ok()?;

    let list_sql = format!(
        "SELECT at, event, actor, enrollment, subject, revision
         FROM policy_audit{where_sql}
         ORDER BY seq DESC LIMIT ? OFFSET ?"
    );
    params_vec.push(rusqlite::types::Value::Integer(
        i64::try_from(query.limit).ok()?,
    ));
    params_vec.push(rusqlite::types::Value::Integer(
        i64::try_from(query.offset).ok()?,
    ));
    let mut statement = store.reader().prepare(&list_sql).ok()?;
    let mut rows = statement
        .query(rusqlite::params_from_iter(params_vec.iter()))
        .ok()?;
    let mut items = Vec::new();
    while let Some(row) = rows.next().ok()? {
        let at = u64::try_from(row.get::<_, i64>(0).ok()?).ok()?;
        let event: String = row.get(1).ok()?;
        let actor: String = row.get(2).ok()?;
        let enrollment = EnrollmentId(row.get::<_, [u8; 16]>(3).ok()?);
        let subject = row
            .get::<_, Option<[u8; 32]>>(4)
            .ok()?
            .map(|bytes| hex(&bytes));
        let revision = u64::try_from(row.get::<_, i64>(5).ok()?).ok()?;
        items.push(json!({
            "at": at,
            "event": event,
            "actor": actor,
            "enrollmentId": enrollment.to_string(),
            "subject": subject,
            "revision": revision,
        }));
    }
    Some(json!({
        "items": items,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}
