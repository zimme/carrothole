//! Single-pass idempotent Carrothole host reconciler (`plan` and `apply`).
//!
//! All security invariants are compiled into this reconciler:
//! - One region, one replica, one persistent volume mounted at `/data`
//! - Two CDN endpoints: `application` (8081) and `management` (8080)
//! - Caching and origin retries disabled on both Pull Zones, `AddHostHeader: true`
//! - Legacy TLS 1.0/1.1 disabled; WebSockets enabled on management and configured `websocket_hosts`

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, thread, time::Duration};

use super::{
    bunny_client::BunnyTransport,
    manifest::{HostManifest, ProvisioningMode},
};

const DNS_TYPE_CNAME: u64 = 2;
const DNS_TYPE_PZ: u64 = 7;
const DNS_TTL: u64 = 60;
const PULLZONE_POLL_ATTEMPTS: usize = 20;
const PULLZONE_POLL_DELAY: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanAction {
    pub resource: String,
    pub action: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Plan {
    pub app_name: String,
    pub domain: String,
    pub management_hostname: String,
    pub region: String,
    pub version: String,
    pub image_digest: String,
    pub actions: Vec<PlanAction>,
    pub plan_hash: String,
    pub app_id: Option<String>,
    pub management_pullzone_id: Option<u64>,
    pub application_pullzone_id: Option<u64>,
    pub dns_zone_id: Option<u64>,
    pub nameservers: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeployOutcome {
    pub app_name: String,
    pub app_id: String,
    pub domain: String,
    pub management_hostname: String,
    pub management_url: String,
    pub management_pullzone_id: u64,
    pub management_cdn_hostname: String,
    pub application_pullzone_id: u64,
    pub application_cdn_hostname: String,
    pub dns_zone_id: Option<u64>,
    pub nameservers: Vec<String>,
    pub pending_tls: Vec<String>,
    pub plan_hash: String,
}

#[derive(Clone, Debug)]
struct ExistingApp {
    id: String,
    raw: Value,
    management_pz_id: Option<u64>,
    application_pz_id: Option<u64>,
}

#[derive(Clone, Debug)]
struct ExistingDnsZone {
    id: u64,
    domain: String,
    nameservers: Vec<String>,
    records: Vec<Value>,
}

fn items(value: &Value) -> Vec<&Value> {
    if let Some(arr) = value.as_array() {
        return arr.iter().collect();
    }
    if let Some(arr) = value
        .get("items")
        .or_else(|| value.get("Items"))
        .and_then(Value::as_array)
    {
        return arr.iter().collect();
    }
    Vec::new()
}

fn find_ghcr_registry_id(transport: &mut dyn BunnyTransport) -> Result<u64, String> {
    let raw = transport.request("GET", "/mc/registries", None)?;
    for item in items(&raw) {
        let display = item
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if display == "GitHub Public"
            && let Some(id) = item.get("id").and_then(Value::as_u64)
        {
            return Ok(id);
        }
    }
    Err("could not locate the anonymous 'GitHub Public' container registry in Bunny".to_owned())
}

fn find_dns_zone(
    transport: &mut dyn BunnyTransport,
    domain: &str,
) -> Result<Option<ExistingDnsZone>, String> {
    let raw = transport.request("GET", "/dnszone", None)?;
    for item in items(&raw) {
        let z_domain = item
            .get("Domain")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if z_domain.eq_ignore_ascii_case(domain)
            && let Some(id) = item.get("Id").and_then(Value::as_u64)
        {
            let full = transport.request("GET", &format!("/dnszone/{id}"), None)?;
            return Ok(Some(parse_dns_zone(&full, id, domain)));
        }
    }
    Ok(None)
}

fn parse_dns_zone(full: &Value, fallback_id: u64, fallback_domain: &str) -> ExistingDnsZone {
    let id = full
        .get("Id")
        .and_then(Value::as_u64)
        .unwrap_or(fallback_id);
    let domain = full
        .get("Domain")
        .and_then(Value::as_str)
        .unwrap_or(fallback_domain)
        .to_owned();
    let mut nameservers = Vec::new();
    for key in ["Nameserver1", "Nameserver2"] {
        if let Some(ns) = full.get(key).and_then(Value::as_str)
            && !ns.is_empty()
        {
            nameservers.push(ns.to_owned());
        }
    }
    let records = full
        .get("Records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    ExistingDnsZone {
        id,
        domain,
        nameservers,
        records,
    }
}

fn parse_u64_field(value: Option<&Value>) -> Option<u64> {
    let v = value?;
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        .filter(|id| *id > 0)
}

fn extract_endpoint_pz_ids(app: &Value) -> (Option<u64>, Option<u64>) {
    let mut mgmt = None;
    let mut app_pz = None;
    let Some(containers) = app.get("containerTemplates").and_then(Value::as_array) else {
        return (None, None);
    };
    for c in containers {
        let Some(endpoints) = c.get("endpoints").and_then(Value::as_array) else {
            continue;
        };
        for ep in endpoints {
            let name = ep
                .get("displayName")
                .or_else(|| ep.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let pz_id = parse_u64_field(ep.get("pullZoneId"))
                .or_else(|| parse_u64_field(ep.get("cdn").and_then(|cdn| cdn.get("pullZoneId"))));
            match name {
                "management" => mgmt = pz_id,
                "application" => app_pz = pz_id,
                _ => {}
            }
        }
    }
    (mgmt, app_pz)
}

fn find_mc_app(
    transport: &mut dyn BunnyTransport,
    app_name: &str,
) -> Result<Option<ExistingApp>, String> {
    let raw = transport.request("GET", "/mc/apps", None)?;
    for item in items(&raw) {
        let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
        if name == app_name
            && let Some(id) = item.get("id").and_then(Value::as_str)
        {
            let full = transport.request("GET", &format!("/mc/apps/{id}"), None)?;
            let (management_pz_id, application_pz_id) = extract_endpoint_pz_ids(&full);
            return Ok(Some(ExistingApp {
                id: id.to_owned(),
                raw: full,
                management_pz_id,
                application_pz_id,
            }));
        }
    }
    Ok(None)
}

fn desired_env(
    manifest: &HostManifest,
    application_pz_id: Option<u64>,
    dns_zone_id: Option<u64>,
    app_cdn_domain: Option<&str>,
) -> Vec<Value> {
    let mut entries = vec![
        (
            "CARROTHOLE_APPLICATION_LISTEN".to_owned(),
            "0.0.0.0:8081".to_owned(),
        ),
        ("CARROTHOLE_DOMAIN".to_owned(), manifest.domain.clone()),
        (
            "CARROTHOLE_MANAGEMENT_LISTEN".to_owned(),
            "0.0.0.0:8080".to_owned(),
        ),
        (
            "CARROTHOLE_OWNER_PUBLIC_KEY".to_owned(),
            manifest.owner_public_key.clone(),
        ),
        ("CARROTHOLE_PUBLIC_HTTP".to_owned(), "true".to_owned()),
        (
            "CARROTHOLE_QUIC_AUTHORITY".to_owned(),
            format!("{}:7443", manifest.management_hostname()),
        ),
        ("CARROTHOLE_QUIC_EPHEMERAL".to_owned(), "true".to_owned()),
        (
            "CARROTHOLE_QUIC_LISTEN".to_owned(),
            "127.0.0.1:7443".to_owned(),
        ),
        ("CARROTHOLE_STATE_DIR".to_owned(), "/data/state".to_owned()),
    ];
    if manifest.forward_client_ip {
        entries.push(("CARROTHOLE_FORWARD_CLIENT_IP".to_owned(), "true".to_owned()));
    }
    if !manifest.websocket_hosts.is_empty() {
        let mut ws_hosts = manifest.websocket_hosts.clone();
        ws_hosts.sort();
        entries.push(("CARROTHOLE_WEBSOCKET_HOSTS".to_owned(), ws_hosts.join(",")));
    }
    match manifest.provisioning.mode {
        ProvisioningMode::Reviewed => {
            entries.push((
                "CARROTHOLE_TRUSTED_HTTP_ZONE".to_owned(),
                manifest.domain.clone(),
            ));
        }
        ProvisioningMode::Integrated => {
            entries.push((
                "CARROTHOLE_PROVISION_API_KEY_FILE".to_owned(),
                "/data/provision-api-key".to_owned(),
            ));
            if let Some(target) = app_cdn_domain {
                entries.push((
                    "CARROTHOLE_PROVISION_DNS_TARGET".to_owned(),
                    target.to_owned(),
                ));
            }
            if let Some(zid) = dns_zone_id {
                entries.push((
                    "CARROTHOLE_PROVISION_DNS_ZONE_ID".to_owned(),
                    zid.to_string(),
                ));
            }
            if let Some(pid) = application_pz_id {
                entries.push((
                    "CARROTHOLE_PROVISION_PULL_ZONE_ID".to_owned(),
                    pid.to_string(),
                ));
            }
            entries.push((
                "CARROTHOLE_TRUSTED_HTTP_ZONE".to_owned(),
                manifest.domain.clone(),
            ));
        }
        ProvisioningMode::Worker => {
            if let Some(key) = &manifest.provisioning.provision_public_key {
                entries.push(("CARROTHOLE_PROVISION_PUBLIC_KEY".to_owned(), key.clone()));
            }
            if let Some(zone) = &manifest.provisioning.worker_dns_zone_domain {
                entries.push(("CARROTHOLE_TRUSTED_HTTP_ZONE".to_owned(), zone.clone()));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
        .into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

const DEFAULT_MC_PACKAGE_ID: &str = "d2c1b95e-65e7-42a3-adb3-d27d9d1a4f72";

fn desired_mc_payload(
    manifest: &HostManifest,
    registry_id: u64,
    application_pz_id: Option<u64>,
    dns_zone_id: Option<u64>,
    app_cdn_domain: Option<&str>,
    existing_app: Option<&Value>,
) -> Value {
    let app_name = manifest.effective_application_name();
    let probe = json!({
        "initialDelaySeconds": 10,
        "periodSeconds": 10,
        "timeoutSeconds": 3,
        "failureThreshold": 3,
        "successThreshold": 1,
        "httpGet": {
            "request": { "path": "/healthz", "portNumber": 8080 },
            "response": { "expectedStatusCode": "OK" }
        }
    });
    let fast_probe = json!({
        "initialDelaySeconds": 2,
        "periodSeconds": 5,
        "timeoutSeconds": 3,
        "failureThreshold": 3,
        "successThreshold": 1,
        "httpGet": {
            "request": { "path": "/healthz", "portNumber": 8080 },
            "response": { "expectedStatusCode": "OK" }
        }
    });
    let startup_probe = json!({
        "initialDelaySeconds": 2,
        "periodSeconds": 5,
        "timeoutSeconds": 3,
        "failureThreshold": 30,
        "successThreshold": 1,
        "httpGet": {
            "request": { "path": "/healthz", "portNumber": 8080 },
            "response": { "expectedStatusCode": "OK" }
        }
    });

    let mut container = json!({
        "name": "host",
        "packageId": DEFAULT_MC_PACKAGE_ID,
        "imageNamespace": manifest.image_namespace,
        "imageName": manifest.image_name,
        "imageTag": manifest.version,
        "imageDigest": manifest.image_digest,
        "imageRegistryId": registry_id.to_string(),
        "imagePullPolicy": "Always",
        "entryPoint": {
            "command": "",
            "arguments": "",
            "workingDirectory": ""
        },
        "environmentVariables": desired_env(manifest, application_pz_id, dns_zone_id, app_cdn_domain),
        "endpoints": [
            {
                "displayName": "application",
                "cdn": {
                    "isSslEnabled": false,
                    "stickySessions": null,
                    "portMappings": [
                        { "containerPort": 8081 }
                    ]
                }
            },
            {
                "displayName": "management",
                "cdn": {
                    "isSslEnabled": false,
                    "stickySessions": null,
                    "portMappings": [
                        { "containerPort": 8080 }
                    ]
                }
            }
        ],
        "probes": {
            "liveness": probe,
            "readiness": fast_probe,
            "startup": startup_probe
        },
        "volumeMounts": [
            { "name": "state", "mountPath": "/data" }
        ]
    });

    let mut payload = json!({
        "name": app_name,
        "runtimeType": "Shared",
        "autoScaling": { "min": 1, "max": 1 },
        "regionSettings": {
            "allowedRegionIds": [manifest.region],
            "requiredRegionIds": [manifest.region],
            "maxAllowedRegions": 1
        },
        "volumes": [
            { "name": "state", "size": manifest.volume_size_gb }
        ]
    });

    if let Some(existing) = existing_app {
        if let Some(id) = existing.get("id").and_then(Value::as_str) {
            payload["id"] = json!(id);
        }
        if let Some(cid) = existing
            .pointer("/containerTemplates/0/id")
            .and_then(Value::as_str)
        {
            container["id"] = json!(cid);
        }
    }
    payload["containerTemplates"] = json!([container]);
    payload
}

fn app_needs_update(existing: &Value, desired: &Value) -> bool {
    let cur_min = existing.pointer("/autoScaling/min").and_then(Value::as_u64);
    let cur_max = existing.pointer("/autoScaling/max").and_then(Value::as_u64);
    if cur_min != Some(1) || cur_max != Some(1) {
        return true;
    }
    let cur_allowed = existing.pointer("/regionSettings/allowedRegionIds");
    let des_allowed = desired.pointer("/regionSettings/allowedRegionIds");
    let cur_required = existing.pointer("/regionSettings/requiredRegionIds");
    let des_required = desired.pointer("/regionSettings/requiredRegionIds");
    if cur_allowed != des_allowed || cur_required != des_required {
        return true;
    }
    let cur_c = existing.pointer("/containerTemplates/0");
    let des_c = desired.pointer("/containerTemplates/0");
    let (Some(cur_c), Some(des_c)) = (cur_c, des_c) else {
        return true;
    };
    for field in ["imageTag", "imageDigest", "imageName", "imageNamespace"] {
        if cur_c.get(field) != des_c.get(field) {
            return true;
        }
    }
    let env_map = |c: &Value| -> Vec<(String, String)> {
        let mut pairs: Vec<_> = c
            .get("environmentVariables")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| {
                        Some((
                            e.get("name")?.as_str()?.to_owned(),
                            e.get("value")?.as_str()?.to_owned(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        pairs.sort();
        pairs
    };
    env_map(cur_c) != env_map(des_c)
}

fn pullzone_needs_policy_update(pz: &Value, websockets: bool) -> bool {
    pz.get("EnableWebSockets").and_then(Value::as_bool) != Some(websockets)
        || pz.get("AddHostHeader").and_then(Value::as_bool) != Some(true)
        || pz.get("EnableTLS1").and_then(Value::as_bool) != Some(false)
        || pz.get("EnableTLS1_1").and_then(Value::as_bool) != Some(false)
        || pz.get("OriginRetries").and_then(Value::as_u64) != Some(0)
        || pz
            .get("OriginRetryConnectionTimeout")
            .and_then(Value::as_bool)
            != Some(false)
        || pz.get("OriginRetry5XXResponses").and_then(Value::as_bool) != Some(false)
        || pz
            .get("OriginRetryResponseTimeout")
            .and_then(Value::as_bool)
            != Some(false)
        || pz.get("CacheControlMaxAgeOverride").and_then(Value::as_i64) != Some(0)
        || pz
            .get("CacheControlPublicMaxAgeOverride")
            .and_then(Value::as_i64)
            != Some(0)
        || pz.get("EnableSmartCache").and_then(Value::as_bool) != Some(false)
        || pz.get("CacheErrorResponses").and_then(Value::as_bool) != Some(false)
        || pz.get("EnableCacheSlice").and_then(Value::as_bool) != Some(false)
        || pz.get("IgnoreQueryStrings").and_then(Value::as_bool) != Some(false)
}

fn pullzone_policy_payload(websockets: bool) -> Value {
    json!({
        "EnableWebSockets": websockets,
        "AddHostHeader": true,
        "EnableTLS1": false,
        "EnableTLS1_1": false,
        "OriginRetries": 0,
        "OriginRetryConnectionTimeout": false,
        "OriginRetry5XXResponses": false,
        "OriginRetryResponseTimeout": false,
        "CacheControlMaxAgeOverride": 0,
        "CacheControlPublicMaxAgeOverride": 0,
        "EnableSmartCache": false,
        "CacheErrorResponses": false,
        "EnableCacheSlice": false,
        "IgnoreQueryStrings": false
    })
}

fn system_cdn_hostname(pz: &Value) -> Option<String> {
    let hosts = pz.get("Hostnames").and_then(Value::as_array)?;
    for h in hosts {
        let is_sys = h
            .get("IsSystemHostname")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || h.get("IsManagedHostname")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if is_sys
            && let Some(val) = h.get("Value").and_then(Value::as_str)
            && !val.is_empty()
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn has_hostname(pz: &Value, hostname: &str) -> bool {
    pz.get("Hostnames")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|h| {
                h.get("Value")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case(hostname))
            })
        })
}

fn hostname_cert_status(pz: &Value, hostname: &str) -> (bool, bool) {
    let Some(arr) = pz.get("Hostnames").and_then(Value::as_array) else {
        return (false, false);
    };
    for h in arr {
        if h.get("Value")
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case(hostname))
        {
            return (
                h.get("HasCertificate")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                h.get("ForceSSL").and_then(Value::as_bool).unwrap_or(false),
            );
        }
    }
    (false, false)
}

fn relative_dns_name(domain: &str, hostname: &str) -> String {
    if hostname.eq_ignore_ascii_case(domain) {
        String::new()
    } else if let Some(prefix) = hostname.strip_suffix(&format!(".{domain}")) {
        prefix.to_owned()
    } else {
        hostname.to_owned()
    }
}

fn record_fqdn(domain: &str, name: &str) -> String {
    let trimmed = name.trim().to_ascii_lowercase();
    let dom = domain.to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "@" {
        dom
    } else if trimmed == dom || trimmed.ends_with(&format!(".{dom}")) {
        trimmed
    } else {
        format!("{trimmed}.{dom}")
    }
}

fn worker_owned_dns_hosts(domain: &str, zone: Option<&ExistingDnsZone>) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    let Some(zone) = zone else {
        return hosts;
    };
    for r in &zone.records {
        let is_worker = r
            .get("Comment")
            .and_then(Value::as_str)
            .is_some_and(|c| c.starts_with("carrothole:v1:"));
        if is_worker && let Some(name) = r.get("Name").and_then(Value::as_str) {
            hosts.insert(record_fqdn(domain, name));
        }
    }
    hosts
}

fn is_worker_owned_host(
    host: &str,
    manifest: &HostManifest,
    worker_dns_hosts: &BTreeSet<String>,
) -> bool {
    let lower = host.to_ascii_lowercase();
    if worker_dns_hosts.contains(&lower) {
        return true;
    }
    if let Some(zone_domain) = manifest.provisioning.worker_dns_zone_domain.as_deref() {
        let zone = zone_domain.to_ascii_lowercase();
        if lower == zone || lower.ends_with(&format!(".{zone}")) {
            return true;
        }
    }
    false
}

fn pullzone_prunable_hosts(
    pz: &Value,
    manifest: &HostManifest,
    dns_zone: Option<&ExistingDnsZone>,
) -> Vec<(String, bool)> {
    if manifest.provisioning.mode == ProvisioningMode::Integrated && dns_zone.is_none() {
        return Vec::new();
    }
    let Some(arr) = pz.get("Hostnames").and_then(Value::as_array) else {
        return Vec::new();
    };
    let desired_app: BTreeSet<String> = manifest
        .application_hostnames
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let mgmt_lower = manifest.management_hostname().to_ascii_lowercase();
    let worker_dns_hosts = worker_owned_dns_hosts(&manifest.domain, dns_zone);
    let mut prunable = Vec::new();
    for h in arr {
        let is_system_or_managed = h
            .get("IsSystemHostname")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || h.get("IsManagedHostname")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if is_system_or_managed {
            continue;
        }
        let Some(val) = h.get("Value").and_then(Value::as_str) else {
            continue;
        };
        if val.is_empty() {
            continue;
        }
        let lower = val.to_ascii_lowercase();
        if desired_app.contains(&lower)
            || lower == mgmt_lower
            || is_worker_owned_host(&lower, manifest, &worker_dns_hosts)
        {
            continue;
        }
        let has_cert = h
            .get("HasCertificate")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        prunable.push((val.to_owned(), has_cert));
    }
    prunable
}

fn orphaned_managed_dns_records(
    zone: &ExistingDnsZone,
    manifest: &HostManifest,
) -> Vec<(u64, String)> {
    let mut desired: BTreeSet<String> = manifest
        .application_hostnames
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    desired.insert(manifest.management_hostname().to_ascii_lowercase());
    let mut orphaned = Vec::new();
    for r in &zone.records {
        let rec_type = r.get("Type").and_then(Value::as_u64);
        let comment = r.get("Comment").and_then(Value::as_str);
        if matches!(rec_type, Some(DNS_TYPE_PZ | DNS_TYPE_CNAME))
            && comment == Some("carrothole-managed")
            && let Some(id) = r.get("Id").and_then(Value::as_u64)
        {
            let name = r.get("Name").and_then(Value::as_str).unwrap_or_default();
            let fqdn = record_fqdn(&zone.domain, name);
            if !desired.contains(&fqdn) {
                orphaned.push((id, fqdn));
            }
        }
    }
    orphaned
}

fn find_dns_record(
    zone: &ExistingDnsZone,
    relative: &str,
) -> Option<(u64, u64, String, Option<u64>)> {
    for r in &zone.records {
        let name = r.get("Name").and_then(Value::as_str).unwrap_or_default();
        if name.eq_ignore_ascii_case(relative)
            && let Some(id) = r.get("Id").and_then(Value::as_u64)
        {
            let kind = r.get("Type").and_then(Value::as_u64).unwrap_or(0);
            let link_name = r
                .get("LinkName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let pz_id = parse_u64_field(r.get("PullZoneId"))
                .or_else(|| link_name.parse::<u64>().ok().filter(|n| *n > 0));
            return Some((id, kind, link_name, pz_id));
        }
    }
    None
}

fn pz_record_matches(
    kind: u64,
    link_name: &str,
    existing_pz: Option<u64>,
    target_pz_id: u64,
) -> bool {
    kind == DNS_TYPE_PZ
        && (existing_pz == Some(target_pz_id) || link_name == target_pz_id.to_string())
}

fn compute_plan_hash(manifest: &HostManifest, actions: &[PlanAction]) -> Result<String, String> {
    let canonical = json!({
        "manifest": manifest,
        "actions": actions,
    });
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|err| format!("failed to serialize plan for hashing: {err}"))?;
    Ok(format!(
        "sha256:{}",
        crate::identity::hex(&Sha256::digest(&bytes))
    ))
}

/// Read-only inspection of live Bunny state producing a deterministic `Plan`.
pub fn plan(manifest: &HostManifest, transport: &mut dyn BunnyTransport) -> Result<Plan, String> {
    manifest.validate()?;
    let app_name = manifest.effective_application_name();
    let mgmt_host = manifest.management_hostname();
    let mut actions = Vec::new();

    let registry_id = find_ghcr_registry_id(transport)?;
    let dns_zone = if manifest.manage_dns {
        find_dns_zone(transport, &manifest.domain)?
    } else {
        None
    };
    let app = find_mc_app(transport, &app_name)?;

    if manifest.manage_dns && dns_zone.is_none() {
        actions.push(PlanAction {
            resource: format!("dns_zone:{}", manifest.domain),
            action: "create".to_owned(),
            detail: format!("create Bunny DNS zone {}", manifest.domain),
        });
    }

    let (mgmt_pz_id, app_pz_id) = app
        .as_ref()
        .map(|a| (a.management_pz_id, a.application_pz_id))
        .unwrap_or((None, None));
    let dns_zone_id = dns_zone.as_ref().map(|z| z.id);
    let nameservers = dns_zone
        .as_ref()
        .map(|z| z.nameservers.clone())
        .unwrap_or_default();

    let app_pz_data = match app_pz_id {
        Some(id) => Some(transport.request("GET", &format!("/pullzone/{id}"), None)?),
        None => None,
    };
    let mgmt_pz_data = match mgmt_pz_id {
        Some(id) => Some(transport.request("GET", &format!("/pullzone/{id}"), None)?),
        None => None,
    };
    let app_cdn = app_pz_data.as_ref().and_then(system_cdn_hostname);

    let desired_app = desired_mc_payload(
        manifest,
        registry_id,
        app_pz_id,
        dns_zone_id,
        app_cdn.as_deref(),
        app.as_ref().map(|a| &a.raw),
    );
    match &app {
        None => actions.push(PlanAction {
            resource: format!("mc_app:{app_name}"),
            action: "create".to_owned(),
            detail: format!(
                "create Magic Containers app in {} ({}:{}@{})",
                manifest.region,
                manifest.image_name,
                manifest.version,
                &manifest.image_digest[..19]
            ),
        }),
        Some(existing) if app_needs_update(&existing.raw, &desired_app) => {
            actions.push(PlanAction {
                resource: format!("mc_app:{app_name}"),
                action: "update".to_owned(),
                detail: format!(
                    "update Magic Containers app {} to {}@{}",
                    existing.id,
                    manifest.version,
                    &manifest.image_digest[..19]
                ),
            });
        }
        Some(_) => {}
    }

    for (label, pz_id, pz_data, websockets, hosts) in [
        (
            "management",
            mgmt_pz_id,
            mgmt_pz_data.as_ref(),
            true,
            vec![mgmt_host.clone()],
        ),
        (
            "application",
            app_pz_id,
            app_pz_data.as_ref(),
            !manifest.websocket_hosts.is_empty(),
            manifest.application_hostnames.clone(),
        ),
    ] {
        match (pz_id, pz_data) {
            (Some(id), Some(pz)) => {
                if pullzone_needs_policy_update(pz, websockets) {
                    actions.push(PlanAction {
                        resource: format!("pullzone:{label}:{id}"),
                        action: "update_policy".to_owned(),
                        detail: format!(
                            "disable cache/retries/legacy TLS, forward Host, websockets={websockets}"
                        ),
                    });
                }
                for host in &hosts {
                    if !has_hostname(pz, host) {
                        actions.push(PlanAction {
                            resource: format!("hostname:{host}"),
                            action: "add".to_owned(),
                            detail: format!("attach {host} to {label} Pull Zone {id}"),
                        });
                    }
                    let (has_cert, force_ssl) = hostname_cert_status(pz, host);
                    if !has_cert || !force_ssl {
                        actions.push(PlanAction {
                            resource: format!("tls:{host}"),
                            action: "ensure".to_owned(),
                            detail: format!("request free TLS and enable ForceSSL for {host}"),
                        });
                    }
                }
                if label == "application" {
                    for (host, has_cert) in pullzone_prunable_hosts(pz, manifest, dns_zone.as_ref())
                    {
                        if has_cert {
                            actions.push(PlanAction {
                                resource: format!("tls:{host}"),
                                action: "remove".to_owned(),
                                detail: format!(
                                    "remove TLS certificate for {host} from application Pull Zone {id}"
                                ),
                            });
                        }
                        actions.push(PlanAction {
                            resource: format!("hostname:{host}"),
                            action: "remove".to_owned(),
                            detail: format!("remove {host} from application Pull Zone {id}"),
                        });
                    }
                }
            }
            _ => {
                actions.push(PlanAction {
                    resource: format!("pullzone:{label}"),
                    action: "configure_after_app".to_owned(),
                    detail: format!(
                        "harden generated {label} Pull Zone (websockets={websockets}) and attach {} hostname(s)",
                        hosts.len()
                    ),
                });
            }
        }
    }

    if manifest.manage_dns {
        for (host, target_pz_id) in std::iter::once((mgmt_host.as_str(), mgmt_pz_id)).chain(
            manifest
                .application_hostnames
                .iter()
                .map(|h| (h.as_str(), app_pz_id)),
        ) {
            let rel = relative_dns_name(&manifest.domain, host);
            match (&dns_zone, target_pz_id) {
                (Some(zone), Some(pz_id)) => match find_dns_record(zone, &rel) {
                    Some((_, kind, link_name, existing_pz))
                        if pz_record_matches(kind, &link_name, existing_pz, pz_id) => {}
                    Some((id, DNS_TYPE_PZ, _, _)) => actions.push(PlanAction {
                        resource: format!("dns_record:{host}"),
                        action: "update".to_owned(),
                        detail: format!("point PZ record {id} to Pull Zone {pz_id}"),
                    }),
                    Some((id, kind, _, _)) => actions.push(PlanAction {
                        resource: format!("dns_record:{host}"),
                        action: "replace".to_owned(),
                        detail: format!(
                            "replace record {id} (type {kind}) with PZ record for Pull Zone {pz_id}"
                        ),
                    }),
                    None => actions.push(PlanAction {
                        resource: format!("dns_record:{host}"),
                        action: "create".to_owned(),
                        detail: format!("create PZ record {host} -> Pull Zone {pz_id}"),
                    }),
                },
                _ => actions.push(PlanAction {
                    resource: format!("dns_record:{host}"),
                    action: "ensure".to_owned(),
                    detail: format!("point {host} to generated Pull Zone"),
                }),
            }
        }
        if let Some(zone) = &dns_zone {
            for (rec_id, fqdn) in orphaned_managed_dns_records(zone, manifest) {
                actions.push(PlanAction {
                    resource: format!("dns_record:{fqdn}"),
                    action: "remove".to_owned(),
                    detail: format!("delete orphaned carrothole-managed DNS record {rec_id}"),
                });
            }
        }
    }

    let plan_hash = compute_plan_hash(manifest, &actions)?;
    Ok(Plan {
        app_name,
        domain: manifest.domain.clone(),
        management_hostname: mgmt_host,
        region: manifest.region.clone(),
        version: manifest.version.clone(),
        image_digest: manifest.image_digest.clone(),
        actions,
        plan_hash,
        app_id: app.map(|a| a.id),
        management_pullzone_id: mgmt_pz_id,
        application_pullzone_id: app_pz_id,
        dns_zone_id,
        nameservers,
    })
}

fn ensure_dns_record(
    transport: &mut dyn BunnyTransport,
    zone: &ExistingDnsZone,
    hostname: &str,
    pz_id: u64,
    pz_name: &str,
) -> Result<bool, String> {
    let rel = relative_dns_name(&zone.domain, hostname);
    let pz_id_str = pz_id.to_string();
    let value = if pz_name.is_empty() {
        pz_id_str.as_str()
    } else {
        pz_name
    };
    let body = json!({
        "Name": rel,
        "Type": DNS_TYPE_PZ,
        "Value": value,
        "PullZoneId": pz_id,
        "LinkName": pz_id_str,
        "Ttl": DNS_TTL,
        "Accelerated": false,
        "Disabled": false,
        "AutoSslIssuance": false,
        "Comment": "carrothole-managed"
    });
    match find_dns_record(zone, &rel) {
        Some((_, kind, link_name, existing_pz))
            if pz_record_matches(kind, &link_name, existing_pz, pz_id) =>
        {
            Ok(false)
        }
        Some((id, DNS_TYPE_PZ, _, _)) => {
            transport.request(
                "POST",
                &format!("/dnszone/{}/records/{id}", zone.id),
                Some(&body),
            )?;
            Ok(true)
        }
        Some((id, _, _, _)) => {
            transport.request(
                "DELETE",
                &format!("/dnszone/{}/records/{id}", zone.id),
                None,
            )?;
            transport.request("PUT", &format!("/dnszone/{}/records", zone.id), Some(&body))?;
            Ok(true)
        }
        None => {
            transport.request("PUT", &format!("/dnszone/{}/records", zone.id), Some(&body))?;
            Ok(true)
        }
    }
}

const NEW_DNS_TLS_RETRY_DELAYS: &[Duration] = &[
    Duration::from_secs(3),
    Duration::from_secs(5),
    Duration::from_secs(7),
];
const STEADY_TLS_RETRY_DELAYS: &[Duration] = &[Duration::from_secs(3)];
const POST_GITOPS_TLS_RETRY_DELAYS: &[Duration] = &[Duration::from_secs(3), Duration::from_secs(5)];

fn set_force_ssl(
    transport: &mut dyn BunnyTransport,
    pz_id: u64,
    host: &str,
    retry_delay: Option<Duration>,
) -> bool {
    let path = format!("/pullzone/{pz_id}/setForceSSL");
    let body = json!({ "Hostname": host, "ForceSSL": true });
    if transport.request("POST", &path, Some(&body)).is_ok() {
        return true;
    }
    if let Some(delay) = retry_delay {
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        return transport.request("POST", &path, Some(&body)).is_ok();
    }
    false
}

fn ensure_hostname_tls(
    transport: &mut dyn BunnyTransport,
    pz_id: u64,
    host: &str,
    retry_delays: &[Duration],
) -> bool {
    let force_ssl_retry = retry_delays
        .first()
        .copied()
        .map(|d| d.min(Duration::from_secs(2)));
    let cert_path = format!("/pullzone/loadFreeCertificate?hostname={host}");
    for attempt in 0..=retry_delays.len() {
        if attempt > 0 {
            let delay = retry_delays[attempt - 1];
            if !delay.is_zero() {
                thread::sleep(delay);
            }
        }
        if transport.request("GET", &cert_path, None).is_ok() {
            return set_force_ssl(transport, pz_id, host, force_ssl_retry);
        }
    }
    false
}

fn wait_for_pullzones(
    transport: &mut dyn BunnyTransport,
    app_id: &str,
) -> Result<(u64, u64), String> {
    for attempt in 0..PULLZONE_POLL_ATTEMPTS {
        let app = transport.request("GET", &format!("/mc/apps/{app_id}"), None)?;
        if let (Some(mgmt), Some(app_pz)) = extract_endpoint_pz_ids(&app) {
            return Ok((mgmt, app_pz));
        }
        if attempt + 1 < PULLZONE_POLL_ATTEMPTS {
            thread::sleep(PULLZONE_POLL_DELAY);
        }
    }
    Err(format!(
        "timed out waiting for Magic Containers app {app_id} to generate its Pull Zones"
    ))
}

/// Converge live Bunny infrastructure to match `manifest` in a single idempotent pass.
/// Never destroys existing MC apps, Pull Zones, or DNS zones.
pub fn apply(
    manifest: &HostManifest,
    transport: &mut dyn BunnyTransport,
    expected_plan_hash: Option<&str>,
) -> Result<DeployOutcome, String> {
    apply_with_tls_delays(
        manifest,
        transport,
        expected_plan_hash,
        NEW_DNS_TLS_RETRY_DELAYS,
        STEADY_TLS_RETRY_DELAYS,
    )
}

fn apply_with_tls_delays(
    manifest: &HostManifest,
    transport: &mut dyn BunnyTransport,
    expected_plan_hash: Option<&str>,
    new_dns_delays: &[Duration],
    steady_delays: &[Duration],
) -> Result<DeployOutcome, String> {
    let current_plan = plan(manifest, transport)?;
    if let Some(expected) = expected_plan_hash
        && current_plan.plan_hash != expected
    {
        return Err(format!(
            "plan drift detected: expected {expected}, live plan is {}",
            current_plan.plan_hash
        ));
    }

    let registry_id = find_ghcr_registry_id(transport)?;
    let dns_zone = if manifest.manage_dns {
        match find_dns_zone(transport, &manifest.domain)? {
            Some(zone) => Some(zone),
            None => {
                let created = transport.request(
                    "POST",
                    "/dnszone",
                    Some(&json!({ "Domain": manifest.domain })),
                )?;
                let id = created
                    .get("Id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "Bunny POST /dnszone did not return an Id".to_owned())?;
                Some(parse_dns_zone(&created, id, &manifest.domain))
            }
        }
    } else {
        None
    };

    let app_name = manifest.effective_application_name();
    let app_id = match find_mc_app(transport, &app_name)? {
        Some(existing) => {
            let app_cdn = match existing.application_pz_id {
                Some(id) => {
                    let pz = transport.request("GET", &format!("/pullzone/{id}"), None)?;
                    system_cdn_hostname(&pz)
                }
                None => None,
            };
            let desired = desired_mc_payload(
                manifest,
                registry_id,
                existing.application_pz_id,
                dns_zone.as_ref().map(|z| z.id),
                app_cdn.as_deref(),
                Some(&existing.raw),
            );
            if app_needs_update(&existing.raw, &desired) {
                transport.request("PUT", &format!("/mc/apps/{}", existing.id), Some(&desired))?;
            }
            existing.id
        }
        None => {
            let payload = desired_mc_payload(
                manifest,
                registry_id,
                None,
                dns_zone.as_ref().map(|z| z.id),
                None,
                None,
            );
            let created = transport.request("POST", "/mc/apps", Some(&payload))?;
            created
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Bunny POST /mc/apps did not return an id".to_owned())?
                .to_owned()
        }
    };

    let (mgmt_pz_id, app_pz_id) = wait_for_pullzones(transport, &app_id)?;
    let mgmt_host = manifest.management_hostname();
    let mut pending_tls = Vec::new();
    let mut mgmt_cdn = String::new();
    let mut app_cdn = String::new();

    for (label, pz_id, websockets, hosts) in [
        ("management", mgmt_pz_id, true, vec![mgmt_host.clone()]),
        (
            "application",
            app_pz_id,
            !manifest.websocket_hosts.is_empty(),
            manifest.application_hostnames.clone(),
        ),
    ] {
        let pz = transport.request("GET", &format!("/pullzone/{pz_id}"), None)?;
        if pullzone_needs_policy_update(&pz, websockets) {
            transport.request(
                "POST",
                &format!("/pullzone/{pz_id}"),
                Some(&pullzone_policy_payload(websockets)),
            )?;
        }
        let cdn = system_cdn_hostname(&pz).ok_or_else(|| {
            format!("Pull Zone {pz_id} ({label}) did not report a system CDN hostname")
        })?;
        if label == "management" {
            mgmt_cdn = cdn.clone();
        } else {
            app_cdn = cdn.clone();
        }
        for host in &hosts {
            let hostname_added = !has_hostname(&pz, host);
            if hostname_added {
                transport.request(
                    "POST",
                    &format!("/pullzone/{pz_id}/addHostname"),
                    Some(&json!({ "Hostname": host })),
                )?;
            }
            let pz_name = pz.get("Name").and_then(Value::as_str).unwrap_or_default();
            let dns_changed = match &dns_zone {
                Some(zone) => ensure_dns_record(transport, zone, host, pz_id, pz_name)?,
                None => false,
            };
            let delays = if hostname_added || dns_changed {
                new_dns_delays
            } else {
                steady_delays
            };
            let (has_cert, force_ssl) = hostname_cert_status(&pz, host);
            if !has_cert {
                if !ensure_hostname_tls(transport, pz_id, host, delays) {
                    pending_tls.push(host.clone());
                }
            } else if !force_ssl {
                let retry_delay = delays
                    .first()
                    .copied()
                    .map(|d| d.min(Duration::from_secs(2)));
                if !set_force_ssl(transport, pz_id, host, retry_delay) {
                    pending_tls.push(host.clone());
                }
            }
        }
        if label == "application" {
            for (host, has_cert) in pullzone_prunable_hosts(&pz, manifest, dns_zone.as_ref()) {
                if has_cert {
                    transport.request(
                        "DELETE",
                        &format!("/pullzone/{pz_id}/removeCertificate"),
                        Some(&json!({ "Hostname": host })),
                    )?;
                }
                transport.request(
                    "DELETE",
                    &format!("/pullzone/{pz_id}/removeHostname"),
                    Some(&json!({ "Hostname": host })),
                )?;
            }
        }
    }

    if let Some(zone) = &dns_zone {
        for (rec_id, _fqdn) in orphaned_managed_dns_records(zone, manifest) {
            transport.request(
                "DELETE",
                &format!("/dnszone/{}/records/{rec_id}", zone.id),
                None,
            )?;
        }
    }

    // In integrated provisioning mode, ensure the host container receives the exact
    // generated Pull Zone ID and CDN target once known.
    if manifest.provisioning.mode == ProvisioningMode::Integrated {
        let app_now = transport.request("GET", &format!("/mc/apps/{app_id}"), None)?;
        let desired = desired_mc_payload(
            manifest,
            registry_id,
            Some(app_pz_id),
            dns_zone.as_ref().map(|z| z.id),
            Some(&app_cdn),
            Some(&app_now),
        );
        if app_needs_update(&app_now, &desired) {
            transport.request("PUT", &format!("/mc/apps/{app_id}"), Some(&desired))?;
        }
    }

    Ok(DeployOutcome {
        app_name,
        app_id,
        domain: manifest.domain.clone(),
        management_url: format!("https://{mgmt_host}"),
        management_hostname: mgmt_host,
        management_pullzone_id: mgmt_pz_id,
        management_cdn_hostname: mgmt_cdn,
        application_pullzone_id: app_pz_id,
        application_cdn_hostname: app_cdn,
        dns_zone_id: dns_zone.as_ref().map(|z| z.id),
        nameservers: dns_zone.map(|z| z.nameservers).unwrap_or_default(),
        pending_tls,
        plan_hash: current_plan.plan_hash,
    })
}

/// Retry free TLS issuance and `ForceSSL` for any hostnames still marked pending
/// (for example after GitOps setup gave Bunny DNS time to propagate).
pub fn retry_pending_tls(
    manifest: &HostManifest,
    transport: &mut dyn BunnyTransport,
    outcome: &mut DeployOutcome,
) {
    retry_pending_tls_with_delays(manifest, transport, outcome, POST_GITOPS_TLS_RETRY_DELAYS);
}

fn retry_pending_tls_with_delays(
    manifest: &HostManifest,
    transport: &mut dyn BunnyTransport,
    outcome: &mut DeployOutcome,
    retry_delays: &[Duration],
) {
    if outcome.pending_tls.is_empty() {
        return;
    }
    let mgmt_host = manifest.management_hostname();
    let force_ssl_retry = retry_delays
        .first()
        .copied()
        .map(|d| d.min(Duration::from_secs(2)));
    let mut still_pending = Vec::new();
    for host in outcome.pending_tls.drain(..) {
        let pz_id = if host.eq_ignore_ascii_case(&mgmt_host) {
            outcome.management_pullzone_id
        } else {
            outcome.application_pullzone_id
        };
        let (has_cert, force_ssl) =
            match transport.request("GET", &format!("/pullzone/{pz_id}"), None) {
                Ok(pz) => hostname_cert_status(&pz, &host),
                Err(_) => {
                    still_pending.push(host);
                    continue;
                }
            };
        let ok = if has_cert && force_ssl {
            true
        } else if has_cert {
            set_force_ssl(transport, pz_id, &host, force_ssl_retry)
        } else {
            ensure_hostname_tls(transport, pz_id, &host, retry_delays)
        };
        if !ok {
            still_pending.push(host);
        }
    }
    outcome.pending_tls = still_pending;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::deploy::manifest::ReleaseChannel;

    struct MockBunny {
        apps: Vec<Value>,
        pullzones: Vec<Value>,
        zones: Vec<Value>,
        calls: Vec<(String, String)>,
        fail_tls_attempts: usize,
        tls_attempts: usize,
    }

    impl MockBunny {
        fn new() -> Self {
            Self {
                apps: Vec::new(),
                pullzones: Vec::new(),
                zones: Vec::new(),
                calls: Vec::new(),
                fail_tls_attempts: 0,
                tls_attempts: 0,
            }
        }

        fn set_hostname_flag(&mut self, host: &str, field: &str, value: bool) {
            for pz in &mut self.pullzones {
                if let Some(arr) = pz.get_mut("Hostnames").and_then(Value::as_array_mut) {
                    for entry in arr {
                        if entry
                            .get("Value")
                            .and_then(Value::as_str)
                            .is_some_and(|v| v.eq_ignore_ascii_case(host))
                        {
                            entry[field] = json!(value);
                        }
                    }
                }
            }
        }
    }

    impl BunnyTransport for MockBunny {
        fn request(
            &mut self,
            method: &str,
            path: &str,
            body: Option<&Value>,
        ) -> Result<Value, String> {
            self.calls.push((method.to_owned(), path.to_owned()));
            match (method, path) {
                ("GET", "/mc/registries") => {
                    Ok(json!({ "items": [{ "id": 1156, "displayName": "GitHub Public" }] }))
                }
                ("GET", "/dnszone") => Ok(Value::Array(self.zones.clone())),
                ("POST", "/dnszone") => {
                    let dom = body
                        .and_then(|b| b.get("Domain"))
                        .and_then(Value::as_str)
                        .unwrap();
                    let zone = json!({
                        "Id": 100,
                        "Domain": dom,
                        "Nameserver1": "kiki.bunny.net",
                        "Nameserver2": "coco.bunny.net",
                        "Records": []
                    });
                    self.zones.push(zone.clone());
                    Ok(zone)
                }
                ("GET", "/dnszone/100") => Ok(self.zones[0].clone()),
                ("PUT", "/dnszone/100/records") => {
                    let mut rec = body.unwrap().clone();
                    let next_id = self.zones[0]["Records"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|r| r.get("Id").and_then(Value::as_u64))
                        .max()
                        .unwrap_or(0)
                        + 1;
                    rec["Id"] = json!(next_id);
                    // Mirror Bunny GET /dnszone/{id} shape for Type 7 PZ records:
                    // PullZoneId is null and LinkName holds the string Pull Zone ID.
                    if rec.get("Type").and_then(Value::as_u64) == Some(DNS_TYPE_PZ) {
                        if let Some(pz_id) = rec.get("PullZoneId").and_then(Value::as_u64) {
                            rec["LinkName"] = json!(pz_id.to_string());
                        }
                        rec["PullZoneId"] = Value::Null;
                    }
                    self.zones[0]["Records"]
                        .as_array_mut()
                        .unwrap()
                        .push(rec.clone());
                    Ok(rec)
                }
                ("POST", p) if p.starts_with("/dnszone/100/records/") => {
                    let rec_id: u64 = p
                        .strip_prefix("/dnszone/100/records/")
                        .unwrap()
                        .parse()
                        .unwrap();
                    let mut rec = body.unwrap().clone();
                    rec["Id"] = json!(rec_id);
                    if rec.get("Type").and_then(Value::as_u64) == Some(DNS_TYPE_PZ) {
                        if let Some(pz_id) = rec.get("PullZoneId").and_then(Value::as_u64) {
                            rec["LinkName"] = json!(pz_id.to_string());
                        }
                        rec["PullZoneId"] = Value::Null;
                    }
                    let records = self.zones[0]["Records"].as_array_mut().unwrap();
                    let pos = records
                        .iter()
                        .position(|r| r.get("Id").and_then(Value::as_u64) == Some(rec_id))
                        .expect("updated DNS record must exist");
                    records[pos] = rec.clone();
                    Ok(rec)
                }
                ("DELETE", p) if p.starts_with("/dnszone/100/records/") => {
                    let rec_id: u64 = p
                        .strip_prefix("/dnszone/100/records/")
                        .unwrap()
                        .parse()
                        .unwrap();
                    let records = self.zones[0]["Records"].as_array_mut().unwrap();
                    let before = records.len();
                    records.retain(|r| r.get("Id").and_then(Value::as_u64) != Some(rec_id));
                    assert!(
                        records.len() < before,
                        "deleted missing DNS record {rec_id}"
                    );
                    Ok(Value::Null)
                }
                ("GET", "/mc/apps") => Ok(json!({ "items": self.apps })),
                ("PUT", "/mc/apps/app-123") => {
                    let mut app = body.unwrap().clone();
                    if let (Some(prev_eps), Some(new_eps)) = (
                        self.apps[0]
                            .pointer("/containerTemplates/0/endpoints")
                            .and_then(Value::as_array),
                        app.pointer_mut("/containerTemplates/0/endpoints")
                            .and_then(Value::as_array_mut),
                    ) {
                        for (prev, next) in prev_eps.iter().zip(new_eps.iter_mut()) {
                            if let Some(pz) = prev.get("pullZoneId") {
                                next["pullZoneId"] = pz.clone();
                            }
                        }
                    }
                    self.apps[0] = app.clone();
                    Ok(app)
                }
                ("POST", "/mc/apps") => {
                    let mut app = body.unwrap().clone();
                    app["id"] = json!("app-123");
                    app["containerTemplates"][0]["id"] = json!("app-123-host");
                    app["containerTemplates"][0]["endpoints"][0]["pullZoneId"] = json!("201");
                    app["containerTemplates"][0]["endpoints"][1]["pullZoneId"] = json!("202");
                    self.apps.push(app.clone());
                    self.pullzones.push(json!({
                        "Id": 201,
                        "Hostnames": [{ "Value": "app-201.b-cdn.net", "IsSystemHostname": true, "IsManagedHostname": false }]
                    }));
                    self.pullzones.push(json!({
                        "Id": 202,
                        "Hostnames": [{ "Value": "mgmt-202.b-cdn.net", "IsSystemHostname": true, "IsManagedHostname": false }]
                    }));
                    Ok(app)
                }
                ("GET", "/mc/apps/app-123") => Ok(self.apps[0].clone()),
                ("GET", "/pullzone/201") => Ok(self.pullzones[0].clone()),
                ("GET", "/pullzone/202") => Ok(self.pullzones[1].clone()),
                ("POST", "/pullzone/201") | ("POST", "/pullzone/202") => {
                    let idx = if path.ends_with("201") { 0 } else { 1 };
                    if let Some(obj) = body.and_then(Value::as_object) {
                        for (k, v) in obj {
                            self.pullzones[idx][k] = v.clone();
                        }
                    }
                    Ok(self.pullzones[idx].clone())
                }
                ("POST", "/pullzone/201/addHostname") | ("POST", "/pullzone/202/addHostname") => {
                    let idx = if path.contains("/201/") { 0 } else { 1 };
                    let h = body.unwrap()["Hostname"].clone();
                    self.pullzones[idx]["Hostnames"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({
                            "Value": h,
                            "IsSystemHostname": false,
                            "IsManagedHostname": false,
                            "HasCertificate": false,
                            "ForceSSL": false
                        }));
                    Ok(Value::Null)
                }
                ("DELETE", "/pullzone/201/removeCertificate") => {
                    let host = body.unwrap()["Hostname"].as_str().unwrap().to_owned();
                    self.set_hostname_flag(&host, "HasCertificate", false);
                    Ok(Value::Null)
                }
                ("DELETE", "/pullzone/201/removeHostname") => {
                    let host = body.unwrap()["Hostname"].as_str().unwrap();
                    let arr = self.pullzones[0]["Hostnames"].as_array_mut().unwrap();
                    let pos = arr
                        .iter()
                        .position(|h| {
                            h.get("Value")
                                .and_then(Value::as_str)
                                .is_some_and(|v| v.eq_ignore_ascii_case(host))
                        })
                        .expect("hostname must exist before removeHostname");
                    assert!(
                        !arr[pos]
                            .get("HasCertificate")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        "removeCertificate must be called before removeHostname"
                    );
                    arr.remove(pos);
                    Ok(Value::Null)
                }
                ("GET", p) if p.starts_with("/pullzone/loadFreeCertificate?hostname=") => {
                    self.tls_attempts += 1;
                    if self.tls_attempts <= self.fail_tls_attempts {
                        return Err("DNS not yet propagated".to_owned());
                    }
                    let host = p
                        .strip_prefix("/pullzone/loadFreeCertificate?hostname=")
                        .unwrap()
                        .to_owned();
                    self.set_hostname_flag(&host, "HasCertificate", true);
                    Ok(Value::Null)
                }
                ("POST", p) if p.ends_with("/setForceSSL") => {
                    let host = body.unwrap()["Hostname"].as_str().unwrap().to_owned();
                    let force = body.unwrap()["ForceSSL"].as_bool().unwrap();
                    self.set_hostname_flag(&host, "ForceSSL", force);
                    Ok(Value::Null)
                }
                _ => Err(format!("unexpected mock call: {method} {path}")),
            }
        }
    }

    fn test_manifest() -> HostManifest {
        HostManifest {
            domain: "example.com".to_owned(),
            region: "SE".to_owned(),
            version: "1.0.0-rc.33".to_owned(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            owner_public_key: "b".repeat(64),
            channel: ReleaseChannel::Rc,
            application_hostnames: vec!["api.example.com".to_owned()],
            websocket_hosts: Vec::new(),
            forward_client_ip: true,
            manage_dns: true,
            volume_size_gb: 1,
            application_name: None,
            image_namespace: "zimme".to_owned(),
            image_name: "carrothole-host".to_owned(),
            provisioning: Default::default(),
            gitops: None,
        }
    }

    #[test]
    fn apply_converges_and_subsequent_plan_is_empty() {
        let manifest = test_manifest();
        let mut mock = MockBunny::new();
        let first_plan = plan(&manifest, &mut mock).unwrap();
        assert!(!first_plan.actions.is_empty());

        let outcome = apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&first_plan.plan_hash),
            &[Duration::ZERO, Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        assert_eq!(outcome.app_id, "app-123");
        assert_eq!(outcome.management_pullzone_id, 202);
        assert_eq!(outcome.application_pullzone_id, 201);
        assert!(outcome.pending_tls.is_empty());

        let second_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            second_plan.actions.is_empty(),
            "expected converged plan: {:?}",
            second_plan.actions
        );
    }

    #[test]
    fn apply_retries_transient_tls_failure_after_dns_change() {
        let manifest = test_manifest();
        let mut mock = MockBunny::new();
        mock.fail_tls_attempts = 2;
        let first_plan = plan(&manifest, &mut mock).unwrap();

        let outcome = apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&first_plan.plan_hash),
            &[Duration::ZERO, Duration::ZERO, Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        assert!(outcome.pending_tls.is_empty());
        assert_eq!(mock.tls_attempts, 4);

        let second_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            second_plan.actions.is_empty(),
            "expected converged plan: {:?}",
            second_plan.actions
        );
    }

    #[test]
    fn retry_pending_tls_clears_hosts_once_dns_propagates() {
        let manifest = test_manifest();
        let mut mock = MockBunny::new();
        mock.fail_tls_attempts = 10;

        let mut outcome =
            apply_with_tls_delays(&manifest, &mut mock, None, &[Duration::ZERO], &[]).unwrap();
        assert_eq!(
            outcome.pending_tls,
            vec![
                "carrothole.example.com".to_owned(),
                "api.example.com".to_owned()
            ]
        );

        // DNS propagates now.
        mock.fail_tls_attempts = 0;
        retry_pending_tls_with_delays(&manifest, &mut mock, &mut outcome, &[Duration::ZERO]);
        assert!(outcome.pending_tls.is_empty());

        let second_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            second_plan.actions.is_empty(),
            "expected converged plan: {:?}",
            second_plan.actions
        );
    }

    #[test]
    fn websocket_hosts_configures_env_and_application_pullzone_websockets() {
        let mut manifest = test_manifest();
        manifest.websocket_hosts = vec!["api.example.com".to_owned()];
        let mut mock = MockBunny::new();

        let first_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            first_plan
                .actions
                .iter()
                .any(|a| a.resource == "pullzone:application"
                    && a.detail.contains("websockets=true"))
        );

        apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&first_plan.plan_hash),
            &[Duration::ZERO, Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();

        assert_eq!(mock.pullzones[0]["EnableWebSockets"], json!(true));
        assert_eq!(mock.pullzones[1]["EnableWebSockets"], json!(true));
        let env = mock.apps[0]["containerTemplates"][0]["environmentVariables"]
            .as_array()
            .unwrap();
        assert!(env.iter().any(|e| {
            e["name"] == "CARROTHOLE_WEBSOCKET_HOSTS" && e["value"] == "api.example.com"
        }));
        assert!(plan(&manifest, &mut mock).unwrap().actions.is_empty());

        manifest.websocket_hosts.clear();
        let disable_plan = plan(&manifest, &mut mock).unwrap();
        assert!(disable_plan.actions.iter().any(|a| {
            a.resource == "pullzone:application:201" && a.detail.contains("websockets=false")
        }));
        apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&disable_plan.plan_hash),
            &[Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        assert_eq!(mock.pullzones[0]["EnableWebSockets"], json!(false));
        assert_eq!(mock.pullzones[1]["EnableWebSockets"], json!(true));
        let env_after = mock.apps[0]["containerTemplates"][0]["environmentVariables"]
            .as_array()
            .unwrap();
        assert!(
            !env_after
                .iter()
                .any(|e| e["name"] == "CARROTHOLE_WEBSOCKET_HOSTS")
        );
        assert!(plan(&manifest, &mut mock).unwrap().actions.is_empty());
    }

    #[test]
    fn prunes_removed_application_hostnames_and_orphaned_managed_cnames_safely() {
        let mut manifest = test_manifest();
        manifest.application_hostnames =
            vec!["api.example.com".to_owned(), "old.example.com".to_owned()];
        let mut mock = MockBunny::new();
        apply_with_tls_delays(
            &manifest,
            &mut mock,
            None,
            &[Duration::ZERO, Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();

        // Add protected Bunny-managed hostname, dynamic worker DNS/PZ hostname, and manual user record.
        mock.pullzones[0]["Hostnames"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Value": "managed-alias.b-cdn.net",
                "IsSystemHostname": false,
                "IsManagedHostname": true,
                "HasCertificate": true,
                "ForceSSL": true
            }));
        mock.pullzones[0]["Hostnames"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Value": "dyn.example.com",
                "IsSystemHostname": false,
                "IsManagedHostname": false,
                "HasCertificate": true,
                "ForceSSL": true
            }));
        mock.zones[0]["Records"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Id": 91,
                "Name": "dyn",
                "Type": DNS_TYPE_CNAME,
                "Value": "app-201.b-cdn.net",
                "Comment": "carrothole:v1:deadbeef"
            }));
        mock.zones[0]["Records"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Id": 92,
                "Name": "manual",
                "Type": DNS_TYPE_CNAME,
                "Value": "other.example.net"
            }));

        manifest.application_hostnames = vec!["api.example.com".to_owned()];
        let prune_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            prune_plan
                .actions
                .iter()
                .any(|a| a.resource == "tls:old.example.com" && a.action == "remove")
        );
        assert!(
            prune_plan
                .actions
                .iter()
                .any(|a| a.resource == "hostname:old.example.com" && a.action == "remove")
        );
        assert!(
            prune_plan
                .actions
                .iter()
                .any(|a| a.resource == "dns_record:old.example.com" && a.action == "remove")
        );
        assert!(
            !prune_plan
                .actions
                .iter()
                .any(|a| a.resource.contains("dyn.example.com"))
        );
        assert!(
            !prune_plan
                .actions
                .iter()
                .any(|a| a.resource.contains("manual.example.com"))
        );
        assert!(
            !prune_plan
                .actions
                .iter()
                .any(|a| a.resource.contains("managed-alias"))
        );

        mock.calls.clear();
        apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&prune_plan.plan_hash),
            &[Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();

        let rem_cert_idx = mock
            .calls
            .iter()
            .position(|(m, p)| m == "DELETE" && p == "/pullzone/201/removeCertificate")
            .expect("removeCertificate must be called");
        let rem_host_idx = mock
            .calls
            .iter()
            .position(|(m, p)| m == "DELETE" && p == "/pullzone/201/removeHostname")
            .expect("removeHostname must be called");
        assert!(rem_cert_idx < rem_host_idx);

        let app_hosts: Vec<_> = mock.pullzones[0]["Hostnames"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h.get("Value").and_then(Value::as_str))
            .collect();
        assert!(app_hosts.contains(&"api.example.com"));
        assert!(app_hosts.contains(&"dyn.example.com"));
        assert!(app_hosts.contains(&"managed-alias.b-cdn.net"));
        assert!(!app_hosts.contains(&"old.example.com"));

        let dns_names: Vec<_> = mock.zones[0]["Records"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r.get("Name").and_then(Value::as_str))
            .collect();
        assert!(dns_names.contains(&"api"));
        assert!(dns_names.contains(&"dyn"));
        assert!(dns_names.contains(&"manual"));
        assert!(!dns_names.contains(&"old"));

        assert!(plan(&manifest, &mut mock).unwrap().actions.is_empty());
    }

    #[test]
    fn migrates_legacy_cname_to_pz_record_and_supports_apex_and_idempotency() {
        let mut manifest = test_manifest();
        manifest.application_hostnames =
            vec!["example.com".to_owned(), "api.example.com".to_owned()];
        let mut mock = MockBunny::new();
        // Pre-populate legacy CNAME for management hostname and an orphaned legacy CNAME.
        mock.zones.push(json!({
            "Id": 100,
            "Domain": "example.com",
            "Nameserver1": "kiki.bunny.net",
            "Nameserver2": "coco.bunny.net",
            "Records": [
                {
                    "Id": 50,
                    "Name": "carrothole",
                    "Type": DNS_TYPE_CNAME,
                    "Value": "mgmt-202.b-cdn.net",
                    "Comment": "carrothole-managed"
                },
                {
                    "Id": 51,
                    "Name": "legacy-old",
                    "Type": DNS_TYPE_CNAME,
                    "Value": "app-201.b-cdn.net",
                    "Comment": "carrothole-managed"
                }
            ]
        }));

        // Initial apply creates app/pullzones and replaces legacy CNAME with PZ record.
        let outcome = apply_with_tls_delays(
            &manifest,
            &mut mock,
            None,
            &[Duration::ZERO, Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        assert!(outcome.pending_tls.is_empty());

        let del_legacy = mock
            .calls
            .iter()
            .position(|(m, p)| m == "DELETE" && p == "/dnszone/100/records/50")
            .expect("legacy CNAME must be deleted before recreating as PZ");
        let put_records = mock
            .calls
            .iter()
            .position(|(m, p)| m == "PUT" && p == "/dnszone/100/records")
            .expect("PZ record must be created with PUT");
        assert!(del_legacy < put_records);
        assert!(
            mock.calls
                .iter()
                .any(|(m, p)| m == "DELETE" && p == "/dnszone/100/records/51"),
            "orphaned legacy CNAME must be pruned"
        );

        let records = mock.zones[0]["Records"].as_array().unwrap();
        assert_eq!(records.len(), 3);
        for (rel, expected_pz) in [("carrothole", "202"), ("", "201"), ("api", "201")] {
            let rec = records
                .iter()
                .find(|r| r.get("Name").and_then(Value::as_str) == Some(rel))
                .unwrap_or_else(|| panic!("missing record for {rel:?}"));
            assert_eq!(rec["Type"], json!(DNS_TYPE_PZ));
            assert_eq!(rec["LinkName"], json!(expected_pz));
            assert_eq!(rec["PullZoneId"], Value::Null);
            assert_eq!(rec["Comment"], json!("carrothole-managed"));
        }

        // Second plan must be completely converged (idempotent via LinkName).
        let second_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            second_plan.actions.is_empty(),
            "expected converged PZ plan: {:?}",
            second_plan.actions
        );

        // Removing a PZ-backed hostname prunes it cleanly.
        manifest.application_hostnames = vec!["example.com".to_owned()];
        let prune_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            prune_plan
                .actions
                .iter()
                .any(|a| a.resource == "dns_record:api.example.com" && a.action == "remove")
        );
        apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&prune_plan.plan_hash),
            &[Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        assert!(plan(&manifest, &mut mock).unwrap().actions.is_empty());
    }

    #[test]
    fn skips_pullzone_pruning_in_integrated_mode_without_dns_zone_and_protects_worker_zone() {
        let mut worker_manifest = test_manifest();
        worker_manifest.manage_dns = false;
        worker_manifest.provisioning = crate::deploy::manifest::ProvisioningConfig {
            mode: ProvisioningMode::Worker,
            worker_dns_zone_domain: Some("apps.example.com".to_owned()),
            provision_public_key: Some("c".repeat(64)),
        };
        let mut mock = MockBunny::new();
        apply_with_tls_delays(
            &worker_manifest,
            &mut mock,
            None,
            &[Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        mock.pullzones[0]["Hostnames"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!({
                    "Value": "r1.apps.example.com",
                    "IsSystemHostname": false,
                    "IsManagedHostname": false,
                    "HasCertificate": false,
                    "ForceSSL": false
                }),
                json!({
                    "Value": "stale.example.com",
                    "IsSystemHostname": false,
                    "IsManagedHostname": false,
                    "HasCertificate": false,
                    "ForceSSL": false
                }),
            ]);
        apply_with_tls_delays(
            &worker_manifest,
            &mut mock,
            None,
            &[Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        let worker_hosts: Vec<_> = mock.pullzones[0]["Hostnames"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h.get("Value").and_then(Value::as_str))
            .collect();
        assert!(worker_hosts.contains(&"r1.apps.example.com"));
        assert!(!worker_hosts.contains(&"stale.example.com"));

        // Integrated mode with unavailable DNS zone skips Pull Zone hostname pruning.
        let mut integrated_manifest = test_manifest();
        integrated_manifest.provisioning = crate::deploy::manifest::ProvisioningConfig {
            mode: ProvisioningMode::Integrated,
            worker_dns_zone_domain: None,
            provision_public_key: None,
        };
        let mut integrated_mock = MockBunny::new();
        integrated_mock.apps.push(json!({
            "id": "app-123",
            "name": "carrothole-example-com",
            "containerTemplates": [{
                "id": "app-123-host",
                "endpoints": [
                    { "displayName": "application", "pullZoneId": "201" },
                    { "displayName": "management", "pullZoneId": "202" }
                ]
            }]
        }));
        integrated_mock.pullzones.push(json!({
            "Id": 201,
            "Hostnames": [
                { "Value": "app-201.b-cdn.net", "IsSystemHostname": true, "IsManagedHostname": false },
                { "Value": "dyn-route.example.com", "IsSystemHostname": false, "IsManagedHostname": false, "HasCertificate": true }
            ]
        }));
        integrated_mock.pullzones.push(json!({
            "Id": 202,
            "Hostnames": [
                { "Value": "mgmt-202.b-cdn.net", "IsSystemHostname": true, "IsManagedHostname": false }
            ]
        }));
        let p = plan(&integrated_manifest, &mut integrated_mock).unwrap();
        assert!(!p.actions.iter().any(|a| a.action == "remove"));
    }

    #[test]
    fn hardens_single_region_single_replica_and_pullzone_policy() {
        let manifest = test_manifest();
        let mut mock = MockBunny::new();
        let first_plan = plan(&manifest, &mut mock).unwrap();
        apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&first_plan.plan_hash),
            &[Duration::ZERO, Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();

        let app = &mock.apps[0];
        assert_eq!(app["runtimeType"], "Shared");
        assert_eq!(app["autoScaling"]["min"], 1);
        assert_eq!(app["autoScaling"]["max"], 1);
        assert_eq!(app["regionSettings"]["maxAllowedRegions"], 1);
        assert_eq!(app["regionSettings"]["allowedRegionIds"], json!(["SE"]));
        assert_eq!(app["regionSettings"]["requiredRegionIds"], json!(["SE"]));
        assert_eq!(
            app["containerTemplates"][0]["volumeMounts"][0]["mountPath"],
            "/data"
        );
        let env_vars = app["containerTemplates"][0]["environmentVariables"]
            .as_array()
            .unwrap();
        assert!(
            env_vars.contains(&json!({"name": "CARROTHOLE_FORWARD_CLIENT_IP", "value": "true"}))
        );
        let mut disabled = test_manifest();
        disabled.forward_client_ip = false;
        let disabled_env = desired_env(&disabled, None, None, None);
        assert!(
            !disabled_env
                .iter()
                .any(|e| e["name"] == "CARROTHOLE_FORWARD_CLIENT_IP")
        );
        for probe in ["liveness", "readiness", "startup"] {
            assert_eq!(
                app["containerTemplates"][0]["probes"][probe]["httpGet"]["request"]["path"],
                "/healthz"
            );
            assert_eq!(
                app["containerTemplates"][0]["probes"][probe]["httpGet"]["request"]["portNumber"],
                8080
            );
        }

        for (idx, expected_ws) in [(0usize, false), (1usize, true)] {
            let pz = &mock.pullzones[idx];
            assert_eq!(pz["EnableWebSockets"], expected_ws);
            assert_eq!(pz["AddHostHeader"], true);
            assert_eq!(pz["EnableTLS1"], false);
            assert_eq!(pz["EnableTLS1_1"], false);
            assert_eq!(pz["OriginRetries"], 0);
            assert_eq!(pz["OriginRetryConnectionTimeout"], false);
            assert_eq!(pz["OriginRetry5XXResponses"], false);
            assert_eq!(pz["OriginRetryResponseTimeout"], false);
            assert_eq!(pz["CacheControlMaxAgeOverride"], 0);
            assert_eq!(pz["CacheControlPublicMaxAgeOverride"], 0);
            assert_eq!(pz["EnableSmartCache"], false);
            assert_eq!(pz["CacheErrorResponses"], false);
            assert_eq!(pz["EnableCacheSlice"], false);
            assert_eq!(pz["IgnoreQueryStrings"], false);
        }
    }

    #[test]
    fn desired_env_passes_host_config_reject_unknown_and_parsing_for_all_modes() {
        let worker_key =
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c".to_owned();
        for mode in [
            ProvisioningMode::Reviewed,
            ProvisioningMode::Integrated,
            ProvisioningMode::Worker,
        ] {
            for forward_client_ip in [true, false] {
                let mut manifest = test_manifest();
                manifest.application_hostnames = vec!["api.example.com".to_owned()];
                manifest.websocket_hosts = vec!["api.example.com".to_owned()];
                manifest.forward_client_ip = forward_client_ip;
                manifest.provisioning.mode = mode;
                let (pz_id, zone_id, cdn_domain) = match mode {
                    ProvisioningMode::Reviewed => (None, None, None),
                    ProvisioningMode::Integrated => (Some(201), Some(101), Some("app.b-cdn.net")),
                    ProvisioningMode::Worker => {
                        manifest.provisioning.provision_public_key = Some(worker_key.clone());
                        manifest.provisioning.worker_dns_zone_domain =
                            Some("apps.example.com".to_owned());
                        (None, None, None)
                    }
                };
                let env_map: std::collections::HashMap<String, String> =
                    desired_env(&manifest, pz_id, zone_id, cdn_domain)
                        .into_iter()
                        .map(|entry| {
                            (
                                entry["name"].as_str().unwrap().to_owned(),
                                entry["value"].as_str().unwrap().to_owned(),
                            )
                        })
                        .collect();
                assert_eq!(
                    crate::config::reject_unknown(
                        env_map.keys().map(String::as_str),
                        &crate::config::HostConfig::KEYS,
                    ),
                    Ok(())
                );
                let cfg = crate::config::HostConfig::from_lookup(|k| env_map.get(k).cloned())
                    .unwrap_or_else(|e| panic!("mode={mode:?} forward={forward_client_ip}: {e}"));
                assert_eq!(cfg.forward_client_ip, forward_client_ip);
                let expected_zone = match mode {
                    ProvisioningMode::Reviewed | ProvisioningMode::Integrated => "example.com",
                    ProvisioningMode::Worker => "apps.example.com",
                };
                assert_eq!(cfg.trusted_http_zone.as_deref(), Some(expected_zone));
            }
        }
    }
}
