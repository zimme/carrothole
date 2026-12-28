//! Process-local telemetry, bounded per-tunnel/device breakdowns, and route cancellation hub.
use crate::{
    identity::EnrollmentId,
    policy::RequestId,
    quic::{CancelTrigger, StreamBudget},
    transport::CloseReason,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

pub(super) const MAX_TRACKED_TUNNELS: usize = 256;
pub(super) const MAX_TRACKED_DEVICES: usize = 128;
const RING_MINUTES: usize = 60;

/// Fixed TTFB histogram upper bounds in microseconds:
/// 1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1000ms, 5000ms, plus +inf.
const TTFB_BOUNDS_US: [u64; 10] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 5_000_000,
];
const TTFB_BUCKET_COUNT: usize = TTFB_BOUNDS_US.len() + 1;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MinuteBucket {
    pub minute: u64,
    pub requests: u64,
    #[serde(rename = "errors4xx")]
    pub errors_4xx: u64,
    #[serde(rename = "errors5xx")]
    pub errors_5xx: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum TelemetryProtocol {
    Http,
    Tcp,
    Udp,
}

#[derive(Clone, Debug)]
struct TunnelEntry {
    enrollment: EnrollmentId,
    protocol: TelemetryProtocol,
    requests: u64,
    bytes_in: u64,
    bytes_out: u64,
    status_2xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    active_connections: u64,
    ttfb_sum_us: u64,
    ttfb_count: u64,
    last_activity_at: u64,
}

#[derive(Clone, Debug)]
struct DeviceEntry {
    requests: u64,
    bytes_in: u64,
    bytes_out: u64,
    active_connections: u64,
    status_2xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    last_activity_at: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RequestStatusCounts {
    #[serde(rename = "s2xx")]
    pub s2xx: u64,
    #[serde(rename = "s4xx")]
    pub s4xx: u64,
    #[serde(rename = "s5xx")]
    pub s5xx: u64,
    pub other: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RequestMetrics {
    pub total: u64,
    pub per_minute: f64,
    pub status: RequestStatusCounts,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LatencyMetrics {
    pub avg: f64,
    pub p50: f64,
    pub p95: f64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TrafficMetrics {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub tcp_bytes: u64,
    pub udp_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConnectionMetrics {
    pub http_active: u64,
    pub tcp_active: u64,
    pub udp_associations: u64,
    pub sessions_active: usize,
    pub sessions_pending: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TunnelMetrics {
    pub request_id: String,
    pub enrollment_id: String,
    pub protocol: TelemetryProtocol,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    #[serde(rename = "status2xx")]
    pub status_2xx: u64,
    #[serde(rename = "status4xx")]
    pub status_4xx: u64,
    #[serde(rename = "status5xx")]
    pub status_5xx: u64,
    pub active_connections: u64,
    pub avg_latency_ms: f64,
    pub last_activity_at: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeviceMetrics {
    pub enrollment_id: String,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub active_connections: u64,
    #[serde(rename = "status2xx")]
    pub status_2xx: u64,
    #[serde(rename = "status4xx")]
    pub status_4xx: u64,
    #[serde(rename = "status5xx")]
    pub status_5xx: u64,
    pub last_activity_at: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TelemetrySnapshot {
    pub host_started_at: u64,
    pub uptime_seconds: u64,
    pub generated_at: u64,
    pub requests: RequestMetrics,
    pub latency_ms: LatencyMetrics,
    pub traffic: TrafficMetrics,
    pub connections: ConnectionMetrics,
    pub series: Vec<MinuteBucket>,
    pub tunnels: Vec<TunnelMetrics>,
    pub devices: Vec<DeviceMetrics>,
}

/// Lightweight registry of active HTTP/TCP/UDP route cancel triggers.
/// Owned inside `Counters` so `application.rs`, `listener.rs`, and `udp_listener.rs`
/// can register triggers without altering `devices::Activity::track` or `provision.rs`.
#[derive(Default)]
struct CancelHub(Mutex<HashMap<RequestId, Weak<CancelTrigger>>>);

impl CancelHub {
    fn register(&self, id: RequestId, trigger: &Arc<CancelTrigger>) {
        if let Ok(mut map) = self.0.lock() {
            map.retain(|_, existing| existing.strong_count() > 0);
            map.insert(id, Arc::downgrade(trigger));
        }
    }

    fn cancel(&self, id: &RequestId) -> bool {
        let trigger = self
            .0
            .lock()
            .ok()
            .and_then(|mut map| map.remove(id)?.upgrade());
        if let Some(trigger) = trigger {
            trigger.cancel(CloseReason::RouteGone);
            true
        } else {
            false
        }
    }
}

pub(super) struct Counters {
    host_started_at: u64,
    started_instant: Instant,
    peers: Arc<AtomicU64>,
    udp_bytes: AtomicU64,
    udp_limit: AtomicU64,
    tcp_bytes: AtomicU64,
    closed: [AtomicU64; CloseReason::ALL.len()],

    http_requests_total: AtomicU64,
    http_requests_2xx: AtomicU64,
    http_requests_4xx: AtomicU64,
    http_requests_5xx: AtomicU64,
    http_requests_other: AtomicU64,
    http_bytes_in: AtomicU64,
    http_bytes_out: AtomicU64,
    http_active_connections: Arc<AtomicU64>,

    tcp_active_connections: Arc<AtomicU64>,
    tcp_bytes_in: AtomicU64,
    tcp_bytes_out: AtomicU64,

    udp_bytes_in: AtomicU64,
    udp_bytes_out: AtomicU64,

    ttfb_buckets: [AtomicU64; TTFB_BUCKET_COUNT],
    ttfb_sum_us: AtomicU64,
    ttfb_count: AtomicU64,

    ring: Mutex<[MinuteBucket; RING_MINUTES]>,
    per_tunnel: Arc<Mutex<HashMap<RequestId, TunnelEntry>>>,
    per_device: Arc<Mutex<HashMap<EnrollmentId, DeviceEntry>>>,
    cancel_hub: CancelHub,
    events: watch::Sender<u64>,
}

impl Default for Counters {
    fn default() -> Self {
        let (events, _) = watch::channel(0u64);
        Self {
            host_started_at: unix_now(),
            started_instant: Instant::now(),
            peers: Arc::new(AtomicU64::new(0)),
            udp_bytes: AtomicU64::new(0),
            udp_limit: AtomicU64::new(0),
            tcp_bytes: AtomicU64::new(0),
            closed: std::array::from_fn(|_| AtomicU64::new(0)),
            http_requests_total: AtomicU64::new(0),
            http_requests_2xx: AtomicU64::new(0),
            http_requests_4xx: AtomicU64::new(0),
            http_requests_5xx: AtomicU64::new(0),
            http_requests_other: AtomicU64::new(0),
            http_bytes_in: AtomicU64::new(0),
            http_bytes_out: AtomicU64::new(0),
            http_active_connections: Arc::new(AtomicU64::new(0)),
            tcp_active_connections: Arc::new(AtomicU64::new(0)),
            tcp_bytes_in: AtomicU64::new(0),
            tcp_bytes_out: AtomicU64::new(0),
            udp_bytes_in: AtomicU64::new(0),
            udp_bytes_out: AtomicU64::new(0),
            ttfb_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            ttfb_sum_us: AtomicU64::new(0),
            ttfb_count: AtomicU64::new(0),
            ring: Mutex::new([MinuteBucket::default(); RING_MINUTES]),
            per_tunnel: Arc::new(Mutex::new(HashMap::new())),
            per_device: Arc::new(Mutex::new(HashMap::new())),
            cancel_hub: CancelHub::default(),
            events,
        }
    }
}

pub(super) struct Association(Arc<AtomicU64>);
impl Drop for Association {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

pub(super) struct HttpActiveGuard {
    active: Arc<AtomicU64>,
    per_tunnel: Arc<Mutex<HashMap<RequestId, TunnelEntry>>>,
    per_device: Arc<Mutex<HashMap<EnrollmentId, DeviceEntry>>>,
    target: Option<(RequestId, EnrollmentId)>,
}

impl Drop for HttpActiveGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Relaxed);
        if let Some((request, enrollment)) = self.target {
            decrement_active(&self.per_tunnel, &self.per_device, &request, &enrollment);
        }
    }
}

pub(super) struct TcpActiveGuard {
    active: Arc<AtomicU64>,
    per_tunnel: Arc<Mutex<HashMap<RequestId, TunnelEntry>>>,
    per_device: Arc<Mutex<HashMap<EnrollmentId, DeviceEntry>>>,
    request: RequestId,
    enrollment: EnrollmentId,
}

impl Drop for TcpActiveGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Relaxed);
        decrement_active(
            &self.per_tunnel,
            &self.per_device,
            &self.request,
            &self.enrollment,
        );
    }
}

fn decrement_active(
    per_tunnel: &Mutex<HashMap<RequestId, TunnelEntry>>,
    per_device: &Mutex<HashMap<EnrollmentId, DeviceEntry>>,
    request: &RequestId,
    enrollment: &EnrollmentId,
) {
    if let Ok(mut map) = per_tunnel.lock()
        && let Some(entry) = map.get_mut(request)
    {
        entry.active_connections = entry.active_connections.saturating_sub(1);
    }
    if let Ok(mut map) = per_device.lock()
        && let Some(entry) = map.get_mut(enrollment)
    {
        entry.active_connections = entry.active_connections.saturating_sub(1);
    }
}

impl Counters {
    pub fn association(&self) -> Association {
        self.peers.fetch_add(1, Relaxed);
        Association(self.peers.clone())
    }

    pub fn udp_forwarded(&self, n: usize) {
        self.udp_bytes.fetch_add(n as u64, Relaxed);
    }

    pub fn udp_limit(&self) {
        self.udp_limit.fetch_add(1, Relaxed);
    }

    pub fn tcp_completed(&self, a: u64, b: u64) {
        self.tcp_bytes.fetch_add(a.saturating_add(b), Relaxed);
    }

    pub fn closed(&self, reason: CloseReason) {
        if let Some(i) = CloseReason::ALL.iter().position(|r| *r == reason) {
            self.closed[i].fetch_add(1, Relaxed);
        }
    }

    pub fn register_cancel(&self, id: RequestId, trigger: &Arc<CancelTrigger>) {
        self.cancel_hub.register(id, trigger);
    }

    #[allow(dead_code)]
    pub fn cancel_route(&self, id: &RequestId) -> bool {
        let cancelled = self.cancel_hub.cancel(id);
        if cancelled {
            self.notify_event();
        }
        cancelled
    }

    #[allow(dead_code)]
    pub fn subscribe_events(&self) -> watch::Receiver<u64> {
        self.events.subscribe()
    }

    pub fn notify_event(&self) {
        self.events.send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    pub fn enter_http(&self, target: Option<(RequestId, EnrollmentId)>) -> HttpActiveGuard {
        self.http_active_connections.fetch_add(1, Relaxed);
        if let Some((request, enrollment)) = target {
            let now = unix_now();
            self.with_tunnel_mut(request, enrollment, TelemetryProtocol::Http, now, |t| {
                t.active_connections = t.active_connections.saturating_add(1);
            });
            self.with_device_mut(enrollment, now, |d| {
                d.active_connections = d.active_connections.saturating_add(1);
            });
        }
        HttpActiveGuard {
            active: self.http_active_connections.clone(),
            per_tunnel: self.per_tunnel.clone(),
            per_device: self.per_device.clone(),
            target,
        }
    }

    pub fn enter_tcp(&self, request: RequestId, enrollment: EnrollmentId) -> TcpActiveGuard {
        self.tcp_active_connections.fetch_add(1, Relaxed);
        let now = unix_now();
        self.with_tunnel_mut(request, enrollment, TelemetryProtocol::Tcp, now, |t| {
            t.requests = t.requests.saturating_add(1);
            t.active_connections = t.active_connections.saturating_add(1);
        });
        self.with_device_mut(enrollment, now, |d| {
            d.requests = d.requests.saturating_add(1);
            d.active_connections = d.active_connections.saturating_add(1);
        });
        self.update_ring(now, |b| {
            b.requests = b.requests.saturating_add(1);
        });
        TcpActiveGuard {
            active: self.tcp_active_connections.clone(),
            per_tunnel: self.per_tunnel.clone(),
            per_device: self.per_device.clone(),
            request,
            enrollment,
        }
    }

    pub fn record_http_response(
        &self,
        target: Option<(RequestId, EnrollmentId)>,
        status: u16,
        ttfb_us: u64,
        bytes_in: u64,
        now: u64,
    ) {
        self.http_requests_total.fetch_add(1, Relaxed);
        let is_2xx = (200..300).contains(&status);
        let is_4xx = (400..500).contains(&status);
        let is_5xx = (500..600).contains(&status);
        if is_2xx {
            self.http_requests_2xx.fetch_add(1, Relaxed);
        } else if is_4xx {
            self.http_requests_4xx.fetch_add(1, Relaxed);
        } else if is_5xx {
            self.http_requests_5xx.fetch_add(1, Relaxed);
        } else {
            self.http_requests_other.fetch_add(1, Relaxed);
        }
        if bytes_in > 0 {
            self.http_bytes_in.fetch_add(bytes_in, Relaxed);
        }
        let bucket = ttfb_bucket_index(ttfb_us);
        self.ttfb_buckets[bucket].fetch_add(1, Relaxed);
        self.ttfb_sum_us.fetch_add(ttfb_us, Relaxed);
        self.ttfb_count.fetch_add(1, Relaxed);

        self.update_ring(now, |b| {
            b.requests = b.requests.saturating_add(1);
            if is_4xx {
                b.errors_4xx = b.errors_4xx.saturating_add(1);
            } else if is_5xx {
                b.errors_5xx = b.errors_5xx.saturating_add(1);
            }
            b.bytes_in = b.bytes_in.saturating_add(bytes_in);
        });

        if let Some((request, enrollment)) = target {
            self.with_tunnel_mut(request, enrollment, TelemetryProtocol::Http, now, |t| {
                t.requests = t.requests.saturating_add(1);
                t.bytes_in = t.bytes_in.saturating_add(bytes_in);
                if is_2xx {
                    t.status_2xx = t.status_2xx.saturating_add(1);
                } else if is_4xx {
                    t.status_4xx = t.status_4xx.saturating_add(1);
                } else if is_5xx {
                    t.status_5xx = t.status_5xx.saturating_add(1);
                }
                t.ttfb_sum_us = t.ttfb_sum_us.saturating_add(ttfb_us);
                t.ttfb_count = t.ttfb_count.saturating_add(1);
            });
            self.with_device_mut(enrollment, now, |d| {
                d.requests = d.requests.saturating_add(1);
                d.bytes_in = d.bytes_in.saturating_add(bytes_in);
                if is_2xx {
                    d.status_2xx = d.status_2xx.saturating_add(1);
                } else if is_4xx {
                    d.status_4xx = d.status_4xx.saturating_add(1);
                } else if is_5xx {
                    d.status_5xx = d.status_5xx.saturating_add(1);
                }
            });
        }
    }

    pub fn record_http_bytes_out(
        &self,
        target: Option<(RequestId, EnrollmentId)>,
        bytes_out: u64,
        now: u64,
    ) {
        if bytes_out == 0 {
            return;
        }
        self.http_bytes_out.fetch_add(bytes_out, Relaxed);
        self.update_ring(now, |b| {
            b.bytes_out = b.bytes_out.saturating_add(bytes_out);
        });
        if let Some((request, enrollment)) = target {
            self.with_tunnel_mut(request, enrollment, TelemetryProtocol::Http, now, |t| {
                t.bytes_out = t.bytes_out.saturating_add(bytes_out);
            });
            self.with_device_mut(enrollment, now, |d| {
                d.bytes_out = d.bytes_out.saturating_add(bytes_out);
            });
        }
    }

    pub fn record_tcp_bytes(
        &self,
        request: RequestId,
        enrollment: EnrollmentId,
        bytes_in: u64,
        bytes_out: u64,
        now: u64,
    ) {
        if bytes_in == 0 && bytes_out == 0 {
            return;
        }
        self.tcp_bytes_in.fetch_add(bytes_in, Relaxed);
        self.tcp_bytes_out.fetch_add(bytes_out, Relaxed);
        self.update_ring(now, |b| {
            b.bytes_in = b.bytes_in.saturating_add(bytes_in);
            b.bytes_out = b.bytes_out.saturating_add(bytes_out);
        });
        self.with_tunnel_mut(request, enrollment, TelemetryProtocol::Tcp, now, |t| {
            t.bytes_in = t.bytes_in.saturating_add(bytes_in);
            t.bytes_out = t.bytes_out.saturating_add(bytes_out);
        });
        self.with_device_mut(enrollment, now, |d| {
            d.bytes_in = d.bytes_in.saturating_add(bytes_in);
            d.bytes_out = d.bytes_out.saturating_add(bytes_out);
        });
    }

    pub fn record_udp_bytes(
        &self,
        request: RequestId,
        enrollment: EnrollmentId,
        bytes_in: u64,
        bytes_out: u64,
        now: u64,
    ) {
        if bytes_in == 0 && bytes_out == 0 {
            return;
        }
        self.udp_bytes_in.fetch_add(bytes_in, Relaxed);
        self.udp_bytes_out.fetch_add(bytes_out, Relaxed);
        self.update_ring(now, |b| {
            b.bytes_in = b.bytes_in.saturating_add(bytes_in);
            b.bytes_out = b.bytes_out.saturating_add(bytes_out);
        });
        self.with_tunnel_mut(request, enrollment, TelemetryProtocol::Udp, now, |t| {
            t.requests = t.requests.saturating_add(1);
            t.bytes_in = t.bytes_in.saturating_add(bytes_in);
            t.bytes_out = t.bytes_out.saturating_add(bytes_out);
        });
        self.with_device_mut(enrollment, now, |d| {
            d.requests = d.requests.saturating_add(1);
            d.bytes_in = d.bytes_in.saturating_add(bytes_in);
            d.bytes_out = d.bytes_out.saturating_add(bytes_out);
        });
    }

    fn update_ring(&self, now: u64, update: impl FnOnce(&mut MinuteBucket)) {
        let minute = now / 60;
        let slot_index = (minute as usize) % RING_MINUTES;
        if let Ok(mut ring) = self.ring.lock() {
            let slot = &mut ring[slot_index];
            if slot.minute != minute {
                *slot = MinuteBucket {
                    minute,
                    ..MinuteBucket::default()
                };
            }
            update(slot);
        }
    }

    fn with_tunnel_mut(
        &self,
        request: RequestId,
        enrollment: EnrollmentId,
        protocol: TelemetryProtocol,
        now: u64,
        update: impl FnOnce(&mut TunnelEntry),
    ) {
        let Ok(mut map) = self.per_tunnel.lock() else {
            return;
        };
        if !map.contains_key(&request) {
            if map.len() >= MAX_TRACKED_TUNNELS {
                let victim = map
                    .iter()
                    .filter(|(_, entry)| entry.active_connections == 0)
                    .min_by_key(|(_, entry)| entry.last_activity_at)
                    .map(|(k, _)| *k);
                let Some(victim) = victim else {
                    return;
                };
                map.remove(&victim);
            }
            map.insert(
                request,
                TunnelEntry {
                    enrollment,
                    protocol,
                    requests: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                    status_2xx: 0,
                    status_4xx: 0,
                    status_5xx: 0,
                    active_connections: 0,
                    ttfb_sum_us: 0,
                    ttfb_count: 0,
                    last_activity_at: now,
                },
            );
        }
        if let Some(entry) = map.get_mut(&request) {
            entry.last_activity_at = entry.last_activity_at.max(now);
            update(entry);
        }
    }

    fn with_device_mut(
        &self,
        enrollment: EnrollmentId,
        now: u64,
        update: impl FnOnce(&mut DeviceEntry),
    ) {
        let Ok(mut map) = self.per_device.lock() else {
            return;
        };
        if !map.contains_key(&enrollment) {
            if map.len() >= MAX_TRACKED_DEVICES {
                let victim = map
                    .iter()
                    .filter(|(_, entry)| entry.active_connections == 0)
                    .min_by_key(|(_, entry)| entry.last_activity_at)
                    .map(|(k, _)| *k);
                let Some(victim) = victim else {
                    return;
                };
                map.remove(&victim);
            }
            map.insert(
                enrollment,
                DeviceEntry {
                    requests: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                    active_connections: 0,
                    status_2xx: 0,
                    status_4xx: 0,
                    status_5xx: 0,
                    last_activity_at: now,
                },
            );
        }
        if let Some(entry) = map.get_mut(&enrollment) {
            entry.last_activity_at = entry.last_activity_at.max(now);
            update(entry);
        }
    }

    #[allow(dead_code)]
    pub(super) fn snapshot(
        &self,
        sessions_active: usize,
        sessions_pending: usize,
        now: u64,
    ) -> TelemetrySnapshot {
        let uptime_seconds = self.started_instant.elapsed().as_secs();
        let http_total = self.http_requests_total.load(Relaxed);
        let s2xx = self.http_requests_2xx.load(Relaxed);
        let s4xx = self.http_requests_4xx.load(Relaxed);
        let s5xx = self.http_requests_5xx.load(Relaxed);
        let other = self.http_requests_other.load(Relaxed);

        let http_in = self.http_bytes_in.load(Relaxed);
        let http_out = self.http_bytes_out.load(Relaxed);
        let tcp_in = self.tcp_bytes_in.load(Relaxed);
        let tcp_out = self.tcp_bytes_out.load(Relaxed);
        let udp_in = self.udp_bytes_in.load(Relaxed);
        let udp_out = self.udp_bytes_out.load(Relaxed);

        let buckets: [u64; TTFB_BUCKET_COUNT] =
            std::array::from_fn(|i| self.ttfb_buckets[i].load(Relaxed));
        let ttfb_sum_us = self.ttfb_sum_us.load(Relaxed);
        let ttfb_count = self.ttfb_count.load(Relaxed);
        let avg_ms = if ttfb_count == 0 {
            0.0
        } else {
            round2((ttfb_sum_us as f64 / ttfb_count as f64) / 1000.0)
        };
        let p50 = estimate_percentile_ms(&buckets, ttfb_count, 50);
        let p95 = estimate_percentile_ms(&buckets, ttfb_count, 95).max(p50);

        let current_minute = now / 60;
        let mut series = Vec::new();
        if let Ok(ring) = self.ring.lock() {
            for bucket in ring.iter() {
                if bucket.minute > 0
                    && current_minute.saturating_sub(bucket.minute) < RING_MINUTES as u64
                {
                    series.push(*bucket);
                }
            }
        }
        series.sort_by_key(|b| b.minute);

        let window_requests: u64 = series.iter().map(|b| b.requests).sum();
        let active_minutes = (uptime_seconds / 60)
            .saturating_add(1)
            .min(RING_MINUTES as u64);
        let per_minute = round2(window_requests as f64 / active_minutes.max(1) as f64);

        let mut tunnels = Vec::new();
        if let Ok(map) = self.per_tunnel.lock() {
            tunnels.extend(map.iter().map(|(id, entry)| TunnelMetrics {
                request_id: id.to_string(),
                enrollment_id: entry.enrollment.to_string(),
                protocol: entry.protocol,
                requests: entry.requests,
                bytes_in: entry.bytes_in,
                bytes_out: entry.bytes_out,
                status_2xx: entry.status_2xx,
                status_4xx: entry.status_4xx,
                status_5xx: entry.status_5xx,
                active_connections: entry.active_connections,
                avg_latency_ms: if entry.ttfb_count == 0 {
                    0.0
                } else {
                    round2((entry.ttfb_sum_us as f64 / entry.ttfb_count as f64) / 1000.0)
                },
                last_activity_at: entry.last_activity_at,
            }));
        }
        tunnels.sort_by(|a, b| {
            b.last_activity_at
                .cmp(&a.last_activity_at)
                .then_with(|| a.request_id.cmp(&b.request_id))
        });

        let mut devices = Vec::new();
        if let Ok(map) = self.per_device.lock() {
            devices.extend(map.iter().map(|(id, entry)| DeviceMetrics {
                enrollment_id: id.to_string(),
                requests: entry.requests,
                bytes_in: entry.bytes_in,
                bytes_out: entry.bytes_out,
                active_connections: entry.active_connections,
                status_2xx: entry.status_2xx,
                status_4xx: entry.status_4xx,
                status_5xx: entry.status_5xx,
                last_activity_at: entry.last_activity_at,
            }));
        }
        devices.sort_by(|a, b| {
            b.last_activity_at
                .cmp(&a.last_activity_at)
                .then_with(|| a.enrollment_id.cmp(&b.enrollment_id))
        });

        TelemetrySnapshot {
            host_started_at: self.host_started_at,
            uptime_seconds,
            generated_at: now,
            requests: RequestMetrics {
                total: http_total,
                per_minute,
                status: RequestStatusCounts {
                    s2xx,
                    s4xx,
                    s5xx,
                    other,
                },
            },
            latency_ms: LatencyMetrics {
                avg: avg_ms,
                p50,
                p95,
            },
            traffic: TrafficMetrics {
                bytes_in: http_in.saturating_add(tcp_in).saturating_add(udp_in),
                bytes_out: http_out.saturating_add(tcp_out).saturating_add(udp_out),
                tcp_bytes: tcp_in.saturating_add(tcp_out),
                udp_bytes: udp_in.saturating_add(udp_out),
            },
            connections: ConnectionMetrics {
                http_active: self.http_active_connections.load(Relaxed),
                tcp_active: self.tcp_active_connections.load(Relaxed),
                udp_associations: self.peers.load(Relaxed),
                sessions_active,
                sessions_pending,
            },
            series,
            tunnels,
            devices,
        }
    }

    pub fn sample(&self, sessions: usize, budget: &StreamBudget) -> serde_json::Value {
        let closes: std::collections::BTreeMap<_, _> = CloseReason::ALL
            .iter()
            .zip(&self.closed)
            .map(|(reason, count)| (format!("{reason:?}"), count.load(Relaxed)))
            .collect();
        serde_json::json!({
            "event":"TransportSample","active_sessions":sessions,
            "active_streams":budget.in_use(),"stream_limit_rejections":budget.rejected(),
            "udp_associations":self.peers.load(Relaxed),"udp_forwarded_bytes":self.udp_bytes.load(Relaxed),
            "udp_limit_rejections":self.udp_limit.load(Relaxed),"completed_tcp_bytes":self.tcp_bytes.load(Relaxed),
            "session_closes":closes
        })
    }
}

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ttfb_bucket_index(ttfb_us: u64) -> usize {
    for (i, &bound) in TTFB_BOUNDS_US.iter().enumerate() {
        if ttfb_us <= bound {
            return i;
        }
    }
    TTFB_BOUNDS_US.len()
}

fn estimate_percentile_ms(buckets: &[u64; TTFB_BUCKET_COUNT], total: u64, pct: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let rank = total.saturating_mul(pct).div_ceil(100).max(1);
    let mut cumulative = 0u64;
    for (i, &count) in buckets.iter().enumerate() {
        let prev_cum = cumulative;
        cumulative = cumulative.saturating_add(count);
        if cumulative >= rank {
            if i == TTFB_BOUNDS_US.len() {
                return 5000.0;
            }
            let lower_us = if i == 0 { 0 } else { TTFB_BOUNDS_US[i - 1] };
            let upper_us = TTFB_BOUNDS_US[i];
            let within = rank.saturating_sub(prev_cum) as f64 / count.max(1) as f64;
            let est_us = lower_us as f64 + within * (upper_us - lower_us) as f64;
            return round2(est_us / 1000.0);
        }
    }
    5000.0
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::cancel_pair;

    #[test]
    fn sample_tracks_capacity_recovery_and_bounded_close_labels() {
        let metrics = Counters::default();
        let budget = StreamBudget::new(1);
        let permit = budget.try_acquire().unwrap();
        assert!(budget.try_acquire().is_none());
        let peer = metrics.association();
        metrics.udp_forwarded(12);
        metrics.udp_limit();
        metrics.tcp_completed(19, 23);
        metrics.closed(CloseReason::Timeout);
        let sample = metrics.sample(1, &budget);
        assert_eq!(sample["active_streams"], 1);
        assert_eq!(sample["stream_limit_rejections"], 1);
        assert_eq!(sample["udp_associations"], 1);
        assert_eq!(sample["udp_forwarded_bytes"], 12);
        assert_eq!(sample["udp_limit_rejections"], 1);
        assert_eq!(sample["completed_tcp_bytes"], 42);
        assert_eq!(sample["session_closes"]["Timeout"], 1);
        assert_eq!(
            sample["session_closes"].as_object().unwrap().len(),
            CloseReason::ALL.len()
        );
        drop((peer, permit));
        let sample = metrics.sample(0, &budget);
        assert_eq!(sample["active_streams"], 0);
        assert_eq!(sample["udp_associations"], 0);
        assert!(budget.try_acquire().is_some());
    }

    #[test]
    fn cancel_hub_triggers_registered_route_and_notifies_events() {
        let metrics = Counters::default();
        let mut events = metrics.subscribe_events();
        assert_eq!(*events.borrow_and_update(), 0);
        let id = RequestId::from_bytes([7; 16]);
        let (trigger, token) = cancel_pair();
        let trigger = Arc::new(trigger);
        metrics.register_cancel(id, &trigger);
        assert!(metrics.cancel_route(&id));
        assert_eq!(token.reason(), Some(CloseReason::RouteGone));
        assert!(events.has_changed().unwrap());
        assert!(!metrics.cancel_route(&id));
    }

    #[test]
    fn telemetry_tracks_http_tcp_udp_histogram_ring_and_bounds() {
        let metrics = Counters::default();
        let req = RequestId::from_bytes([1; 16]);
        let enr = EnrollmentId([2; 16]);
        let now = 1_800_000_120;

        let guard = metrics.enter_http(Some((req, enr)));
        metrics.record_http_response(Some((req, enr)), 200, 12_000, 128, now);
        metrics.record_http_bytes_out(Some((req, enr)), 512, now);
        let snap_mid = metrics.snapshot(1, 0, now);
        assert_eq!(snap_mid.connections.http_active, 1);
        drop(guard);

        let tcp_req = RequestId::from_bytes([3; 16]);
        let tcp_guard = metrics.enter_tcp(tcp_req, enr);
        metrics.record_tcp_bytes(tcp_req, enr, 64, 96, now);
        drop(tcp_guard);

        let udp_req = RequestId::from_bytes([4; 16]);
        metrics.record_udp_bytes(udp_req, enr, 32, 48, now);

        let snap = metrics.snapshot(2, 1, now);
        assert_eq!(snap.requests.total, 1);
        assert_eq!(snap.requests.status.s2xx, 1);
        assert_eq!(snap.connections.http_active, 0);
        assert_eq!(snap.connections.tcp_active, 0);
        assert_eq!(snap.connections.sessions_active, 2);
        assert_eq!(snap.connections.sessions_pending, 1);
        assert_eq!(snap.traffic.bytes_in, 128 + 64 + 32);
        assert_eq!(snap.traffic.bytes_out, 512 + 96 + 48);
        assert_eq!(snap.traffic.tcp_bytes, 160);
        assert_eq!(snap.traffic.udp_bytes, 80);
        assert_eq!(snap.latency_ms.avg, 12.0);
        assert!(snap.latency_ms.p50 >= 10.0 && snap.latency_ms.p50 <= 25.0);
        assert_eq!(snap.series.len(), 1);
        assert_eq!(snap.tunnels.len(), 3);
        assert_eq!(snap.devices.len(), 1);

        // Verify per_tunnel (256) and per_device (128) caps.
        for i in 0..300u16 {
            let mut r = [0u8; 16];
            r[..2].copy_from_slice(&i.to_be_bytes());
            let mut e = [0u8; 16];
            e[..2].copy_from_slice(&i.to_be_bytes());
            metrics.record_http_response(
                Some((RequestId::from_bytes(r), EnrollmentId(e))),
                404,
                2_000,
                10,
                now + i as u64,
            );
        }
        let capped = metrics.snapshot(0, 0, now + 300);
        assert!(capped.tunnels.len() <= MAX_TRACKED_TUNNELS);
        assert!(capped.devices.len() <= MAX_TRACKED_DEVICES);
    }
}
