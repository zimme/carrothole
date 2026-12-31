#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrothole::identity::descriptor::Descriptor;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command},
    time::{Duration, Instant},
};

struct Host(Child);
impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}

fn request(addr: SocketAddr, host: &str, path: &str) -> Vec<u8> {
    send(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    )
}

fn send(addr: SocketAddr, message: &str) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut socket = loop {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            break stream;
        }
        assert!(Instant::now() < deadline, "host did not start");
        std::thread::sleep(Duration::from_millis(20));
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket.write_all(message.as_bytes()).unwrap();
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
fn discovery_is_signed_persistent_and_management_only() {
    let dir = std::env::temp_dir().join(format!("ch-control-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut pin = None;
    for signal in ["-TERM", "-INT"] {
        let sockets = [0, 1].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        let [management, application] = sockets.each_ref().map(|s| s.local_addr().unwrap());
        drop(sockets);
        let mut process = Host(
            Command::new(env!("CARGO_BIN_EXE_carrothole-host"))
                .env_clear()
                .env("CARROTHOLE_DOMAIN", "example.com")
                .env("CARROTHOLE_STATE_DIR", &dir)
                .env("CARROTHOLE_MANAGEMENT_LISTEN", management.to_string())
                .env("CARROTHOLE_APPLICATION_LISTEN", application.to_string())
                .env(
                    "CARROTHOLE_OWNER_PUBLIC_KEY",
                    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                )
                .spawn()
                .unwrap(),
        );
        let name = "carrothole.example.com";
        let path = "/.well-known/carrothole";
        let reply = request(management, name, path);
        assert!(reply.starts_with(b"HTTP/1.1 200 "));
        let split = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&reply[..split]).unwrap();
        assert!(headers.contains("cache-control: no-store"));
        assert!(headers.contains("application/vnd.carrothole.descriptor"));
        let descriptor = Descriptor::verify(
            &reply[split + 4..],
            "https://carrothole.example.com",
            pin.as_ref(),
        )
        .unwrap();
        check_registration(management, application, &descriptor, pin.is_none());
        pin = Some(descriptor.host_key);
        for (addr, host, url) in [
            (application, name, path),
            (application, name, "/healthz"),
            (application, name, "/livez"),
            (application, name, "/readyz"),
            (application, "127.0.0.1:8081", "/healthz"),
            (management, "example.com", "/healthz"),
            (management, "example.com", "/readyz"),
            (management, "127.0.0.1:8080", "/readyz"),
            (management, "127.0.0.1:8080", path),
            (management, "example.com", path),
            (
                management,
                "example.com\r\nX-Forwarded-Host: carrothole.example.com",
                path,
            ),
            (
                management,
                "carrothole.example.com\r\nHost: other.example.com",
                path,
            ),
            (management, name, "/.well-known/carrothole?bad"),
            (
                management,
                name,
                "https://other.example.com/.well-known/carrothole",
            ),
        ] {
            let denied = request(addr, host, url);
            assert!(denied.starts_with(b"HTTP/1.1 4"));
        }
        assert!(request(management, name, "/readyz").ends_with(br#"{"ready":true}"#));
        assert!(request(management, name, "/livez").ends_with(b"ok\n"));
        assert!(request(management, name, "/healthz").ends_with(b"ok\n"));
        assert!(request(management, "127.0.0.1:8080", "/healthz").ends_with(b"ok\n"));
        assert!(request(management, "127.0.0.1:8080", "/livez").ends_with(b"ok\n"));
        assert!(
            Command::new("sh")
                .args([
                    "-c",
                    r#"kill "$1" "$2""#,
                    "signal-host",
                    signal,
                    &process.0.id().to_string()
                ])
                .status()
                .unwrap()
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline, "host shutdown timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn check_registration(
    management: SocketAddr,
    application: SocketAddr,
    descriptor: &Descriptor,
    first: bool,
) {
    use carrothole::identity::{
        HostIdentity, SEED_LEN, enrollment_request_message, verification_phrase,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    let device = HostIdentity::from_seed(&zeroize::Zeroizing::new([29; SEED_LEN])).unwrap();
    let key = device.public_key();
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join("")
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signature = device.sign(&enrollment_request_message(
        &descriptor.host_key,
        &key,
        "laptop",
        now,
    ));
    let payload=serde_json::json!({"devicePublicKey":hex(key.as_bytes()),"label":"laptop","issuedAt":now,"signature":hex(signature.as_bytes())}).to_string();
    let send_post = |addr, path: &str, body: &str| {
        let reply = send(
            addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: carrothole.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        let reply = String::from_utf8(reply).unwrap();
        let (headers, body) = reply.split_once("\r\n\r\n").unwrap();
        (headers[9..12].parse::<u16>().unwrap(), body.to_owned())
    };
    let post = |addr, body: &str| send_post(addr, "/api/v1/enrollments", body);
    assert_eq!(post(application, &payload).0, 404);
    for malformed in [
        payload.replace("laptop", "secret"),
        payload.replacen('{', "{\"label\":\"secret\",", 1),
        payload.replacen('{', "{\"extra\":\"secret\",", 1),
        " ".repeat(16385),
    ] {
        let (status, error) = post(management, &malformed);
        assert_eq!(status, 400);
        assert!(!error.contains("secret"));
    }
    let (status, body) = post(management, &payload);
    assert_eq!(status, if first { 201 } else { 200 });
    let view: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(view["status"], "pending");
    assert_eq!(
        view["verificationPhrase"],
        verification_phrase(&descriptor.host_key, &key).as_str()
    );
    use carrothole::identity::{EnrollmentId, status_request_message};
    let id = EnrollmentId::parse(view["id"].as_str().unwrap()).unwrap();
    let path = format!("/api/v1/enrollments/{id}/status");
    let proof = |signer: &HostIdentity, id: &EnrollmentId| {
        let pubkey = signer.public_key();
        let sig = signer.sign(&status_request_message(
            &descriptor.host_key,
            &pubkey,
            id,
            now,
        ));
        serde_json::json!({"devicePublicKey":hex(pubkey.as_bytes()),"issuedAt":now,"signature":hex(sig.as_bytes())}).to_string()
    };
    assert_eq!(
        send_post(management, &path, &proof(&device, &id)),
        (200, body.clone())
    );
    let foreign = HostIdentity::from_seed(&zeroize::Zeroizing::new([30; SEED_LEN])).unwrap();
    assert_eq!(send_post(management, &path, &proof(&foreign, &id)).0, 404);
    let unknown = EnrollmentId::parse("enr_00000000000000000000000000000000").unwrap();
    assert_eq!(
        send_post(management, &path, &proof(&device, &unknown)).0,
        400
    );
    assert_eq!(
        send_post(
            management,
            &format!("/api/v1/enrollments/{unknown}/status"),
            &proof(&device, &unknown)
        )
        .0,
        404
    );
    assert_eq!(post(management, &payload), (200, body.clone()));
    assert_eq!(post(management, &payload).0, 429);
}

#[test]
fn black_box_host_serves_theme_js_bootstrap_status_and_security_headers() {
    let dir = std::env::temp_dir().join(format!("ch-control-m3-bb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let sockets = [0, 1].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let [management, application] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    drop(sockets);
    let mut process = Host(
        Command::new(env!("CARGO_BIN_EXE_carrothole-host"))
            .env_clear()
            .env("CARROTHOLE_DOMAIN", "example.com")
            .env("CARROTHOLE_STATE_DIR", &dir)
            .env("CARROTHOLE_MANAGEMENT_LISTEN", management.to_string())
            .env("CARROTHOLE_APPLICATION_LISTEN", application.to_string())
            .env(
                "CARROTHOLE_OWNER_PUBLIC_KEY",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            )
            .spawn()
            .unwrap(),
    );
    let host = "carrothole.example.com";
    let origin = "https://carrothole.example.com";
    let parse_reply = |raw: Vec<u8>| -> (u16, String, String) {
        let text = String::from_utf8(raw).unwrap();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        let status = headers[9..12].parse::<u16>().unwrap();
        (status, headers.to_ascii_lowercase(), body.to_owned())
    };
    let assert_sec_headers = |headers: &str| {
        assert!(headers.contains("cache-control: no-store"), "{headers}");
        assert!(
            headers.contains("x-content-type-options: nosniff"),
            "{headers}"
        );
        assert!(headers.contains("x-frame-options: deny"), "{headers}");
        assert!(
            headers.contains("referrer-policy: no-referrer"),
            "{headers}"
        );
        assert!(
            headers.contains("cross-origin-resource-policy: same-origin"),
            "{headers}"
        );
    };

    // 1. /dashboard/theme.js
    let (status, headers, _) = parse_reply(request(management, host, "/dashboard/theme.js"));
    assert_eq!(status, 200);
    assert!(
        headers.contains("content-type: application/javascript; charset=utf-8"),
        "{headers}"
    );
    assert_sec_headers(&headers);

    // 2. /api/v1/owner/bootstrap-status
    let (status, headers, body) =
        parse_reply(request(management, host, "/api/v1/owner/bootstrap-status"));
    assert_eq!(status, 200);
    assert_sec_headers(&headers);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"needsFirstPasskey": true})
    );
    assert_eq!(
        parse_reply(request(
            management,
            host,
            "/api/v1/owner/bootstrap-status?bad=1"
        ))
        .0,
        404
    );

    // 3. GET /api/v1/owner/passkeys without Origin returns 401 (not 403) + security headers.
    let (status, headers, _) = parse_reply(request(management, host, "/api/v1/owner/passkeys"));
    assert_eq!(status, 401);
    assert_sec_headers(&headers);

    // 4. GET /api/v1/owner/events rejects missing cookie (401) and wrong Origin (403) + security headers.
    let (status, headers, _) = parse_reply(request(management, host, "/api/v1/owner/events"));
    assert_eq!(status, 401);
    assert_sec_headers(&headers);
    let (status, headers, _) = parse_reply(send(
        management,
        &format!(
            "GET /api/v1/owner/events HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\n\r\n"
        ),
    ));
    assert_eq!(status, 403);
    assert_sec_headers(&headers);

    // 5. GET /api/v1/owner/metrics & /activity?limit=10&offset=0&actor=device&q=abc
    for path in [
        "/api/v1/owner/metrics",
        "/api/v1/owner/activity?limit=10&offset=0&actor=device&q=abc",
    ] {
        let (status, headers, _) = parse_reply(request(management, host, path));
        assert_eq!(status, 401, "{path}");
        assert_sec_headers(&headers);
    }

    // 6. Enrollment error also includes CH-SEC-07 headers.
    let (status, headers, _) = parse_reply(send(
        management,
        &format!(
            "POST /api/v1/enrollments HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    ));
    assert_eq!(status, 400);
    assert_sec_headers(&headers);

    // 7. POST /api/v1/owner/sign-in/resume enforces 30/min rate limit independently of sign-in/challenges.
    for _ in 0..30 {
        let (status, headers, _) = parse_reply(send(
            management,
            &format!(
                "POST /api/v1/owner/sign-in/resume HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\r\n"
            ),
        ));
        assert_eq!(status, 401);
        assert_sec_headers(&headers);
    }
    let (status, headers, _) = parse_reply(send(
        management,
        &format!(
            "POST /api/v1/owner/sign-in/resume HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\r\n"
        ),
    ));
    assert_eq!(status, 429);
    assert!(headers.contains("retry-after:"), "{headers}");
    assert_sec_headers(&headers);

    // sign-in/challenges must still be allowed (independent Purpose::OwnerCeremonyStart budget).
    let (status, _, _) = parse_reply(send(
        management,
        &format!(
            "POST /api/v1/owner/sign-in/challenges HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\r\n"
        ),
    ));
    assert_eq!(status, 200);

    assert!(
        Command::new("sh")
            .args([
                "-c",
                r#"kill "$1" "$2""#,
                "signal-host",
                "-TERM",
                &process.0.id().to_string(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let _ = process.0.wait();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn authenticated_owner_m3_sse_metrics_activity_stop_route_and_passkey_labels() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use carrothole::Consent;
    use carrothole::identity::{
        EnrollmentId, Entropy, EntropyUnavailable, HostIdentity, OfflineOwnerProof,
        OwnerKeyCommitment, SEED_LEN, VerifiedEnrollmentRequest, enrollment_request_message,
    };
    use carrothole::owner::{
        ObjectDigest, OwnerAction, OwnerAuthority, ProofScope, Purpose, RelyingParty,
        owner_proof_message_for_host_digest,
    };
    use carrothole::policy::{
        Destination, GrantScope, GrantSpec, Hostname, OperationId, PortRange, PublicRequest,
        RequestId, Reserved, RouteSpec,
    };
    use carrothole::store::{DATABASE_FILE, open_host_state};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use std::num::NonZeroU16;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    struct ConstantEntropy(u8);
    impl Entropy for ConstantEntropy {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
            buf.fill(self.0);
            Ok(())
        }
    }

    fn cbor_head(major: u8, n: usize) -> Vec<u8> {
        match n {
            0..=23 => vec![(major << 5) | n as u8],
            24..=255 => vec![(major << 5) | 24, n as u8],
            _ => {
                let mut v = vec![(major << 5) | 25];
                v.extend_from_slice(&(n as u16).to_be_bytes());
                v
            }
        }
    }
    fn cbor_int(i: i64) -> Vec<u8> {
        if i >= 0 {
            cbor_head(0, i as usize)
        } else {
            cbor_head(1, (-1 - i) as usize)
        }
    }
    fn cbor_bytes(b: &[u8]) -> Vec<u8> {
        let mut v = cbor_head(2, b.len());
        v.extend_from_slice(b);
        v
    }
    fn cbor_text(s: &str) -> Vec<u8> {
        let mut v = cbor_head(3, s.len());
        v.extend_from_slice(s.as_bytes());
        v
    }
    fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut v = cbor_head(5, entries.len());
        for (k, val) in entries {
            v.extend_from_slice(k);
            v.extend_from_slice(val);
        }
        v
    }

    let dir = std::env::temp_dir().join(format!("ch-control-m3-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_dir = dir.join("state");
    let owner_key = HostIdentity::from_seed(&zeroize::Zeroizing::new([9; SEED_LEN])).unwrap();
    let owner_commitment = OwnerKeyCommitment::from_public_key(&owner_key.public_key());

    // Pre-open state to seed one active enrollment, active grant, and an approved persistent
    // route + reservation using public APIs so we can exercise StopRoute + Activity + SSE
    // end-to-end against `server::run`.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dev_key = HostIdentity::from_seed(&zeroize::Zeroizing::new([52; SEED_LEN])).unwrap();
    let enr_id: EnrollmentId;
    let req_id: RequestId;
    let host_pub: carrothole::identity::PublicKey;
    {
        let mut entropy = ConstantEntropy(7);
        let mut state = open_host_state(&state_dir, &mut entropy, Duration::from_secs(1)).unwrap();
        let rp = RelyingParty::for_management_host("carrothole.example.com").unwrap();
        let (authority, _) =
            OwnerAuthority::bootstrap(&mut state.store, owner_commitment, rp, now).unwrap();

        host_pub = state.identity.public_key();
        let dev_pub = dev_key.public_key();
        let enroll_msg = enrollment_request_message(&host_pub, &dev_pub, "edge-box", now);
        let enroll_req = VerifiedEnrollmentRequest::verify(
            &host_pub,
            dev_pub.as_bytes(),
            "edge-box",
            now,
            &dev_key.sign(&enroll_msg),
            now,
        )
        .unwrap();
        let enr_view = state
            .store
            .request_enrollment(&enroll_req, now, &mut entropy)
            .unwrap();
        enr_id = enr_view.id;

        let grant = GrantSpec {
            scope: GrantScope::Tcp(PortRange::new(31001, 31001).unwrap()),
            consent: Consent::Automatic,
            private_network: false,
            persistent: true,
            max_lifetime: 3600,
            quota: 1,
            expires_at: now + 7200,
        };
        let approval_subject = carrothole::policy::approval_digest(
            ObjectDigest::enrollment(&enr_view),
            &enr_id,
            std::slice::from_ref(&grant),
        );
        let proof_req = authority
            .begin_key_command(
                &mut state.store,
                OwnerAction::ApproveEnrollment,
                approval_subject,
                0,
                now,
                &mut entropy,
            )
            .unwrap();
        let key_proof = OfflineOwnerProof {
            public_key: owner_key.public_key(),
            signature: owner_key.sign(&proof_req.message(&host_pub)),
        };
        let verified_cmd = authority
            .finish_key_command(&mut state.store, &proof_req.ceremony, &key_proof, now)
            .unwrap();
        let reserved = Reserved::new(
            Hostname::parse("example.com").unwrap(),
            Hostname::parse("carrothole.example.com").unwrap(),
            Default::default(),
            Default::default(),
        );
        state
            .store
            .approve_device_with_grants(
                verified_cmd,
                &enr_id,
                std::slice::from_ref(&grant),
                &reserved,
                now,
                &mut entropy,
            )
            .unwrap();

        let op_id = OperationId::from_bytes([0x81; 16]);
        let route_view = state
            .store
            .request_route(
                &dev_pub,
                &enr_id,
                &op_id,
                RouteSpec {
                    public: PublicRequest::Tcp(Some(NonZeroU16::new(31001).unwrap())),
                    destination: Destination::Tcp("127.0.0.1:8080".parse().unwrap()),
                    private_network: false,
                    persistent: true,
                    lifetime: 3600,
                },
                &reserved,
                now,
                &mut entropy,
            )
            .unwrap();
        req_id = route_view.id;
        drop(state);
        let conn = rusqlite::Connection::open(state_dir.join(DATABASE_FILE)).unwrap();
        conn.execute(
            "INSERT INTO route_reservations (request, protocol, public_port, persistent, state,
                 session_generation, local_bound, ingress_verified, lease_expires_at)
             VALUES (?1, 'tcp', 31001, 1, 'ready', 1, 1, 1, NULL)",
            [req_id.as_bytes().as_slice()],
        )
        .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let server = tokio::spawn(carrothole::api::server::run(
        carrothole::config::HostConfig {
            trusted_http_zone: None,
            integrated: None,
            provision_public_key: None,
            forward_client_ip: false,
            archive_retention_days: 30,
            websocket_hosts: Default::default(),
            public_http: false,
            quic: None,
            domain: "example.com".into(),
            state_dir,
            management_listen: addr,
            application_listen: "127.0.0.1:0".parse().unwrap(),
            owner_public_key: owner_commitment,
        },
    ));

    let host = "carrothole.example.com";
    let origin = "https://carrothole.example.com";

    let http_call = |method: &'static str,
                     path: &str,
                     origin_hdr: Option<&str>,
                     cookie: Option<&str>,
                     csrf: Option<&str>,
                     body: Option<String>| {
        let path = path.to_owned();
        let origin_hdr = origin_hdr.map(str::to_owned);
        let cookie = cookie.map(str::to_owned);
        let csrf = csrf.map(str::to_owned);
        async move {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                if let Ok(s) = tokio::net::TcpStream::connect(addr).await {
                    break s;
                }
                assert!(Instant::now() < deadline, "host did not start");
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            let mut req =
                format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
            if let Some(o) = origin_hdr {
                req.push_str(&format!("Origin: {o}\r\n"));
            }
            if let Some(c) = cookie {
                req.push_str(&format!("Cookie: {c}\r\n"));
            }
            if let Some(c) = csrf {
                req.push_str(&format!("X-Carrothole-CSRF: {c}\r\n"));
            }
            if let Some(b) = body {
                req.push_str("Content-Type: application/json\r\n");
                req.push_str(&format!("Content-Length: {}\r\n\r\n{b}", b.len()));
            } else {
                req.push_str("\r\n");
            }
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            let text = String::from_utf8(buf).unwrap();
            let (hdrs, body_str) = text.split_once("\r\n\r\n").unwrap();
            let status = hdrs[9..12].parse::<u16>().unwrap();
            (status, hdrs.to_owned(), body_str.to_owned())
        }
    };

    // 1. Bootstrap-status starts true.
    let (status, _, body) = http_call(
        "GET",
        "/api/v1/owner/bootstrap-status",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"needsFirstPasskey": true})
    );

    // 2. Register first passkey with label "Initial Key" and AAGUID.
    let (status, _, ch_body) = http_call(
        "POST",
        "/api/v1/owner/passkeys/challenges",
        Some(origin),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let ch: serde_json::Value = serde_json::from_str(&ch_body).unwrap();
    let mut host_digest = [0u8; 32];
    let mut subject_bytes = [0u8; 32];
    let mut nonce_bytes = [0u8; 32];
    for (hex_str, out) in [
        (ch["hostKey"].as_str().unwrap(), &mut host_digest),
        (ch["subject"].as_str().unwrap(), &mut subject_bytes),
        (ch["nonce"].as_str().unwrap(), &mut nonce_bytes),
    ] {
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex_str[2 * i..2 * i + 2], 16).unwrap();
        }
    }
    let scope = ProofScope {
        purpose: Purpose::Command,
        action: Some(OwnerAction::RegisterPasskey),
        subject: Some(ObjectDigest(subject_bytes)),
        revision: ch["expectedRevision"].as_u64().unwrap(),
    };
    let msg = owner_proof_message_for_host_digest(
        &host_digest,
        &scope,
        &nonce_bytes,
        ch["expiresAt"].as_u64().unwrap(),
    );
    let sig_hex: String = owner_key
        .sign(&msg)
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let pub_hex: String = owner_key
        .public_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let offline_sig = URL_SAFE_NO_PAD.encode(hex_decode_str(&format!("{pub_hex}{sig_hex}")));
    let (status, _, opt_body) = http_call(
        "POST",
        "/api/v1/owner/passkeys/options",
        Some(origin),
        None,
        None,
        Some(
            serde_json::json!({
                "ceremony": ch["ceremony"],
                "signature": offline_sig
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 200);
    let opts: serde_json::Value = serde_json::from_str(&opt_body).unwrap();

    let cred_id = vec![0x77u8; 20];
    let signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let aaguid = [0xaau8; 16];
    let cose_key = cbor_map(&[
        (cbor_int(1), cbor_int(1)),
        (cbor_int(3), cbor_int(-8)),
        (cbor_int(-1), cbor_int(6)),
        (
            cbor_int(-2),
            cbor_bytes(signing_key.verifying_key().as_bytes()),
        ),
    ]);
    let mut auth_data = Sha256::digest(host).to_vec();
    auth_data.push(0x45); // UP | UV | AT
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&aaguid);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_key);
    let att_obj = cbor_map(&[
        (cbor_text("fmt"), cbor_text("none")),
        (cbor_text("attStmt"), cbor_map(&[])),
        (cbor_text("authData"), cbor_bytes(&auth_data)),
    ]);
    let reg_client_data = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{origin}"}}"#,
        opts["challenge"].as_str().unwrap()
    );
    let (status, _, _) = http_call(
        "POST",
        "/api/v1/owner/passkeys/finish",
        Some(origin),
        None,
        None,
        Some(
            serde_json::json!({
                "ceremony": opts["ceremony"],
                "credentialId": URL_SAFE_NO_PAD.encode(&cred_id),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(reg_client_data.as_bytes()),
                "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
                "label": "Initial Key",
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 204);

    let (status, _, body) = http_call(
        "GET",
        "/api/v1/owner/bootstrap-status",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"needsFirstPasskey": false})
    );

    // 3. Sign in with passkey.
    let sign_assertion = |challenge_b64: &str| {
        let client_data = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64}","origin":"{origin}"}}"#
        );
        let mut ad = Sha256::digest(host).to_vec();
        ad.push(0x05); // UP | UV
        ad.extend_from_slice(&0u32.to_be_bytes());
        let mut signed = ad.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let sig = signing_key.sign(&signed);
        serde_json::json!({
            "credentialId": URL_SAFE_NO_PAD.encode(&cred_id),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
            "authenticatorData": URL_SAFE_NO_PAD.encode(&ad),
            "signature": URL_SAFE_NO_PAD.encode(sig.to_bytes()),
            "userHandle": null,
        })
    };

    let (status, _, body) = http_call(
        "POST",
        "/api/v1/owner/sign-in/challenges",
        Some(origin),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let signin_opts: serde_json::Value = serde_json::from_str(&body).unwrap();
    let (status, headers, _) = http_call(
        "POST",
        "/api/v1/owner/sign-in/finish",
        Some(origin),
        None,
        None,
        Some(
            serde_json::json!({
                "ceremony": signin_opts["ceremony"],
                "assertion": sign_assertion(signin_opts["challenge"].as_str().unwrap()),
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 204);
    let cookie = headers
        .lines()
        .find_map(|l| {
            let (name, val) = l.split_once(':')?;
            (name.eq_ignore_ascii_case("set-cookie")
                && val.trim_start().starts_with("__Host-carrothole-owner="))
            .then(|| val.trim().split(';').next().unwrap().to_owned())
        })
        .unwrap();
    let csrf = headers
        .lines()
        .find_map(|l| {
            let (name, val) = l.split_once(':')?;
            name.eq_ignore_ascii_case("x-carrothole-csrf")
                .then(|| val.trim().to_owned())
        })
        .unwrap();

    // 4. GET /passkeys without Origin returns label, aaguid, rpId, userId; rename via POST /label.
    let (status, _, body) = http_call(
        "GET",
        "/api/v1/owner/passkeys",
        None,
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let pk_list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pk_list["rpId"], host);
    assert!(pk_list["userId"].as_str().is_some());
    assert_eq!(pk_list["items"][0]["label"], "Initial Key");
    assert_eq!(
        pk_list["items"][0]["aaguid"],
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    );
    let pk_id = pk_list["items"][0]["id"].as_str().unwrap();

    let (status, _, _) = http_call(
        "POST",
        &format!("/api/v1/owner/passkeys/{pk_id}/label"),
        Some(origin),
        Some(&cookie),
        Some(&csrf),
        Some(r#"{"label":"Desk Key"}"#.into()),
    )
    .await;
    assert_eq!(status, 204);

    // 4b. Missing X-Carrothole-CSRF header on passkey write endpoints & DELETE /session returns 403 csrf.
    for (method, path, body_opt) in [
        (
            "POST",
            format!("/api/v1/owner/passkeys/{pk_id}/label"),
            Some(r#"{"label":"NoCsrf"}"#.to_owned()),
        ),
        (
            "POST",
            "/api/v1/owner/passkeys/add/options".to_owned(),
            Some("{}".to_owned()),
        ),
        ("DELETE", "/api/v1/owner/session".to_owned(), None),
    ] {
        let (status, _, err_body) =
            http_call(method, &path, Some(origin), Some(&cookie), None, body_opt).await;
        assert_eq!(status, 403, "{method} {path}");
        let err_json: serde_json::Value = serde_json::from_str(&err_body).unwrap();
        assert_eq!(err_json["error"]["code"], "csrf", "{method} {path}");
    }

    // 5. Connect SSE /api/v1/owner/events without Origin, read initial snapshot,
    //    and verify live enrollment notification pushes event: update.
    let mut sse_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    sse_stream
        .write_all(
            format!(
                "GET /api/v1/owner/events HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut sse_reader = BufReader::new(sse_stream);
    let mut sse_headers = String::new();
    loop {
        let mut line = String::new();
        sse_reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" {
            break;
        }
        sse_headers.push_str(&line);
    }
    let sse_hdrs_lower = sse_headers.to_ascii_lowercase();
    assert!(
        sse_hdrs_lower.starts_with("http/1.1 200 "),
        "{sse_hdrs_lower}"
    );
    assert!(sse_hdrs_lower.contains("text/event-stream; charset=utf-8"));
    assert!(
        sse_hdrs_lower.contains("x-accel-buffering: no"),
        "{sse_hdrs_lower}"
    );
    assert!(sse_hdrs_lower.contains("x-frame-options: deny"));

    async fn read_sse_event(
        reader: &mut BufReader<tokio::net::TcpStream>,
        expected_event: &str,
        timeout_dur: Duration,
    ) -> serde_json::Value {
        let deadline = Instant::now() + timeout_dur;
        let mut current_event: Option<String> = None;
        while Instant::now() < deadline {
            let mut line = String::new();
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::timeout(remaining, reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            let trimmed = line.trim();
            if let Some(ev) = trimmed.strip_prefix("event: ") {
                current_event = Some(ev.to_owned());
            } else if let Some(data) = trimmed.strip_prefix("data: ")
                && current_event.as_deref() == Some(expected_event)
            {
                return serde_json::from_str(data).unwrap();
            }
        }
        panic!("timed out waiting for SSE event: {expected_event}");
    }

    let snapshot_json = read_sse_event(&mut sse_reader, "snapshot", Duration::from_secs(3)).await;
    assert!(snapshot_json["devices"].is_array(), "{snapshot_json}");
    assert_eq!(snapshot_json["pendingReviewCount"], 0, "{snapshot_json}");
    assert_eq!(snapshot_json["activeDeviceCount"], 1, "{snapshot_json}");

    // Submit a real signed POST /api/v1/enrollments (201 Created) while SSE is connected.
    let live_dev = HostIdentity::from_seed(&zeroize::Zeroizing::new([53; SEED_LEN])).unwrap();
    let live_pub = live_dev.public_key();
    let enroll_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let live_sig = live_dev.sign(&enrollment_request_message(
        &host_pub,
        &live_pub,
        "live-laptop",
        enroll_now,
    ));
    let hex_bytes = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let (enroll_status, _, enroll_body) = http_call(
        "POST",
        "/api/v1/enrollments",
        None,
        None,
        None,
        Some(
            serde_json::json!({
                "devicePublicKey": hex_bytes(live_pub.as_bytes()),
                "label": "live-laptop",
                "issuedAt": enroll_now,
                "signature": hex_bytes(live_sig.as_bytes()),
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(enroll_status, 201, "{enroll_body}");
    let enroll_view: serde_json::Value = serde_json::from_str(&enroll_body).unwrap();
    let live_id = enroll_view["id"].as_str().unwrap();

    let update_json = read_sse_event(&mut sse_reader, "update", Duration::from_secs(5)).await;
    assert_eq!(update_json["pendingReviewCount"], 1, "{update_json}");
    assert!(
        update_json["devices"].as_array().unwrap().iter().any(|d| {
            d["id"].as_str() == Some(live_id)
                && d["label"].as_str() == Some("live-laptop")
                && d["status"].as_str() == Some("pending")
        }),
        "{update_json}"
    );

    // 6. GET /metrics and /overview work with the same cookie (non-rotation on SSE).
    let (status, _, metrics_body) = http_call(
        "GET",
        "/api/v1/owner/metrics",
        None,
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let metrics_json: serde_json::Value = serde_json::from_str(&metrics_body).unwrap();
    assert!(metrics_json["uptimeSeconds"].is_u64());
    assert!(metrics_json["requests"]["total"].is_u64());
    assert!(metrics_json["latencyMs"]["p95"].is_number());
    assert!(metrics_json["connections"]["sessionsActive"].is_u64());

    let (status, _, ov_body) = http_call(
        "GET",
        "/api/v1/owner/overview",
        None,
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let ov_json: serde_json::Value = serde_json::from_str(&ov_body).unwrap();
    assert_eq!(ov_json["reservations"][0]["requestId"], req_id.to_string());
    assert_eq!(ov_json["reservations"][0]["stoppable"], true);
    let rev = ov_json["reservations"][0]["revision"].as_u64().unwrap();
    let dig = ov_json["reservations"][0]["digest"].as_str().unwrap();

    // 7. Stop the route via POST /api/v1/owner/route-requests/{requestId}/stop.
    let (status, _, cmd_body) = http_call(
        "POST",
        "/api/v1/owner/commands/challenges",
        Some(origin),
        Some(&cookie),
        Some(&csrf),
        Some(
            serde_json::json!({
                "verifier": "passkey",
                "action": "route.stop",
                "subject": dig,
                "expectedRevision": rev,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 200);
    let cmd_opts: serde_json::Value = serde_json::from_str(&cmd_body).unwrap();
    let (status, _, stop_body) = http_call(
        "POST",
        &format!("/api/v1/owner/route-requests/{req_id}/stop"),
        Some(origin),
        Some(&cookie),
        Some(&csrf),
        Some(
            serde_json::json!({
                "ceremony": cmd_opts["options"]["ceremony"],
                "verifier": "passkey",
                "action": "route.stop",
                "subject": dig,
                "expectedRevision": rev,
                "assertion": sign_assertion(cmd_opts["options"]["challenge"].as_str().unwrap()),
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, 200);
    let stopped: serde_json::Value = serde_json::from_str(&stop_body).unwrap();
    assert_eq!(stopped["status"], "released");

    // 8. Activity search/filter/pagination finds route-stopped + rejects invalid query.
    let (status, _, act_body) = http_call(
        "GET",
        "/api/v1/owner/activity?limit=10&offset=0&actor=passkey&q=route-stopped",
        None,
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let act: serde_json::Value = serde_json::from_str(&act_body).unwrap();
    assert_eq!(act["total"], 1);
    assert_eq!(act["items"][0]["event"], "route-stopped");
    assert_eq!(act["items"][0]["enrollmentId"], enr_id.to_string());

    assert_eq!(
        http_call(
            "GET",
            "/api/v1/owner/activity?q=failed%3Abad-origin",
            None,
            Some(&cookie),
            None,
            None,
        )
        .await
        .0,
        200
    );

    for bad_q in ["bad;sql", "bad%20query", "bad%25", "bad%ZZ"] {
        assert_eq!(
            http_call(
                "GET",
                &format!("/api/v1/owner/activity?q={bad_q}"),
                None,
                Some(&cookie),
                None,
                None,
            )
            .await
            .0,
            400,
            "expected 400 for q={bad_q}"
        );
    }

    // 9. Logout emits Clear-Site-Data: "cookies" + security headers.
    let (status, headers, _) = http_call(
        "DELETE",
        "/api/v1/owner/session",
        Some(origin),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(status, 204);
    let headers_lower = headers.to_ascii_lowercase();
    assert!(
        headers_lower.contains("clear-site-data: \"cookies\""),
        "{headers}"
    );
    assert!(headers_lower.contains("x-frame-options: deny"), "{headers}");

    drop(sse_reader);
    server.abort();
    let _ = server.await;
    let _ = std::fs::remove_dir_all(dir);
}

fn hex_decode_str(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn openapi_contract_matches_api_routes() {
    use std::collections::BTreeSet;
    use std::path::Path;

    fn parse_openapi_paths(yaml: &str) -> BTreeSet<String> {
        let mut in_paths = false;
        let mut paths = BTreeSet::new();
        for line in yaml.lines() {
            let trimmed = line.trim_end();
            if !in_paths {
                if trimmed == "paths:" {
                    in_paths = true;
                }
                continue;
            }
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !trimmed.starts_with(' ') {
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("  /")
                && let Some(path) = rest.strip_suffix(':')
                && !path.contains(' ')
            {
                paths.insert(format!("/{path}"));
            }
        }
        assert!(
            !paths.is_empty(),
            "parsed zero paths from control.openapi.yaml"
        );
        paths
    }

    fn skip_rust_string(bytes: &[u8], start: usize) -> usize {
        let mut i = start + 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
            } else if bytes[i] == b'"' {
                return i + 1;
            } else {
                i += 1;
            }
        }
        bytes.len()
    }

    fn skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
        let mut j = start + 1;
        let mut hashes = 0usize;
        while j < bytes.len() && bytes[j] == b'#' {
            hashes += 1;
            j += 1;
        }
        if bytes.get(j) != Some(&b'"') {
            return None;
        }
        j += 1;
        while j < bytes.len() {
            if bytes[j] == b'"' {
                let mut k = 0;
                while k < hashes && bytes.get(j + 1 + k) == Some(&b'#') {
                    k += 1;
                }
                if k == hashes {
                    return Some(j + 1 + hashes);
                }
            }
            j += 1;
        }
        Some(bytes.len())
    }

    fn skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
        if bytes.get(start + 1) == Some(&b'\\') {
            let mut j = start + 2;
            while j < bytes.len() && j < start + 10 {
                if bytes[j] == b'\'' {
                    return Some(j + 1);
                }
                j += 1;
            }
            None
        } else if bytes.get(start + 1).is_some() && bytes.get(start + 2) == Some(&b'\'') {
            Some(start + 3)
        } else {
            None
        }
    }

    fn strip_cfg_test_and_comments(src: &str) -> String {
        let bytes = src.as_bytes();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                i += 2;
                let mut depth = 1usize;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                out.push(' ');
                continue;
            }
            if bytes[i] == b'r'
                && (bytes.get(i + 1) == Some(&b'"') || bytes.get(i + 1) == Some(&b'#'))
                && let Some(end) = skip_raw_string(bytes, i)
            {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }
            if bytes[i] == b'"' {
                let end = skip_rust_string(bytes, i);
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }
            if bytes[i] == b'\''
                && let Some(end) = skip_char_literal(bytes, i)
            {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }
            if src[i..].starts_with("#[cfg(test)]") {
                let mut j = i + "#[cfg(test)]".len();
                let mut depth = 0usize;
                let mut entered = false;
                while j < bytes.len() {
                    if bytes[j] == b'/' && bytes.get(j + 1) == Some(&b'/') {
                        while j < bytes.len() && bytes[j] != b'\n' {
                            j += 1;
                        }
                    } else if bytes[j] == b'/' && bytes.get(j + 1) == Some(&b'*') {
                        j += 2;
                        let mut cdepth = 1usize;
                        while j < bytes.len() && cdepth > 0 {
                            if bytes[j] == b'/' && bytes.get(j + 1) == Some(&b'*') {
                                cdepth += 1;
                                j += 2;
                            } else if bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/') {
                                cdepth -= 1;
                                j += 2;
                            } else {
                                j += 1;
                            }
                        }
                    } else if bytes[j] == b'r'
                        && (bytes.get(j + 1) == Some(&b'"') || bytes.get(j + 1) == Some(&b'#'))
                        && let Some(end) = skip_raw_string(bytes, j)
                    {
                        j = end;
                    } else if bytes[j] == b'"' {
                        j = skip_rust_string(bytes, j);
                    } else if bytes[j] == b'\''
                        && let Some(end) = skip_char_literal(bytes, j)
                    {
                        j = end;
                    } else if bytes[j] == b'{' {
                        depth += 1;
                        entered = true;
                        j += 1;
                    } else if bytes[j] == b'}' {
                        depth = depth.saturating_sub(1);
                        j += 1;
                        if entered && depth == 0 {
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                i = j;
                continue;
            }
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn normalize_ws(src: &str) -> String {
        let mut out = String::with_capacity(src.len());
        let mut in_str = false;
        let mut escape = false;
        let mut pending_space = false;
        for ch in src.chars() {
            if in_str {
                out.push(ch);
                if escape {
                    escape = false;
                } else if ch == '\\' {
                    escape = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            if ch == '"' {
                if pending_space && !out.is_empty() {
                    out.push(' ');
                }
                pending_space = false;
                in_str = true;
                out.push(ch);
                continue;
            }
            if ch.is_ascii_whitespace() {
                pending_space = true;
            } else {
                if pending_space && !out.is_empty() {
                    out.push(' ');
                }
                pending_space = false;
                out.push(ch);
            }
        }
        out
    }

    fn extract_string_literals(src: &str) -> Vec<(usize, String)> {
        let bytes = src.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'r'
                && (bytes.get(i + 1) == Some(&b'"') || bytes.get(i + 1) == Some(&b'#'))
                && let Some(end) = skip_raw_string(bytes, i)
            {
                i = end;
            } else if bytes[i] == b'"' {
                let start = i;
                let end = skip_rust_string(bytes, i);
                out.push((start, src[start + 1..end - 1].to_owned()));
                i = end;
            } else {
                i += 1;
            }
        }
        out
    }

    fn collect_rs_files(dir: &Path, out: &mut BTreeSet<std::path::PathBuf>) {
        let entries =
            std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.insert(path);
            }
        }
    }

    fn param_for_prefix(prefix: &str) -> &'static str {
        match prefix {
            "/api/v1/enrollments/" | "/api/v1/owner/enrollments/" => "{enrollmentId}",
            "/api/v1/owner/grants/" => "{grantId}",
            "/api/v1/owner/route-requests/" => "{requestId}",
            "/api/v1/owner/passkeys/" => "{credentialId}",
            other => panic!("unmapped .strip_prefix route prefix: {other}"),
        }
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let openapi_yaml = std::fs::read_to_string(root.join("docs/rfcs/control.openapi.yaml"))
        .expect("read docs/rfcs/control.openapi.yaml");
    let openapi_routes = parse_openapi_paths(&openapi_yaml);

    let mut source_files = BTreeSet::new();
    source_files.insert(root.join("src/identity/quic_discovery.rs"));
    collect_rs_files(&root.join("src/api"), &mut source_files);
    assert!(
        source_files.len() >= 8,
        "expected at least 8 Rust API/discovery files, found {}",
        source_files.len()
    );

    let mut api_routes = BTreeSet::new();
    for path in source_files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let stripped = strip_cfg_test_and_comments(&raw);
        let compact = normalize_ws(&stripped);

        for (_, lit) in extract_string_literals(&compact) {
            if (lit.starts_with("/api/") || lit.starts_with("/.well-known/")) && !lit.ends_with('/')
            {
                api_routes.insert(lit);
            }
        }

        let needle = ".strip_prefix(\"";
        let mut pos = 0usize;
        while let Some(offset) = compact[pos..].find(needle) {
            let prefix_start = pos + offset + needle.len();
            let prefix_end = prefix_start + compact[prefix_start..].find('"').unwrap();
            let prefix = &compact[prefix_start..prefix_end];
            pos = prefix_end + 1;
            if !prefix.starts_with("/api/") {
                continue;
            }
            let param = param_for_prefix(prefix);

            // Inspect the expression chain immediately following .strip_prefix("...")
            let chain_end = compact[pos..]
                .find([';', '{', '}', ','])
                .map(|d| pos + d)
                .unwrap_or(compact.len());
            let chain = &compact[pos..chain_end];
            if let Some(suf_idx) = chain.find(".strip_suffix(") {
                let after = &chain[suf_idx + ".strip_suffix(".len()..];
                if let Some(lit_rest) = after.strip_prefix('"') {
                    let suf_end = lit_rest.find('"').unwrap();
                    let suffix = &lit_rest[..suf_end];
                    api_routes.insert(format!("{prefix}{param}{suffix}"));
                } else {
                    let var_end = after.find(')').unwrap();
                    let var_name = after[..var_end].trim();
                    let assign_pat = format!("let {var_name} =");
                    let assign_start = compact[..prefix_start]
                        .rfind(&assign_pat)
                        .unwrap_or_else(|| panic!("missing binding for {var_name} in {rel}"));
                    let assign_end = assign_start
                        + compact[assign_start..prefix_start]
                            .rfind(';')
                            .unwrap_or(prefix_start - assign_start);
                    let assign_block = &compact[assign_start..assign_end];
                    let mut count = 0usize;
                    for (_, lit) in extract_string_literals(assign_block) {
                        if lit.starts_with('/') {
                            api_routes.insert(format!("{prefix}{param}{lit}"));
                            count += 1;
                        }
                    }
                    assert!(
                        count > 0,
                        "expected suffix literals for {var_name} in {rel}"
                    );
                }
            } else {
                api_routes.insert(format!("{prefix}{param}"));
            }
        }
    }

    let missing_from_openapi: Vec<_> = api_routes.difference(&openapi_routes).collect();
    let missing_from_api: Vec<_> = openapi_routes.difference(&api_routes).collect();
    assert!(
        missing_from_openapi.is_empty(),
        "Routes handled in src/api/ missing from docs/rfcs/control.openapi.yaml: {missing_from_openapi:?}"
    );
    assert!(
        missing_from_api.is_empty(),
        "Paths in docs/rfcs/control.openapi.yaml not handled in src/api/: {missing_from_api:?}"
    );
}
