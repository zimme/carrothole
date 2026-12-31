//! HTTP adapter for owner passkey sign-in and session logout.

use super::Management;
use crate::{
    api::{Admission, Purpose},
    identity::{OfflineOwnerProof, OsEntropy, hex},
    owner::{Assertion, CeremonyId, OwnerError, clear_session_cookie},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;

const MAX_BODY: usize = 32_768;
const BODY_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RenamePasskeyInput {
    label: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FinishInput {
    ceremony: String,
    assertion: AssertionInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct AssertionInput {
    pub(super) credential_id: String,
    #[serde(rename = "clientDataJSON")]
    pub(super) client_data_json: String,
    pub(super) authenticator_data: String,
    pub(super) signature: String,
    pub(super) user_handle: Option<String>,
}

fn reply(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(body.to_string().into()));
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("x-content-type-options"),
        header::HeaderValue::from_static("nosniff"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("x-frame-options"),
        header::HeaderValue::from_static("DENY"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("no-referrer"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        header::HeaderValue::from_static("same-origin"),
    );
    res
}

fn no_content() -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(Bytes::new()));
    *res.status_mut() = StatusCode::NO_CONTENT;
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("x-content-type-options"),
        header::HeaderValue::from_static("nosniff"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("x-frame-options"),
        header::HeaderValue::from_static("DENY"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("no-referrer"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        header::HeaderValue::from_static("same-origin"),
    );
    res
}

fn no_content_with_rotation(
    rotated: Option<crate::owner::SessionToken>,
    expires_at: u64,
    now: u64,
) -> Response<Full<Bytes>> {
    let mut res = no_content();
    if let Some(token) = rotated {
        let rem = expires_at.saturating_sub(now);
        if let Ok(value) = header::HeaderValue::from_str(&crate::owner::session_cookie(&token, rem))
        {
            res.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    res
}

fn error(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    let mut id = [0; 16];
    let request_id = if getrandom::fill(&mut id).is_ok() {
        hex(&id)
    } else {
        "00000000000000000000000000000000".to_owned()
    };
    reply(
        status,
        json!({"error":{"code":code,"requestId":request_id}}),
    )
}

pub(super) fn has_single_header(req: &Request<Incoming>, name: header::HeaderName) -> Option<&str> {
    let mut values = req.headers().get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

pub(super) fn no_body(req: &Request<Incoming>) -> bool {
    !req.headers().contains_key(header::TRANSFER_ENCODING)
        && !req.headers().contains_key(header::CONTENT_ENCODING)
        && (!req.headers().contains_key(header::CONTENT_LENGTH)
            || has_single_header(req, header::CONTENT_LENGTH) == Some("0"))
}

pub(super) fn json_body(req: &Request<Incoming>) -> bool {
    has_single_header(req, header::CONTENT_TYPE) == Some("application/json")
        && !req.headers().contains_key(header::CONTENT_ENCODING)
        && !req.headers().contains_key(header::TRANSFER_ENCODING)
        && has_single_header(req, header::CONTENT_LENGTH)
            .and_then(|length| length.parse::<usize>().ok())
            .is_some_and(|length| length <= MAX_BODY)
}

fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn decode(text: &str, max: usize) -> Option<Vec<u8>> {
    if text.len() > max {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    // Require canonical, unpadded base64url and bound decoded values before passing
    // them to the WebAuthn verifier.
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

pub(super) fn decode_assertion(input: AssertionInput) -> Option<Assertion> {
    let credential_id = decode(&input.credential_id, 1364)?;
    let client_data_json = decode(&input.client_data_json, 5464)?;
    let authenticator_data = decode(&input.authenticator_data, 5464)?;
    let signature = decode(&input.signature, 172)?;
    let user_handle = match input.user_handle {
        Some(value) => Some(decode(&value, 172)?),
        None => None,
    };
    if !(16..=1023).contains(&credential_id.len())
        || client_data_json.is_empty()
        || client_data_json.len() > 4096
        || authenticator_data.is_empty()
        || authenticator_data.len() > 4096
        || signature.is_empty()
        || signature.len() > 128
        || user_handle.as_ref().is_some_and(|v| v.len() > 128)
    {
        return None;
    }
    Some(Assertion {
        credential_id,
        client_data_json,
        authenticator_data,
        signature,
        user_handle,
    })
}

fn admission(
    site: &Management,
    purpose: Purpose,
    peer: IpAddr,
) -> Result<(), Response<Full<Bytes>>> {
    let now_ms = site.started.elapsed().as_millis() as u64;
    match site
        .limiter
        .lock()
        .map(|mut l| l.admit(purpose, peer, now_ms))
    {
        Ok(Admission::Allowed) => Ok(()),
        Ok(Admission::Limited) => {
            let mut res = error(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
            res.headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
            Err(res)
        }
        Err(_) => Err(error(StatusCode::INTERNAL_SERVER_ERROR, "internal")),
    }
}

pub(super) fn check_sec_fetch_site(req: &Request<Incoming>) -> Result<(), Response<Full<Bytes>>> {
    let name = header::HeaderName::from_static("sec-fetch-site");
    if req.headers().contains_key(&name) && has_single_header(req, name) != Some("same-origin") {
        return Err(error(StatusCode::FORBIDDEN, "wrong-origin"));
    }
    Ok(())
}

pub(super) fn check_optional_origin(
    req: &Request<Incoming>,
    expected: &str,
) -> Result<(), Response<Full<Bytes>>> {
    if req.headers().contains_key(header::ORIGIN)
        && has_single_header(req, header::ORIGIN) != Some(expected)
    {
        return Err(error(StatusCode::FORBIDDEN, "wrong-origin"));
    }
    Ok(())
}

pub(super) fn owner_status(err: OwnerError) -> Response<Full<Bytes>> {
    match err {
        OwnerError::Busy => error(StatusCode::SERVICE_UNAVAILABLE, "busy"),
        OwnerError::MissingOrigin => error(StatusCode::FORBIDDEN, "wrong-origin"),
        OwnerError::WrongOrigin => error(StatusCode::FORBIDDEN, "wrong-origin"),
        OwnerError::Csrf => error(StatusCode::FORBIDDEN, "csrf"),
        OwnerError::NoSession => error(StatusCode::UNAUTHORIZED, "unauthorized"),
        OwnerError::UnknownCeremony => error(StatusCode::UNAUTHORIZED, "unknown-ceremony"),
        OwnerError::WrongPurpose => error(StatusCode::UNAUTHORIZED, "wrong-purpose"),
        OwnerError::BadProof
        | OwnerError::WrongChallenge
        | OwnerError::BadSignature
        | OwnerError::CounterRegression
        | OwnerError::UnknownCredential
        | OwnerError::RevokedCredential
        | OwnerError::WrongUser
        | OwnerError::CrossOrigin
        | OwnerError::WrongRpId
        | OwnerError::UserPresence
        | OwnerError::UserVerification => error(StatusCode::UNAUTHORIZED, "bad-signature"),
        OwnerError::Malformed => error(StatusCode::BAD_REQUEST, "invalid-request"),
        _ => error(StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    }
}

const RESUME_COOKIE: &str = "__Host-carrothole-resume";

fn resume_cookie(token: &str, seconds: u64) -> String {
    format!("{RESUME_COOKIE}={token}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Strict")
}

pub(super) fn cookie_token(req: &Request<Incoming>) -> Option<String> {
    named_cookie(req, crate::owner::SESSION_COOKIE)
}

fn named_cookie(req: &Request<Incoming>, expected: &str) -> Option<String> {
    let mut found = None;
    for header in req.headers().get_all(header::COOKIE).iter() {
        let value = header.to_str().ok()?;
        for field in value.split(';') {
            let (name, value) = field.trim().split_once('=')?;
            if name == expected {
                if found.is_some() {
                    return None;
                }
                found = Some(value.to_owned());
            }
        }
    }
    found
}

pub(super) fn request_options_json(options: &crate::owner::RequestOptions) -> Value {
    let allow: Vec<String> = options
        .allow_credentials
        .iter()
        .map(|id| URL_SAFE_NO_PAD.encode(id))
        .collect();
    json!({
        "verifier":"passkey", "ceremony":options.ceremony.to_string(),
        "challenge":URL_SAFE_NO_PAD.encode(options.challenge), "rpId":options.rp_id,
        "allowCredentials":allow, "timeoutMs":options.timeout_ms, "expiresAt":options.expires_at
    })
}

pub(super) async fn handle(
    site: &Management,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path();
    if req.uri().query().is_some() || req.uri().authority().is_some() {
        return error(StatusCode::NOT_FOUND, "not-found");
    }
    if let Err(res) = check_sec_fetch_site(&req) {
        return res;
    }
    if req.method() == Method::GET && path == "/api/v1/owner/bootstrap-status" {
        if let Err(res) = check_optional_origin(&req, site.owner.relying_party().origin()) {
            return res;
        }
        if !no_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let authority = site.owner.clone();
        return site
            .database
            .run(move |store| match authority.needs_first_passkey(store) {
                Ok(needs) => reply(StatusCode::OK, json!({ "needsFirstPasskey": needs })),
                Err(e) => owner_status(e),
            })
            .await;
    }
    if req.method() == Method::POST && path.starts_with("/api/v1/owner/passkeys/") {
        return first_passkey(site, peer, req).await;
    }
    if req.method() == Method::POST && path == "/api/v1/owner/sign-in/challenges" {
        if let Err(r) = admission(site, Purpose::OwnerCeremonyStart, peer) {
            return r;
        }
        if !no_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let Some(origin) = has_single_header(&req, header::ORIGIN) else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        if origin != site.owner.relying_party().origin() {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        }
        let Some(now) = now() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };

        let authority = site.owner.clone();
        return site
            .database
            .run(move |store| {
                let options = match authority.begin_sign_in(store, now, &mut OsEntropy) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                reply(StatusCode::OK, request_options_json(&options))
            })
            .await;
    }
    if req.method() == Method::POST && path == "/api/v1/owner/sign-in/finish" {
        if let Err(r) = admission(site, Purpose::OwnerCeremonyFinish, peer) {
            return r;
        }
        let Some(origin) = has_single_header(&req, header::ORIGIN) else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        if origin != site.owner.relying_party().origin() {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        }
        if !json_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let body = match timeout(
            BODY_DEADLINE,
            Limited::new(req.into_body(), MAX_BODY).collect(),
        )
        .await
        {
            Ok(Ok(body)) => body.to_bytes(),
            _ => return error(StatusCode::BAD_REQUEST, "invalid-request"),
        };
        let Ok(input) = serde_json::from_slice::<FinishInput>(&body) else {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        };
        let (Some(ceremony), Some(assertion)) = (
            CeremonyId::parse(&input.ceremony),
            decode_assertion(input.assertion),
        ) else {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        };
        let Some(now) = now() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };

        let authority = site.owner.clone();
        return site
            .database
            .run(move |store| {
                let session = match authority.finish_sign_in(
                    store,
                    &ceremony,
                    &assertion,
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let mut res = no_content();
                if let Ok(cookie) = header::HeaderValue::from_str(&session.cookie(now)) {
                    res.headers_mut().append(header::SET_COOKIE, cookie);
                }
                if let Ok(cookie) = header::HeaderValue::from_str(&resume_cookie(
                    &session.csrf.expose(),
                    session.expires_at.saturating_sub(now),
                )) {
                    res.headers_mut().append(header::SET_COOKIE, cookie);
                }
                if let Ok(csrf) = header::HeaderValue::from_str(&session.csrf.expose()) {
                    res.headers_mut()
                        .insert(header::HeaderName::from_static("x-carrothole-csrf"), csrf);
                }
                res
            })
            .await;
    }
    // Only the exact management origin may recover the in-memory CSRF
    // value. This does not grant write authority to a cookie-only request.
    if req.method() == Method::POST && path == "/api/v1/owner/sign-in/resume" {
        if let Err(r) = admission(site, Purpose::OwnerSessionResume, peer) {
            return r;
        }
        if !no_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let Some(origin) = has_single_header(&req, header::ORIGIN) else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        let (Some(cookie), Some(resume)) = (cookie_token(&req), named_cookie(&req, RESUME_COOKIE))
        else {
            return error(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        let Some(now) = now() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };
        let authority = site.owner.clone();
        let origin = origin.to_owned();
        return site
            .database
            .run(move |store| {
                let checked = match authority.authenticate_write(
                    store,
                    Some(&cookie),
                    Some(&resume),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(value) => value,
                    Err(err) => return owner_status(err),
                };
                let mut response = no_content();
                if let Ok(csrf) = header::HeaderValue::from_str(&resume) {
                    response
                        .headers_mut()
                        .insert(header::HeaderName::from_static("x-carrothole-csrf"), csrf);
                }
                if let Some(token) = checked.rotated
                    && let Ok(cookie) =
                        header::HeaderValue::from_str(&crate::owner::session_cookie(
                            &token,
                            checked.session.expires_at().saturating_sub(now),
                        ))
                {
                    response.headers_mut().insert(header::SET_COOKIE, cookie);
                }
                response
            })
            .await;
    }
    if req.method() == Method::DELETE && path == "/api/v1/owner/session" {
        let Some(origin) = has_single_header(&req, header::ORIGIN) else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        let Some(csrf) =
            has_single_header(&req, header::HeaderName::from_static("x-carrothole-csrf"))
        else {
            return error(StatusCode::FORBIDDEN, "csrf");
        };
        if !no_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let cookie = cookie_token(&req);
        let origin = origin.to_owned();
        let csrf = csrf.to_owned();
        let Some(now) = now() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };

        let authority = site.owner.clone();
        return site
            .database
            .run(move |store| {
                let authenticated = authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                );
                let session = match authenticated {
                    Ok(v) => v.session,
                    Err(e) => return owner_status(e),
                };
                if let Err(e) = authority.sign_out(store, session, now) {
                    return owner_status(e);
                }
                let mut res = no_content();
                if let Ok(cookie) = header::HeaderValue::from_str(&clear_session_cookie()) {
                    res.headers_mut().append(header::SET_COOKIE, cookie);
                }
                if let Ok(cookie) = header::HeaderValue::from_str(&resume_cookie("", 0)) {
                    res.headers_mut().append(header::SET_COOKIE, cookie);
                }
                res.headers_mut().insert(
                    header::HeaderName::from_static("clear-site-data"),
                    header::HeaderValue::from_static("\"cookies\""),
                );
                res
            })
            .await;
    }
    error(StatusCode::NOT_FOUND, "not-found")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedSetup {
    ceremony: String,
    signature: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct NewPasskey {
    ceremony: String,
    credential_id: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    attestation_object: String,
    #[serde(default)]
    label: Option<String>,
}

enum Setup {
    Start,
    Verify(CeremonyId, OfflineOwnerProof),
    Finish(CeremonyId, crate::owner::Attestation, Option<String>),
}

/// Registration is available only on a fresh credential set. No recovery,
/// credential removal or rotation can be authorized through this endpoint.
async fn first_passkey(
    site: &Management,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    use super::enrollment::{error as reject, reply as answer};
    use crate::owner::OwnerAction;
    if has_single_header(&req, header::ORIGIN) != Some(site.owner.relying_party().origin()) {
        return reject(403, "wrong-origin");
    }
    let invalid = || reject(400, "invalid-request");
    let path = req.uri().path();
    let action = match path {
        "/api/v1/owner/passkeys/challenges" if no_body(&req) => {
            if let Err(r) = admission(site, Purpose::OwnerCeremonyStart, peer) {
                return r;
            }
            Setup::Start
        }
        "/api/v1/owner/passkeys/options" | "/api/v1/owner/passkeys/finish" if json_body(&req) => {
            if let Err(r) = admission(site, Purpose::OwnerCeremonyFinish, peer) {
                return r;
            }
            let verify = path.ends_with("/options");
            let Ok(Ok(body)) = timeout(
                BODY_DEADLINE,
                Limited::new(req.into_body(), MAX_BODY).collect(),
            )
            .await
            else {
                return invalid();
            };
            let bytes = body.to_bytes();
            if verify {
                let Ok(input) = serde_json::from_slice::<SignedSetup>(&bytes) else {
                    return invalid();
                };
                let (Some(id), Some(proof)) = (
                    CeremonyId::parse(&input.ceremony),
                    OfflineOwnerProof::decode(&input.signature),
                ) else {
                    return invalid();
                };
                Setup::Verify(id, proof)
            } else {
                let Ok(input) = serde_json::from_slice::<NewPasskey>(&bytes) else {
                    return invalid();
                };
                let label = match input.label.as_deref() {
                    Some(raw) => match crate::owner::validate_passkey_label(raw) {
                        Ok(valid) => Some(valid),
                        Err(_) => return invalid(),
                    },
                    None => None,
                };
                let (
                    Some(id),
                    Some(credential_id),
                    Some(client_data_json),
                    Some(attestation_object),
                ) = (
                    CeremonyId::parse(&input.ceremony),
                    decode(&input.credential_id, 1364),
                    decode(&input.client_data_json, 5464),
                    decode(&input.attestation_object, 21846),
                )
                else {
                    return invalid();
                };
                Setup::Finish(
                    id,
                    crate::owner::Attestation {
                        credential_id,
                        client_data_json,
                        attestation_object,
                    },
                    label,
                )
            }
        }
        _ => return invalid(),
    };

    let owner = site.owner.clone();
    let is_finish = matches!(action, Setup::Finish(..));
    let response = site.database.run(move |store| {
        let Some(now)=now() else {return reject(500,"internal")};

        let (subject,revision)=match owner.credential_set(store){
            Ok(v)=>v,Err(e)=>return owner_status(e)
        };
        if revision != 0 {return reject(409,"conflict")}
        match action {
            Setup::Start=>{
                let request=match owner.begin_key_command(store,OwnerAction::RegisterPasskey,subject,revision,now,&mut OsEntropy){
                    Ok(v)=>v,Err(e)=>return owner_status(e)
                };
                answer(200,json!({"ceremony":request.ceremony.to_string(),"hostKey":hex(&crate::identity::host_fingerprint_digest(store.host_key())),
                    "subject":hex(subject.as_bytes()),"expectedRevision":revision,"nonce":hex(&request.nonce),"expiresAt":request.expires_at}))
            }
            Setup::Verify(id, proof) => {
                let command = match owner.finish_key_command(store, &id, &proof, now) {
                    Ok(v)=>v,Err(e)=>return owner_status(e)
                };
                let options=match owner.begin_registration(store,command,now,&mut OsEntropy){
                    Ok(v)=>v,Err(e)=>return owner_status(e)
                };
                answer(200,json!({"ceremony":options.ceremony.to_string(),"challenge":URL_SAFE_NO_PAD.encode(options.challenge),
                    "rpId":options.rp_id,"userId":URL_SAFE_NO_PAD.encode(options.user_id),"timeoutMs":options.timeout_ms,
                    "excludeCredentials":options.exclude_credentials.iter().map(|id|URL_SAFE_NO_PAD.encode(id)).collect::<Vec<_>>()}))
            }
            Setup::Finish(id,attestation,label)=>{
                match owner.finish_registration_with_label(store,None,&id,&attestation,label.as_deref(),now){
                    Ok(_)=>no_content(),
                    Err(e)=>owner_status(e)
                }
            }
        }
    }).await;
    if is_finish && response.status().is_success() {
        site.metrics.notify_event();
    }
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PasskeyCommandInput {
    ceremony: String,
    verifier: String,
    action: String,
    subject: String,
    expected_revision: u64,
    assertion: AssertionInput,
}

fn decode_hex32(text: &str) -> Option<crate::owner::ObjectDigest> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in text.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
        if chunk.iter().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
    }
    Some(crate::owner::ObjectDigest(out))
}

fn creation_options_json(options: &crate::owner::CreationOptions) -> Value {
    json!({
        "ceremony": options.ceremony.to_string(),
        "challenge": URL_SAFE_NO_PAD.encode(options.challenge),
        "rpId": options.rp_id,
        "userId": URL_SAFE_NO_PAD.encode(options.user_id),
        "timeoutMs": options.timeout_ms,
        "excludeCredentials": options.exclude_credentials.iter().map(|id| URL_SAFE_NO_PAD.encode(id)).collect::<Vec<_>>()
    })
}

/// Authenticated team multi-passkey management: list, add (requires fresh passkey
/// command authorization), rename, and remove (refuses removing the last active passkey).
pub(super) async fn passkeys(site: &Management, req: Request<Incoming>) -> Response<Full<Bytes>> {
    use super::enrollment::{error as reject, reply as answer};
    use crate::owner::OwnerAction;
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    if req.uri().query().is_some() || req.uri().authority().is_some() {
        return reject(404, "not-found");
    }
    if let Err(res) = check_sec_fetch_site(&req) {
        return res;
    }
    let expected_origin = site.owner.relying_party().origin();
    let cookie = cookie_token(&req);
    let authority = site.owner.clone();

    if method == Method::GET && path == "/api/v1/owner/passkeys" {
        if let Err(res) = check_optional_origin(&req, expected_origin) {
            return res;
        }
        if !no_body(&req) {
            return reject(400, "invalid-request");
        }
        return site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth =
                    match authority.authenticate(store, cookie.as_deref(), now, &mut OsEntropy) {
                        Ok(v) => v,
                        Err(e) => return owner_status(e),
                    };
                let (digest, revision) = match authority.credential_set(store) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let list = match authority.credentials(store, &auth.session) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let items: Vec<Value> = list
                    .into_iter()
                    .map(|c| {
                        json!({
                            "id": URL_SAFE_NO_PAD.encode(&c.credential_id),
                            "digest": hex(c.digest.as_bytes()),
                            "active": c.active,
                            "createdAt": c.created_at,
                            "lastUsedAt": c.last_used_at,
                            "label": c.label,
                            "aaguid": c.aaguid,
                            "archivedAt": c.archived_at,
                        })
                    })
                    .collect();
                let mut res = answer(
                    200,
                    json!({
                        "revision": revision,
                        "digest": hex(digest.as_bytes()),
                        "rpId": authority.relying_party().id(),
                        "userId": URL_SAFE_NO_PAD.encode(authority.user_id()),
                        "items": items
                    }),
                );
                if let Some(rotated) = auth.rotated {
                    let rem = auth.session.expires_at().saturating_sub(now);
                    if let Ok(v) =
                        header::HeaderValue::from_str(&crate::owner::session_cookie(&rotated, rem))
                    {
                        res.headers_mut().append(header::SET_COOKIE, v);
                    }
                }
                res
            })
            .await;
    }

    let Some(origin) = has_single_header(&req, header::ORIGIN).map(str::to_owned) else {
        return reject(403, "wrong-origin");
    };
    if origin != expected_origin {
        return reject(403, "wrong-origin");
    }
    if method != Method::POST || !json_body(&req) {
        return reject(400, "invalid-request");
    }
    let Some(csrf) = has_single_header(&req, header::HeaderName::from_static("x-carrothole-csrf"))
        .map(str::to_owned)
    else {
        return reject(403, "csrf");
    };
    let Ok(Ok(body)) = timeout(
        BODY_DEADLINE,
        Limited::new(req.into_body(), MAX_BODY).collect(),
    )
    .await
    else {
        return reject(400, "invalid-request");
    };
    let bytes = body.to_bytes();

    if path == "/api/v1/owner/passkeys/add/options" {
        let Ok(input) = serde_json::from_slice::<PasskeyCommandInput>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let (Some(ceremony), Some(subject), Some(assertion)) = (
            CeremonyId::parse(&input.ceremony),
            decode_hex32(&input.subject),
            decode_assertion(input.assertion),
        ) else {
            return reject(400, "invalid-request");
        };
        if input.verifier != "passkey"
            || OwnerAction::parse(&input.action) != Some(OwnerAction::RegisterPasskey)
        {
            return reject(400, "invalid-request");
        }
        let expected_rev = input.expected_revision;
        return site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let command = match authority.finish_command(
                    store,
                    &auth.session,
                    &ceremony,
                    &assertion,
                    now,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                if command.action() != OwnerAction::RegisterPasskey
                    || *command.subject() != subject
                    || command.expected_revision() != expected_rev
                {
                    return reject(409, "conflict");
                }
                let options =
                    match authority.begin_registration(store, command, now, &mut OsEntropy) {
                        Ok(v) => v,
                        Err(e) => return owner_status(e),
                    };
                let mut res = answer(200, creation_options_json(&options));
                if let Some(rotated) = auth.rotated {
                    let rem = auth.session.expires_at().saturating_sub(now);
                    if let Ok(v) =
                        header::HeaderValue::from_str(&crate::owner::session_cookie(&rotated, rem))
                    {
                        res.headers_mut().append(header::SET_COOKIE, v);
                    }
                }
                res
            })
            .await;
    }

    if path == "/api/v1/owner/passkeys/add/finish" {
        let Ok(input) = serde_json::from_slice::<NewPasskey>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let label = match input.label.as_deref() {
            Some(raw) => match crate::owner::validate_passkey_label(raw) {
                Ok(valid) => Some(valid),
                Err(_) => return reject(400, "invalid-request"),
            },
            None => None,
        };
        let (Some(id), Some(credential_id), Some(client_data_json), Some(attestation_object)) = (
            CeremonyId::parse(&input.ceremony),
            decode(&input.credential_id, 1364),
            decode(&input.client_data_json, 5464),
            decode(&input.attestation_object, 21846),
        ) else {
            return reject(400, "invalid-request");
        };
        let attestation = crate::owner::Attestation {
            credential_id,
            client_data_json,
            attestation_object,
        };
        let response = site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                match authority.finish_registration_with_label(
                    store,
                    Some(&auth.session),
                    &id,
                    &attestation,
                    label.as_deref(),
                    now,
                ) {
                    Ok(_) => no_content_with_rotation(auth.rotated, auth.session.expires_at(), now),
                    Err(e) => owner_status(e),
                }
            })
            .await;
        if response.status().is_success() {
            site.metrics.notify_event();
        }
        return response;
    }

    if let Some(encoded_id) = path
        .strip_prefix("/api/v1/owner/passkeys/")
        .and_then(|s| s.strip_suffix("/label"))
    {
        let Some(target_id) = decode(encoded_id, 1364) else {
            return reject(400, "invalid-request");
        };
        let Ok(input) = serde_json::from_slice::<RenamePasskeyInput>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let Ok(label) = crate::owner::validate_passkey_label(&input.label) else {
            return reject(400, "invalid-request");
        };
        let response = site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                match authority.rename_passkey(store, &auth.session, &target_id, &label, now) {
                    Ok(()) => {
                        no_content_with_rotation(auth.rotated, auth.session.expires_at(), now)
                    }
                    Err(OwnerError::UnknownCredential) => reject(404, "not-found"),
                    Err(OwnerError::RevokedCredential) => reject(409, "conflict"),
                    Err(e) => owner_status(e),
                }
            })
            .await;
        if response.status().is_success() {
            site.metrics.notify_event();
        }
        return response;
    }

    if let Some(encoded_id) = path
        .strip_prefix("/api/v1/owner/passkeys/")
        .and_then(|s| s.strip_suffix("/remove"))
    {
        let Some(target_id) = decode(encoded_id, 1364) else {
            return reject(400, "invalid-request");
        };
        let Ok(input) = serde_json::from_slice::<PasskeyCommandInput>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let (Some(ceremony), Some(subject), Some(assertion)) = (
            CeremonyId::parse(&input.ceremony),
            decode_hex32(&input.subject),
            decode_assertion(input.assertion),
        ) else {
            return reject(400, "invalid-request");
        };
        if input.verifier != "passkey"
            || OwnerAction::parse(&input.action) != Some(OwnerAction::RemovePasskey)
        {
            return reject(400, "invalid-request");
        }
        let expected_rev = input.expected_revision;
        let response = site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let command = match authority.finish_command(
                    store,
                    &auth.session,
                    &ceremony,
                    &assertion,
                    now,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                if command.action() != OwnerAction::RemovePasskey
                    || *command.subject() != subject
                    || command.expected_revision() != expected_rev
                {
                    return reject(409, "conflict");
                }
                let active: i64 = match store.reader().query_row(
                    "SELECT COUNT(*) FROM owner_credentials WHERE status = 'active'",
                    [],
                    |r| r.get(0),
                ) {
                    Ok(n) => n,
                    Err(_) => return reject(500, "internal"),
                };
                if active <= 1 {
                    return reject(409, "last-passkey");
                }
                let target_matches = store
                    .reader()
                    .query_row(
                        "SELECT algorithm, public_key FROM owner_credentials WHERE id = ?1 AND status = 'active'",
                        [target_id.as_slice()],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
                    )
                    .ok()
                    .is_some_and(|(alg, key)| {
                        crate::owner::credential_digest(&target_id, alg, &key) == subject
                    });
                if !target_matches {
                    return reject(409, "conflict");
                }
                match authority.remove_credential(store, command, now) {
                    Ok(()) => no_content_with_rotation(
                        auth.rotated,
                        auth.session.expires_at(),
                        now,
                    ),
                    Err(e) => owner_status(e),
                }
            })
            .await;
        if response.status().is_success() {
            site.metrics.notify_event();
        }
        return response;
    }

    if let Some(encoded_id) = path
        .strip_prefix("/api/v1/owner/passkeys/")
        .and_then(|s| s.strip_suffix("/archive"))
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ArchivePasskeyInput {
            archived: bool,
        }
        let Some(target_id) = decode(encoded_id, 1364) else {
            return reject(400, "invalid-request");
        };
        let Ok(input) = serde_json::from_slice::<ArchivePasskeyInput>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let response = site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                match authority.set_passkey_archived(
                    store,
                    &auth.session,
                    &target_id,
                    input.archived,
                    now,
                ) {
                    Ok(c) => {
                        let mut res = answer(
                            200,
                            json!({
                                "id": URL_SAFE_NO_PAD.encode(&c.credential_id),
                                "digest": hex(c.digest.as_bytes()),
                                "active": c.active,
                                "createdAt": c.created_at,
                                "lastUsedAt": c.last_used_at,
                                "label": c.label,
                                "aaguid": c.aaguid,
                                "archivedAt": c.archived_at,
                            }),
                        );
                        if let Some(rotated) = auth.rotated {
                            let rem = auth.session.expires_at().saturating_sub(now);
                            if let Ok(v) = header::HeaderValue::from_str(
                                &crate::owner::session_cookie(&rotated, rem),
                            ) {
                                res.headers_mut().append(header::SET_COOKIE, v);
                            }
                        }
                        res
                    }
                    Err(OwnerError::UnknownCredential) => reject(404, "not-found"),
                    Err(OwnerError::WrongPurpose) => reject(409, "conflict"),
                    Err(e) => owner_status(e),
                }
            })
            .await;
        if response.status().is_success() {
            site.metrics.notify_event();
        }
        return response;
    }

    if let Some(encoded_id) = path
        .strip_prefix("/api/v1/owner/passkeys/")
        .and_then(|s| s.strip_suffix("/delete"))
    {
        let Some(target_id) = decode(encoded_id, 1364) else {
            return reject(400, "invalid-request");
        };
        let Ok(input) = serde_json::from_slice::<PasskeyCommandInput>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let (Some(ceremony), Some(subject), Some(assertion)) = (
            CeremonyId::parse(&input.ceremony),
            decode_hex32(&input.subject),
            decode_assertion(input.assertion),
        ) else {
            return reject(400, "invalid-request");
        };
        if input.verifier != "passkey"
            || OwnerAction::parse(&input.action) != Some(OwnerAction::DeletePasskey)
        {
            return reject(400, "invalid-request");
        }
        let expected_rev = input.expected_revision;
        let response = site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let command = match authority.finish_command(
                    store,
                    &auth.session,
                    &ceremony,
                    &assertion,
                    now,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                if command.action() != OwnerAction::DeletePasskey
                    || *command.subject() != subject
                    || command.expected_revision() != expected_rev
                {
                    return reject(409, "conflict");
                }
                match authority.delete_passkey(store, command, &target_id, now) {
                    Ok(()) => {
                        no_content_with_rotation(auth.rotated, auth.session.expires_at(), now)
                    }
                    Err(OwnerError::UnknownCredential) => reject(404, "not-found"),
                    Err(OwnerError::WrongPurpose | OwnerError::StaleRevision) => {
                        reject(409, "conflict")
                    }
                    Err(e) => owner_status(e),
                }
            })
            .await;
        if response.status().is_success() {
            site.metrics.notify_event();
        }
        return response;
    }

    reject(404, "not-found")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server::Database;
    use crate::identity::{
        Entropy, EntropyUnavailable, HostIdentity, OwnerKeyCommitment, SEED_LEN, SystemClock,
    };
    use crate::owner::{CsrfToken, OwnerAuthority, RelyingParty, SessionToken};
    use crate::session::SessionOwner;
    use crate::store::open_host_state;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use http_body_util::{Empty, Full};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use rusqlite::params;
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    struct FixedEntropy(u8);
    impl Entropy for FixedEntropy {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
            buf.fill(self.0);
            Ok(())
        }
    }

    fn test_site(name: &str) -> (Arc<Management>, std::path::PathBuf, u64) {
        let dir = std::env::temp_dir().join(format!(
            "carrothole-owner-http-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state = open_host_state(
            &dir.join("state"),
            &mut FixedEntropy(7),
            Duration::from_secs(1),
        )
        .unwrap();
        let owner_key = HostIdentity::from_seed(&zeroize::Zeroizing::new([9; SEED_LEN])).unwrap();
        let rp = RelyingParty::for_management_host("carrothole.example.com").unwrap();
        let now = super::now().unwrap();
        let (owner, _) = OwnerAuthority::bootstrap(
            &mut state.store,
            OwnerKeyCommitment::from_public_key(&owner_key.public_key()),
            rp,
            now,
        )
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
            sse_subscribers: Arc::new(tokio::sync::Semaphore::new(8)),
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
        (site, dir, now)
    }

    async fn call_owner(
        site: Arc<Management>,
        passkeys_route: bool,
        req: Request<Full<Bytes>>,
    ) -> (StatusCode, http::HeaderMap, Bytes) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let server_task = tokio::spawn(async move {
            let service = service_fn(move |incoming: Request<Incoming>| {
                let site = site.clone();
                async move {
                    let res = if passkeys_route {
                        passkeys(&site, incoming).await
                    } else {
                        handle(&site, peer, incoming).await
                    };
                    Ok::<_, Infallible>(res)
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
        let res = sender.send_request(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let _ = server_task.await;
        let _ = conn_task.await;
        (status, headers, body)
    }

    #[tokio::test]
    async fn bootstrap_status_passkeys_without_origin_rename_logout_and_resume_limit() {
        let (site, dir, now) = test_site("endpoints");
        let origin = "https://carrothole.example.com";

        // 1. bootstrap-status starts true with security headers.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/bootstrap-status")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, headers, body) = call_owner(site.clone(), false, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(
            headers.get("cross-origin-resource-policy").unwrap(),
            "same-origin"
        );
        let json_body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json_body, json!({"needsFirstPasskey": true}));

        // Cross-site Sec-Fetch-Site is rejected on bootstrap-status.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/bootstrap-status")
            .header("sec-fetch-site", "cross-site")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            call_owner(site.clone(), false, req).await.0,
            StatusCode::FORBIDDEN
        );

        // Seed active + revoked passkeys and an active owner session.
        let active_id = vec![0x42u8; 24];
        let revoked_id = vec![0x43u8; 24];
        let pk = vec![0x24u8; 32];
        let aaguid = [0x12u8; 16];
        let token = SessionToken::parse(&"ab".repeat(32)).unwrap();
        let csrf = CsrfToken::parse(&"cd".repeat(32)).unwrap();
        site.database
            .store
            .lock()
            .unwrap()
            .transaction(|tx| {
                let conn = tx.connection();
                conn.execute(
                    "INSERT INTO owner_credentials (id, algorithm, public_key, sign_count, status, created_at, label, aaguid)
                     VALUES (?1, -8, ?2, 0, 'active', ?3, 'Work Laptop', ?4)",
                    params![active_id, pk, now as i64, aaguid.as_slice()],
                )?;
                conn.execute(
                    "INSERT INTO owner_credentials (id, algorithm, public_key, sign_count, status, created_at, revoked_at)
                     VALUES (?1, -8, ?2, 0, 'revoked', ?3, ?3)",
                    params![revoked_id, pk, now as i64],
                )?;
                conn.execute(
                    "INSERT INTO owner_sessions (id, token_hash, csrf_hash, credential, created_at, last_seen, rotated_at, expires_at)
                     VALUES (x'11111111111111111111111111111111', ?1, ?2, ?3, ?4, ?4, ?4, ?5)",
                    params![
                        token.digest().as_slice(),
                        csrf.digest().as_slice(),
                        active_id,
                        now as i64,
                        (now + 3600) as i64
                    ],
                )?;
                Ok::<_, crate::store::StoreError>(())
            })
            .unwrap();

        // 2. bootstrap-status flips to false once an active passkey exists.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/bootstrap-status")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, _, body) = call_owner(site.clone(), false, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"needsFirstPasskey": false})
        );

        let cookie = format!("{}={}", crate::owner::SESSION_COOKIE, token.expose());
        let csrf_hex = csrf.expose();

        // 3. GET /api/v1/owner/passkeys works WITHOUT Origin (CH-SEC-04) and returns label, aaguid, rpId, userId.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/passkeys")
            .header(header::COOKIE, &cookie)
            .header("sec-fetch-site", "same-origin")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, headers, body) = call_owner(site.clone(), true, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            headers.get("cross-origin-resource-policy").unwrap(),
            "same-origin"
        );
        let list: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(list["rpId"], "carrothole.example.com");
        assert!(list["userId"].as_str().is_some());
        let items = list["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let active_item = items.iter().find(|i| i["active"] == true).unwrap();
        let revoked_item = items.iter().find(|i| i["active"] == false).unwrap();
        assert_eq!(active_item["label"], "Work Laptop");
        assert_eq!(
            active_item["aaguid"],
            "12121212-1212-1212-1212-121212121212"
        );
        assert!(active_item["archivedAt"].is_null());
        assert!(revoked_item["archivedAt"].is_null());

        // Wrong Origin on GET /passkeys is rejected.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/passkeys")
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://evil.example")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            call_owner(site.clone(), true, req).await.0,
            StatusCode::FORBIDDEN
        );

        // 4. POST /api/v1/owner/passkeys/{id}/label renames active passkey, rejects invalid/unknown/revoked.
        let enc_active = URL_SAFE_NO_PAD.encode(&active_id);
        let enc_revoked = URL_SAFE_NO_PAD.encode(&revoked_id);
        let enc_unknown = URL_SAFE_NO_PAD.encode([0x99u8; 24]);

        let label_post = |id: &str, body_str: &str| {
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/owner/passkeys/{id}/label"))
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, origin)
                .header("x-carrothole-csrf", &csrf_hex)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_LENGTH, body_str.len().to_string())
                .body(Full::new(Bytes::from(body_str.to_owned())))
                .unwrap()
        };

        let (status, _, _) = call_owner(
            site.clone(),
            true,
            label_post(&enc_active, r#"{"label":"YubiKey 5"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        assert_eq!(
            call_owner(
                site.clone(),
                true,
                label_post(&enc_active, r#"{"label":"<script>"}"#),
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call_owner(
                site.clone(),
                true,
                label_post(&enc_unknown, r#"{"label":"Spare"}"#),
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call_owner(
                site.clone(),
                true,
                label_post(&enc_revoked, r#"{"label":"Revoked"}"#),
            )
            .await
            .0,
            StatusCode::CONFLICT
        );

        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/passkeys")
            .header(header::COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (_, _, body) = call_owner(site.clone(), true, req).await;
        let updated: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(updated["items"][0]["label"], "YubiKey 5");

        // 5. POST /api/v1/owner/sign-in/resume enforces 30/min limit without exhausting OwnerCeremonyStart.
        for _ in 0..30 {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/owner/sign-in/resume")
                .header(header::ORIGIN, origin)
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(
                call_owner(site.clone(), false, req).await.0,
                StatusCode::UNAUTHORIZED
            );
        }
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/owner/sign-in/resume")
            .header(header::ORIGIN, origin)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, headers, _) = call_owner(site.clone(), false, req).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(headers.contains_key(header::RETRY_AFTER));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/owner/sign-in/challenges")
            .header(header::ORIGIN, origin)
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(call_owner(site.clone(), false, req).await.0, StatusCode::OK);

        // 6. DELETE /api/v1/owner/session includes Clear-Site-Data: "cookies" and security headers.
        let req = Request::builder()
            .method(Method::DELETE)
            .uri("/api/v1/owner/session")
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, origin)
            .header("x-carrothole-csrf", &csrf_hex)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, headers, _) = call_owner(site.clone(), false, req).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(headers.get("clear-site-data").unwrap(), "\"cookies\"");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(
            headers.get("cross-origin-resource-policy").unwrap(),
            "same-origin"
        );

        drop(site);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn missing_or_duplicate_csrf_returns_403_csrf_on_passkeys_and_session_delete() {
        let (site, dir, now) = test_site("csrf-code");
        let origin = "https://carrothole.example.com";
        let active_id = vec![0x42u8; 24];
        let pk = vec![0x24u8; 32];
        let token = SessionToken::parse(&"ab".repeat(32)).unwrap();
        let csrf = CsrfToken::parse(&"cd".repeat(32)).unwrap();
        site.database
            .store
            .lock()
            .unwrap()
            .transaction(|tx| {
                let conn = tx.connection();
                conn.execute(
                    "INSERT INTO owner_credentials (id, algorithm, public_key, sign_count, status, created_at)
                     VALUES (?1, -8, ?2, 0, 'active', ?3)",
                    params![active_id, pk, now as i64],
                )?;
                conn.execute(
                    "INSERT INTO owner_sessions (id, token_hash, csrf_hash, credential, created_at, last_seen, rotated_at, expires_at)
                     VALUES (x'11111111111111111111111111111111', ?1, ?2, ?3, ?4, ?4, ?4, ?5)",
                    params![
                        token.digest().as_slice(),
                        csrf.digest().as_slice(),
                        active_id,
                        now as i64,
                        (now + 3600) as i64
                    ],
                )?;
                Ok::<_, crate::store::StoreError>(())
            })
            .unwrap();

        let cookie = format!("{}={}", crate::owner::SESSION_COOKIE, token.expose());
        let enc_id = URL_SAFE_NO_PAD.encode(&active_id);
        let body_str = "{}";

        for uri in [
            "/api/v1/owner/passkeys/add/options".to_owned(),
            "/api/v1/owner/passkeys/add/finish".to_owned(),
            format!("/api/v1/owner/passkeys/{enc_id}/label"),
            format!("/api/v1/owner/passkeys/{enc_id}/remove"),
        ] {
            let missing_req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_LENGTH, body_str.len().to_string())
                .body(Full::new(Bytes::from(body_str)))
                .unwrap();
            let (status, _, body) = call_owner(site.clone(), true, missing_req).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["code"], "csrf");

            let dup_req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, origin)
                .header("x-carrothole-csrf", csrf.expose())
                .header("x-carrothole-csrf", csrf.expose())
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_LENGTH, body_str.len().to_string())
                .body(Full::new(Bytes::from(body_str)))
                .unwrap();
            let (status, _, body) = call_owner(site.clone(), true, dup_req).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["code"], "csrf");
        }

        let delete_missing = Request::builder()
            .method(Method::DELETE)
            .uri("/api/v1/owner/session")
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, origin)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, _, body) = call_owner(site.clone(), false, delete_missing).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"]["code"], "csrf");

        let delete_dup = Request::builder()
            .method(Method::DELETE)
            .uri("/api/v1/owner/session")
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, origin)
            .header("x-carrothole-csrf", csrf.expose())
            .header("x-carrothole-csrf", csrf.expose())
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, _, body) = call_owner(site.clone(), false, delete_dup).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"]["code"], "csrf");

        // Missing Origin still returns wrong-origin.
        let missing_origin = Request::builder()
            .method(Method::DELETE)
            .uri("/api/v1/owner/session")
            .header(header::COOKIE, &cookie)
            .header("x-carrothole-csrf", csrf.expose())
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, _, body) = call_owner(site.clone(), false, missing_origin).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"]["code"], "wrong-origin");

        drop(site);
        let _ = std::fs::remove_dir_all(dir);
    }

    // Keep Empty unused warning away if needed; referenced in test helpers.
    const _: fn() -> Empty<Bytes> = Empty::new;
}
