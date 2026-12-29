//! Stand-ins for Silicon Accounts and Ting, for testing Hook as pods.
//!
//! One program answers as both neighbours, and a third address controls them:
//!
//! ```text
//! cargo run --example pod_neighbours                   # start
//! cargo run --example pod_neighbours -- --settings     # what Hook needs, as NAME=value lines
//! ```
//!
//! | Setting                   | Default          | What answers there              |
//! |---------------------------|------------------|---------------------------------|
//! | `POD_NEIGHBOURS_ACCOUNTS` | `127.0.0.1:9589` | Silicon Accounts                |
//! | `POD_NEIGHBOURS_TING`     | `127.0.0.1:9590` | Ting                            |
//! | `POD_NEIGHBOURS_CONTROL`  | `127.0.0.1:9591` | the control calls below         |
//!
//! Hook accepts plain http only for loopback addresses, so Hook and this
//! program have to share one network namespace.
//!
//! Every control call takes and answers JSON. A field with `?` may be left out.
//!
//! ```text
//! GET  /_control/health               ready, and where everything answers
//! POST /_control/accounts/add         {kind: carbon|silicon, uuid, id, custodian?: uuid}
//! POST /_control/accounts/token       {uuid, claims?: {..}, signed_by?: unknown_key|wrong_key} -> {access_token}
//! POST /_control/accounts/end-token   {token} or {uuid}: every token given out to that account
//! POST /_control/accounts/delete      {uuid}
//! POST /_control/accounts/rename      {uuid, id}
//! POST /_control/accounts/custodian   {uuid, custodian: uuid|null}
//! POST /_control/accounts/webhook     {type, data, event_id?, age_seconds?, secret?} -> {event_id, headers, body}
//! POST /_control/accounts/raw-webhook {body, age_seconds?, secret?} -> {headers, body}
//! POST /_control/accounts/proofs      {refuse: bool}
//! GET  /_control/accounts/calls       how often Hook asked for what
//! POST /_control/accounts/mode        see below
//! POST /_control/ting/mode            see below
//! GET  /_control/ting/received?for=&key=   {sends: [..], by_key: {..}, subscriptions: [..], receipts: [..]}
//! POST /_control/reset                both normal again, accounts and everything received forgotten
//! ```
//!
//! A mode is `{mode, times?, for?, delay_ms?, status?, code?, retry_after?}`:
//!
//! - `normal`: answers as it should.
//! - `slow`: does the work, then answers after `delay_ms`. With more than Hook's
//!   timeout the answer is lost although the send was accepted.
//! - `failing`: answers `status` (503) with `code`, and does nothing.
//! - `down`: nothing listens on the address any more.
//!
//! `times` goes back to normal after that many calls. `for` (Ting only) limits
//! `slow` and `failing` to sends for one recipient.
//!
//! Everything here is made up: no account, token or secret exists anywhere else.

#[path = "../tests/support/accounts.rs"]
mod accounts;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use accounts::StubAccounts;
use anyhow::Context as _;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;

/// Ting's app id at Silicon Accounts.
const TING_APP_ID: &str = "ting";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let accounts_address = address("POD_NEIGHBOURS_ACCOUNTS", "127.0.0.1:9589")?;
    let ting_address = address("POD_NEIGHBOURS_TING", "127.0.0.1:9590")?;
    let control_address = address("POD_NEIGHBOURS_CONTROL", "127.0.0.1:9591")?;
    if std::env::args().any(|argument| argument == "--settings") {
        println!("SILICON_ACCOUNTS_BACKEND_URL=http://{accounts_address}");
        println!("SILICON_TING_BACKEND_URL=http://{ting_address}/");
        println!("HOOK_APP_ID={}", accounts::APP_ID);
        println!("HOOK_APP_SECRET={}", accounts::APP_SECRET);
        println!("HOOK_ACCOUNTS_WEBHOOK_SECRET={}", accounts::WEBHOOK_SECRET);
        println!("HOOK_TING_APP_ID={TING_APP_ID}");
        return Ok(());
    }

    let stub = StubAccounts::new(format!("http://{accounts_address}"));
    let accounts_door = Door::new(accounts_address);
    let ting_door = Door::new(ting_address);
    let ting = Ting {
        accounts: stub.clone(),
        door: ting_door.clone(),
        record: Arc::default(),
    };
    let control = Control {
        accounts: stub.clone(),
        accounts_door: accounts_door.clone(),
        ting: ting.clone(),
        given_out: Arc::default(),
        serial: Arc::default(),
    };
    let accounts_app = stub.router().layer(middleware::from_fn_with_state(
        accounts_door.clone(),
        misbehave,
    ));
    let listener = tokio::net::TcpListener::bind(control_address)
        .await
        .with_context(|| format!("could not listen on {control_address}"))?;
    println!(
        "stand-ins: Accounts on {accounts_address}, Ting on {ting_address}, control on {control_address}"
    );
    tokio::select! {
        result = serve(&accounts_door, accounts_app) => result,
        result = serve(&ting_door, ting_router(ting)) => result,
        result = axum::serve(listener, control_router(control)) => result.map_err(Into::into),
        result = stopped() => result,
    }
}

fn address(setting: &str, default: &str) -> anyhow::Result<SocketAddr> {
    let value = std::env::var(setting).unwrap_or_else(|_| default.to_owned());
    value
        .parse()
        .with_context(|| format!("{setting} must be an address and port such as {default}"))
}

/// Waits for `SIGTERM` or Ctrl-C. As the first program of a container it would
/// otherwise ignore both.
async fn stopped() -> anyhow::Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = terminate.recv() => Ok(()),
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn refusal(status: StatusCode, code: &str) -> Response {
    let message = format!("stand-in: {code}");
    (
        status,
        Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// How a neighbour behaves
// ---------------------------------------------------------------------------

/// What a neighbour does with a call instead of answering it normally.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mode {
    #[serde(rename = "mode", default)]
    kind: ModeKind,
    times: Option<u32>,
    #[serde(rename = "for")]
    recipient: Option<String>,
    delay_ms: Option<u64>,
    status: Option<u16>,
    code: Option<String>,
    retry_after: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ModeKind {
    #[default]
    Normal,
    Slow,
    Failing,
    Down,
}

impl Mode {
    fn failure(&self) -> Response {
        let status = self
            .status
            .and_then(|status| StatusCode::from_u16(status).ok())
            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
        let mut response = refusal(status, self.code.as_deref().unwrap_or("unavailable"));
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(http::header::RETRY_AFTER, seconds.into());
        }
        response
    }

    async fn wait(&self) {
        if self.kind == ModeKind::Slow {
            tokio::time::sleep(Duration::from_millis(self.delay_ms.unwrap_or(1_000))).await;
        }
    }
}

/// One neighbour's address, and how it behaves right now.
#[derive(Clone)]
struct Door {
    address: SocketAddr,
    mode: Arc<Mutex<Mode>>,
    open: watch::Sender<bool>,
}

impl Door {
    fn new(address: SocketAddr) -> Self {
        Self {
            address,
            mode: Arc::default(),
            open: watch::Sender::new(true),
        }
    }

    /// The behaviour for the next call. A call for another recipient than the
    /// one a mode is limited to is answered normally and does not count.
    fn next(&self, recipient: Option<&str>) -> Mode {
        let mut current = lock(&self.mode);
        if current.recipient.is_some() && current.recipient.as_deref() != recipient {
            return Mode::default();
        }
        let mode = current.clone();
        if let Some(left) = current.times.as_mut() {
            *left = left.saturating_sub(1);
            if *left == 0 {
                *current = Mode::default();
            }
        }
        mode
    }

    /// Changes the behaviour, and answers once the address is really open or closed.
    async fn set(&self, mode: Mode) -> bool {
        let open = mode.kind != ModeKind::Down;
        *lock(&self.mode) = mode;
        self.open.send_replace(open);
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(self.address).await.is_ok() == open {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }
}

/// Serves one neighbour while its door is open. Closing it ends idle
/// connections too, so a caller finds nobody there.
async fn serve(door: &Door, app: Router) -> anyhow::Result<()> {
    let mut open = door.open.subscribe();
    loop {
        open.wait_for(|open| *open).await?;
        let listener = tokio::net::TcpListener::bind(door.address)
            .await
            .with_context(|| format!("could not listen on {}", door.address))?;
        let mut closed = open.clone();
        axum::serve(listener, app.clone())
            .with_graceful_shutdown(async move {
                let _ = closed.wait_for(|open| !*open).await;
            })
            .await?;
    }
}

async fn misbehave(State(door): State<Door>, request: Request, next: Next) -> Response {
    let mode = door.next(None);
    if mode.kind == ModeKind::Failing {
        return mode.failure();
    }
    let response = next.run(request).await;
    mode.wait().await;
    response
}

// ---------------------------------------------------------------------------
// Ting
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Ting {
    accounts: StubAccounts,
    door: Door,
    record: Arc<Mutex<TingRecord>>,
}

/// Everything Ting received since the last reset.
#[derive(Default)]
struct TingRecord {
    sends: Vec<Value>,
    subscriptions: Vec<Value>,
    receipts: Vec<Value>,
    /// Accepted sends by key: Ting's id, the raw body's digest and the body.
    accepted: HashMap<String, Accepted>,
    used_user_proofs: HashSet<String>,
}

#[derive(Clone)]
struct Accepted {
    id: String,
    created_at: String,
    digest: String,
    body: Value,
}

fn ting_router(ting: Ting) -> Router {
    Router::new()
        .route("/v1/tings", post(send))
        .route("/v1/tings/batch", post(send_batch))
        .route("/v1/subscriptions", post(subscribe))
        .route("/v1/sent/query", post(receipt))
        .with_state(ting)
}

fn timestamp() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl Ting {
    /// What the proof of a call says. The Accounts stand-in numbers its proofs.
    fn proof(&self, headers: &HeaderMap) -> Option<Value> {
        let serial = headers
            .get(http::header::AUTHORIZATION)?
            .to_str()
            .ok()?
            .strip_prefix("Bearer sap_stub_")?;
        let index = serial.parse::<usize>().ok()?.checked_sub(1)?;
        let proof = self.accounts.proofs().into_iter().nth(index)?;
        Some(json!({
            "serial": serial, "kind": proof["kind"], "scopes": proof["scopes"],
            "receiving_app": proof["receiving_app"], "subject_token": proof["subject_token"],
        }))
    }

    fn proof_allows(proof: Option<&Value>, kind: &str, scope: &str) -> bool {
        proof.is_some_and(|proof| {
            proof["kind"] == kind
                && proof["receiving_app"] == TING_APP_ID
                && proof["scopes"] == json!([scope])
        })
    }
}

/// The uuid an access token belongs to.
fn subject(token: &str) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let claims = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let claims: Value = serde_json::from_slice(&claims).ok()?;
    claims["sub"].as_str().map(ToOwned::to_owned)
}

#[derive(serde::Deserialize)]
struct Batch {
    // Check the actual bytes, including when an entry is retried alone.
    tings: Vec<Box<serde_json::value::RawValue>>,
}

async fn send_batch(
    State(ting): State<Ting>,
    headers: HeaderMap,
    Json(batch): Json<Batch>,
) -> Response {
    if !(1..=100).contains(&batch.tings.len()) {
        return refusal(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let mut results = Vec::new();
    let mut delay = 0;
    for item in batch.tings {
        let (answer, mode) = send_one(&ting, &headers, item.get().as_bytes());
        if mode.kind == ModeKind::Slow {
            delay = delay.max(mode.delay_ms.unwrap_or(1000));
        }
        let status = answer.status().as_u16();
        let bytes = axum::body::to_bytes(answer.into_body(), 65536)
            .await
            .unwrap_or_default();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        results.push(if status == 202 {
            json!({"status":status,"ting":body})
        } else {
            json!({"status":status,"error":body["error"]})
        });
    }
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    Json(json!({"results":results})).into_response()
}

async fn send(State(ting): State<Ting>, headers: HeaderMap, raw: Bytes) -> Response {
    let (response, mode) = send_one(&ting, &headers, &raw);
    mode.wait().await;
    response
}

fn send_one(ting: &Ting, headers: &HeaderMap, raw: &[u8]) -> (Response, Mode) {
    let body: Value = serde_json::from_slice(raw).unwrap_or_default();
    let recipient = body["for"].as_str().unwrap_or_default().to_owned();
    let key = body["key"].as_str().unwrap_or_default().to_owned();
    let digest = hex::encode(Sha256::digest(raw));
    let proof = ting.proof(headers);
    let mode = ting.door.next(Some(&recipient));
    let (outcome, id, response) = if mode.kind == ModeKind::Failing {
        ("failed_on_purpose", None, mode.failure())
    } else if !Ting::proof_allows(proof.as_ref(), "app_verification", "tings.send") {
        (
            "invalid_proof",
            None,
            refusal(StatusCode::UNAUTHORIZED, "invalid_proof"),
        )
    } else if body["type"] != format!("{}.webhookReceived", accounts::APP_ID)
        || recipient.is_empty()
        || key.is_empty()
        || !body["data"].is_object()
    {
        (
            "invalid_input",
            None,
            refusal(StatusCode::BAD_REQUEST, "invalid_input"),
        )
    } else {
        accept(ting, &key, &digest, &body)
    };
    lock(&ting.record).sends.push(json!({
        "at": timestamp(), "key": key, "for": recipient, "type": body["type"],
        "delivery": body["delivery"], "outcome": outcome, "ting_id": id,
        "status": response.status().as_u16(), "body": body, "body_sha256": digest,
        "proof": proof,
    }));
    (response, mode)
}

/// Accepts a send once per key. The same key with another body is a conflict.
fn accept(
    ting: &Ting,
    key: &str,
    digest: &str,
    body: &Value,
) -> (&'static str, Option<String>, Response) {
    let mut record = lock(&ting.record);
    let serial = record.accepted.len() + 1;
    let known = record.accepted.contains_key(key);
    let accepted = record
        .accepted
        .entry(key.to_owned())
        .or_insert_with(|| Accepted {
            id: format!("msg_stand_in_{serial}"),
            created_at: timestamp(),
            digest: digest.to_owned(),
            body: body.clone(),
        })
        .clone();
    drop(record);
    if accepted.digest != digest {
        return (
            "idempotency_conflict",
            Some(accepted.id),
            refusal(StatusCode::CONFLICT, "idempotency_conflict"),
        );
    }
    let mut answer = json!({"id": accepted.id, "key": key, "status": "accepted",
        "silent": false, "created_at": accepted.created_at});
    if body["delivery"] == "required" {
        answer["delivery"] = json!("required");
    }
    (
        if known { "repeated" } else { "accepted" },
        Some(accepted.id),
        (StatusCode::ACCEPTED, Json(answer)).into_response(),
    )
}

async fn subscribe(State(ting): State<Ting>, headers: HeaderMap, raw: Bytes) -> Response {
    let body: Value = serde_json::from_slice(&raw).unwrap_or_default();
    let recipient = body["for"].as_str().unwrap_or_default().to_owned();
    let proof = ting.proof(&headers);
    let mode = ting.door.next(Some(&recipient));
    let speaks_for = proof
        .as_ref()
        .and_then(|proof| proof["subject_token"].as_str())
        .and_then(subject);
    let serial = proof
        .as_ref()
        .and_then(|proof| proof["serial"].as_str())
        .unwrap_or_default()
        .to_owned();
    let allowed = Ting::proof_allows(
        proof.as_ref(),
        "user_verification",
        "subscriptions.register",
    );
    let (outcome, response) = if mode.kind == ModeKind::Failing {
        ("failed_on_purpose", mode.failure())
    } else if !allowed || !lock(&ting.record).used_user_proofs.insert(serial.clone()) {
        (
            "invalid_proof",
            refusal(StatusCode::UNAUTHORIZED, "invalid_proof"),
        )
    } else if speaks_for.as_ref() != Some(&recipient) || body["app_id"] != accounts::APP_ID {
        (
            "permission_denied",
            refusal(StatusCode::FORBIDDEN, "permission_denied"),
        )
    } else {
        let answer = json!({"id": format!("sub_stand_in_{serial}"), "app_id": body["app_id"],
            "for": recipient, "active": true, "required_delivery": false});
        (
            "subscribed",
            (StatusCode::CREATED, Json(answer)).into_response(),
        )
    };
    lock(&ting.record).subscriptions.push(json!({
        "at": timestamp(), "for": recipient, "speaks_for": speaks_for, "outcome": outcome,
        "status": response.status().as_u16(),
    }));
    mode.wait().await;
    response
}

async fn receipt(State(ting): State<Ting>, headers: HeaderMap, raw: Bytes) -> Response {
    let body: Value = serde_json::from_slice(&raw).unwrap_or_default();
    let proof = ting.proof(&headers);
    let sent = lock(&ting.record)
        .accepted
        .values()
        .find(|accepted| body["id"] == accepted.id)
        .map(|accepted| accepted.body.clone());
    let recipient = sent.as_ref().and_then(|sent| sent["for"].as_str());
    let mode = ting.door.next(recipient);
    let response = if mode.kind == ModeKind::Failing {
        mode.failure()
    } else if !Ting::proof_allows(proof.as_ref(), "app_verification", "tings.read") {
        refusal(StatusCode::UNAUTHORIZED, "invalid_proof")
    } else if let Some(sent) = &sent {
        let mut detail = json!({"id": body["id"], "type": sent["type"], "for": sent["for"],
            "read": true, "silent": false, "deliveries_next_cursor": null,
            "deliveries": [{"webhook_id": "wh_stand_in", "delivery_acked": true, "read_acked": true}]});
        if sent["delivery"] == "required" {
            detail["delivery"] = json!("required");
        }
        Json(detail).into_response()
    } else {
        refusal(StatusCode::NOT_FOUND, "not_found")
    };
    lock(&ting.record).receipts.push(json!({
        "at": timestamp(), "ting_id": body["id"], "status": response.status().as_u16(),
    }));
    mode.wait().await;
    response
}

// ---------------------------------------------------------------------------
// Control
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Control {
    accounts: StubAccounts,
    accounts_door: Door,
    ting: Ting,
    /// Access tokens given out, by account.
    given_out: Arc<Mutex<HashMap<String, Vec<String>>>>,
    serial: Arc<Mutex<u64>>,
}

fn control_router(control: Control) -> Router {
    let accounts = Router::new()
        .route("/add", post(add))
        .route("/token", post(token))
        .route("/end-token", post(end_token))
        .route("/delete", post(delete))
        .route("/rename", post(rename))
        .route("/custodian", post(custodian))
        .route("/webhook", post(webhook))
        .route("/raw-webhook", post(raw_webhook))
        .route("/proofs", post(proofs))
        .route("/calls", get(calls))
        .route("/mode", post(accounts_mode));
    Router::new()
        .route("/_control/health", get(health))
        .nest("/_control/accounts", accounts)
        .route("/_control/ting/mode", post(ting_mode))
        .route("/_control/ting/received", get(received))
        .route("/_control/reset", post(reset))
        .with_state(control)
}

/// A control call that cannot be done: 400 with the reason.
struct Unusable(String);

impl IntoResponse for Unusable {
    fn into_response(self) -> Response {
        (StatusCode::BAD_REQUEST, Json(json!({"error": self.0}))).into_response()
    }
}

type Answer = Result<Json<Value>, Unusable>;

fn done() -> Json<Value> {
    Json(json!({"ok": true}))
}

fn text<'a>(body: &'a Value, field: &str) -> Result<&'a str, Unusable> {
    body[field]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Unusable(format!("`{field}` must be a text")))
}

impl Control {
    fn account(&self, uuid: &str) -> Result<accounts::StubAccount, Unusable> {
        self.accounts
            .account(uuid)
            .ok_or_else(|| Unusable(format!("no account {uuid}: add it first")))
    }

    /// `(uuid, id)` of the custodian a body names, if it names one.
    fn custodian(&self, body: &Value) -> Result<Option<(String, String)>, Unusable> {
        let Some(uuid) = body["custodian"].as_str() else {
            return Ok(None);
        };
        Ok(Some((uuid.to_owned(), self.account(uuid)?.id)))
    }

    fn next_serial(&self) -> u64 {
        let mut serial = lock(&self.serial);
        *serial += 1;
        *serial
    }
}

async fn health(State(control): State<Control>) -> Json<Value> {
    Json(json!({
        "ok": true, "accounts": control.accounts.url, "issuer": accounts::ISSUER,
        "ting": format!("http://{}/", control.ting.door.address),
    }))
}

async fn add(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    let (uuid, id) = (text(&body, "uuid")?, text(&body, "id")?);
    match text(&body, "kind")? {
        "carbon" => control.accounts.add_carbon(uuid, id),
        "silicon" => {
            let custodian = control.custodian(&body)?;
            let custodian = custodian
                .as_ref()
                .map(|(uuid, id)| (uuid.as_str(), id.as_str()));
            control.accounts.add_silicon(uuid, id, custodian);
        }
        other => {
            return Err(Unusable(format!(
                "`kind` is carbon or silicon, not {other}"
            )));
        }
    }
    Ok(done())
}

/// A token for an account, each one different. `claims` replaces single claims
/// (null removes one), to make tokens Hook has to refuse.
async fn token(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    let uuid = text(&body, "uuid")?;
    let account = control.account(uuid)?;
    let (now, serial) = (accounts::now(), control.next_serial());
    let mut claims = json!({
        "iss": accounts::ISSUER, "sub": uuid, "aud": accounts::APP_ID, "exp": now + 1_800,
        "iat": now, "nbf": now, "jti": format!("stand-in-{serial}"), "kind": account.kind,
        "id": account.id, "mid": format!("{}:{uuid}", accounts::APP_ID),
        "fid": format!("family-{serial}"), "scope": "profile",
    });
    for (name, value) in body["claims"].as_object().into_iter().flatten() {
        claims[name] = value.clone();
    }
    let other_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let token = match body["signed_by"].as_str() {
        None => control.accounts.sign(&claims),
        Some("unknown_key") => accounts::sign_with(&other_key, "unknown-key", &claims),
        Some("wrong_key") => accounts::sign_with(&other_key, accounts::KEY_ID, &claims),
        Some(other) => return Err(Unusable(format!("unknown `signed_by`: {other}"))),
    };
    lock(&control.given_out)
        .entry(uuid.to_owned())
        .or_default()
        .push(token.clone());
    Ok(Json(json!({"access_token": token})))
}

async fn end_token(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    let ended = if let Some(token) = body["token"].as_str() {
        vec![token.to_owned()]
    } else {
        lock(&control.given_out)
            .remove(text(&body, "uuid")?)
            .unwrap_or_default()
    };
    for token in &ended {
        control.accounts.deactivate(token);
    }
    Ok(Json(json!({"ok": true, "ended": ended.len()})))
}

async fn delete(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    let uuid = text(&body, "uuid")?;
    control.account(uuid)?;
    control.accounts.delete(uuid);
    Ok(done())
}

async fn rename(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    let uuid = text(&body, "uuid")?;
    control.account(uuid)?;
    control.accounts.rename(uuid, text(&body, "id")?);
    Ok(done())
}

async fn custodian(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    let uuid = text(&body, "uuid")?;
    control.account(uuid)?;
    let custodian = control.custodian(&body)?;
    let custodian = custodian
        .as_ref()
        .map(|(uuid, id)| (uuid.as_str(), id.as_str()));
    control.accounts.set_custodian(uuid, custodian);
    Ok(done())
}

/// Signs `raw` as Silicon Accounts does, or with another secret or an old time.
fn signed(body: &Value, raw: &str) -> Value {
    let secret = body["secret"].as_str().unwrap_or(accounts::WEBHOOK_SECRET);
    let at = accounts::now() - body["age_seconds"].as_i64().unwrap_or_default();
    let signature = silicon_accounts_client::sign_webhook(secret, at, raw.as_bytes());
    json!({"body": raw, "headers": {
        "Content-Type": "application/json", "X-Accounts-Timestamp": at.to_string(),
        "X-Accounts-Signature": signature,
    }})
}

async fn webhook(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    let event_id = body["event_id"].as_str().map_or_else(
        || format!("evt_stand_in_{}_{}", accounts::now(), control.next_serial()),
        ToOwned::to_owned,
    );
    let event = json!({
        "event_id": event_id, "type": text(&body, "type")?, "occurred_at": timestamp(),
        "app_id": accounts::APP_ID, "data": body["data"],
    });
    let mut answer = signed(&body, &event.to_string());
    answer["event_id"] = json!(event_id);
    Ok(Json(answer))
}

async fn raw_webhook(Json(body): Json<Value>) -> Answer {
    let raw = body["body"]
        .as_str()
        .ok_or_else(|| Unusable("`body` must be a text".to_owned()))?;
    Ok(Json(signed(&body, raw)))
}

async fn proofs(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    control
        .accounts
        .refuse_proofs(body["refuse"].as_bool().unwrap_or(true));
    Ok(done())
}

async fn calls(State(control): State<Control>) -> Json<Value> {
    Json(json!({
        "introspections": control.accounts.introspections(),
        "lookups": control.accounts.lookups(),
        "proofs": control.accounts.proofs().len(),
        "refused_proofs": control.accounts.refused_proofs(),
    }))
}

async fn change_mode(door: &Door, mode: Mode) -> Result<(), Unusable> {
    if door.set(mode).await {
        return Ok(());
    }
    Err(Unusable(format!(
        "{} did not open or close within five seconds",
        door.address
    )))
}

async fn accounts_mode(State(control): State<Control>, Json(mode): Json<Mode>) -> Answer {
    // Close the sign-out streams too, so graceful shutdown can finish.
    control.accounts.set_down(mode.kind == ModeKind::Down);
    change_mode(&control.accounts_door, mode).await?;
    Ok(done())
}

async fn ting_mode(State(control): State<Control>, Json(mode): Json<Mode>) -> Answer {
    change_mode(&control.ting.door, mode).await?;
    Ok(done())
}

#[derive(Deserialize)]
struct ReceivedFilter {
    #[serde(rename = "for")]
    recipient: Option<String>,
    key: Option<String>,
}

/// What Ting received. `by_key` counts per key how often a send arrived, how
/// often Ting accepted it, and how many different bodies it had.
async fn received(
    State(control): State<Control>,
    Query(filter): Query<ReceivedFilter>,
) -> Json<Value> {
    let record = lock(&control.ting.record);
    let wanted = |entry: &&Value| {
        filter
            .recipient
            .as_ref()
            .is_none_or(|recipient| entry["for"] == **recipient)
            && filter.key.as_ref().is_none_or(|key| entry["key"] == **key)
    };
    let sends: Vec<&Value> = record.sends.iter().filter(wanted).collect();
    let mut by_key: BTreeMap<&str, (usize, usize, HashSet<&str>)> = BTreeMap::new();
    for send in &sends {
        let entry = by_key
            .entry(send["key"].as_str().unwrap_or_default())
            .or_default();
        entry.0 += 1;
        entry.1 += usize::from(send["status"] == 202);
        entry
            .2
            .insert(send["body_sha256"].as_str().unwrap_or_default());
    }
    let by_key: serde_json::Map<String, Value> = by_key
        .into_iter()
        .map(|(key, (received, accepted, bodies))| {
            let counts =
                json!({"received": received, "accepted": accepted, "bodies": bodies.len()});
            (key.to_owned(), counts)
        })
        .collect();
    let subscriptions: Vec<&Value> = record.subscriptions.iter().filter(wanted).collect();
    Json(json!({
        "sends": sends, "by_key": by_key, "subscriptions": subscriptions,
        "receipts": record.receipts,
    }))
}

async fn reset(State(control): State<Control>) -> Answer {
    control.accounts.forget_accounts();
    control.accounts.refuse_proofs(false);
    lock(&control.given_out).clear();
    *lock(&control.ting.record) = TingRecord::default();
    change_mode(&control.accounts_door, Mode::default()).await?;
    change_mode(&control.ting.door, Mode::default()).await?;
    Ok(done())
}
