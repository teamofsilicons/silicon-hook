//! Delivery through Ting in the Silicon Accounts era: with `SILICON_TING_BACKEND_URL`
//! set, every accepted event is queued for its Silicon (and observing
//! Carbons) and sent with a Silicon Accounts proof; without it nothing is
//! queued and the API says delivery is off.

mod support;

use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, Result};
use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use silicon_hook::{
    delivery::{
        adapter::{TING_APP_ID, TingAdapter},
        publisher::{self, Publisher},
    },
    health::{LoginRule, Readiness},
    infrastructure::{postgres::RuntimeDatabaseRole, ting::TingClient},
};
use support::api::{TestApi, event};
use tokio::{sync::watch, task::JoinHandle, time::Instant};

type Calls = Arc<Mutex<Vec<(String, String, Value)>>>;

/// A stub Ting that accepts every send and records what it received.
struct StubTing {
    url: String,
    calls: Calls,
    /// While true, a send is taken and recorded, and its answer waits.
    mute: Arc<AtomicBool>,
}

impl StubTing {
    async fn start() -> Result<Self> {
        let calls = Calls::default();
        let mute = Arc::new(AtomicBool::new(false));
        let muted = Arc::clone(&mute);
        let take = move |state: State<Calls>, headers: HeaderMap, body: Json<Value>| {
            let muted = Arc::clone(&muted);
            async move {
                let answer = send(&state, &headers, &body);
                while muted.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                answer
            }
        };
        let muted = Arc::clone(&mute);
        let app = Router::new()
            .route("/v1/tings", post(take))
            .route(
                "/v1/tings/batch",
                post(move |state, headers, body| async move {
                    let answer = batch(&state, &headers, body);
                    while muted.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    answer
                }),
            )
            .route("/v1/subscriptions", post(subscribe))
            .route("/v1/sent/query", post(query))
            .with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/", listener.local_addr()?);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self { url, calls, mute })
    }

    fn calls(&self, path: &str) -> Vec<(String, Value)> {
        self.calls.lock().map_or_else(
            |_| Vec::new(),
            |calls| {
                calls
                    .iter()
                    .filter(|(called, _, _)| called == path)
                    .map(|(_, authorization, body)| (authorization.clone(), body.clone()))
                    .collect()
            },
        )
    }
}

fn batch(state: &State<Calls>, headers: &HeaderMap, Json(batch): Json<Value>) -> Json<Value> {
    record(&state.0, "batch", headers, &batch);
    let mut results = Vec::new();
    for body in batch["tings"].as_array().into_iter().flatten() {
        let (_, Json(accepted)) = send(state, headers, &Json(body.clone()));
        results.push(
            if body["data"]["data"]["metadata"]["delivery_sequence"] == 3
                && batch["tings"]
                    .as_array()
                    .is_some_and(|items| items.len() == 6)
            {
                json!({"status":403, "error":{"code":"permission_denied"}})
            } else {
                json!({"status":202, "ting":accepted})
            },
        );
    }
    Json(json!({"results":results}))
}

#[tokio::test]
async fn a_failed_enqueue_rolls_back_the_event_and_its_number() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    let endpoint = open_hook(&api, &cos).await?;
    sqlx::query("ALTER TABLE hook_private.ting_outbox ADD CONSTRAINT unavailable CHECK (false)")
        .execute(api.owner.pool())
        .await?;
    assert!(
        api.deliver(&endpoint, &[], b"{}")
            .await?
            .0
            .is_server_error()
    );
    sqlx::query("ALTER TABLE hook_private.ting_outbox DROP CONSTRAINT unavailable")
        .execute(api.owner.pool())
        .await?;
    assert_eq!(api.deliver(&endpoint, &[], b"{}").await?.0, StatusCode::OK);
    let numbers: Vec<i64> = sqlx::query_scalar("SELECT delivery_sequence FROM hook.events")
        .fetch_all(api.owner.pool())
        .await?;
    assert_eq!(numbers, vec![1]);
    assert_eq!(queued(&api).await?.len(), 1);
    Ok(())
}

/// A webhook is routed, then its hook changes before the webhook is saved. It
/// gets the answer of the hook as it is now, not "no such hook".
#[tokio::test]
async fn a_hook_that_changes_before_saving_is_routed_again() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    let endpoint = open_hook(&api, &cos).await?;

    let new_secret =
        "UPDATE hook.hooks SET secret_nonce = decode('0102030405060708090a0b0c', 'hex'),
        encrypted_signing_secret = decode(repeat('ab', 48), 'hex'), encryption_key_id = '1'";
    let (status, body) = deliver_during(&api, &endpoint, &[new_secret]).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(queued(&api).await?.len(), 1, "saved once");

    let retired = "INSERT INTO hook_private.retired_endpoint_keys (silicon_id, silicon_uuid, endpoint_key, hook_id, retired_at)
        SELECT silicon_id, silicon_uuid, endpoint_key, id, now() FROM hook.hooks";
    let new_address = "UPDATE hook.hooks SET endpoint_key = 'ZZZZ9999'";
    let (status, body) = deliver_during(&api, &endpoint, &[retired, new_address]).await?;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(
        queued(&api).await?.len(),
        1,
        "the retired address saved nothing"
    );
    Ok(())
}

/// Delivers a webhook that is routed before `changes` and saved after them.
async fn deliver_during(
    api: &TestApi,
    endpoint: &str,
    changes: &[&'static str],
) -> Result<(StatusCode, Value)> {
    let mut transaction = api.owner.pool().begin().await?;
    for change in changes {
        sqlx::query(*change).execute(&mut *transaction).await?;
    }
    let commit = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(api.owner.pool())
            .await?
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            anyhow::Ok(())
        })
        .await
        .context("the webhook waits for the hook")??;
        transaction.commit().await?;
        anyhow::Ok(())
    };
    let (answer, committed) = tokio::join!(api.deliver(endpoint, &[], b"{}"), commit);
    committed?;
    answer
}

#[tokio::test]
async fn commit_wakes_the_publisher_and_only_a_refused_entry_waits() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    deliver_many(&api, &cos, 6).await?;
    let (_stop, stopping) = watch::channel(None);
    let running = run_copy(&api, &ting, &api_readiness(&api), stopping)?;
    tokio::time::timeout(Duration::from_secs(3), async {
        while ting.calls("send").len() < 6 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert_eq!(ting.calls("batch").len(), 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    deliver_many(&api, &cos, 1).await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while ting.calls("send").len() < 7 || queued(&api).await?.len() != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        anyhow::Ok(())
    })
    .await??;
    running.abort();
    let sequences: Vec<_> = ting
        .calls("send")
        .iter()
        .map(|(_, b)| b["data"]["data"]["metadata"]["delivery_sequence"].clone())
        .collect();
    assert_eq!(json!(sequences), json!([1, 2, 3, 4, 5, 6, 7]));
    let refused: Vec<i64> = sqlx::query_scalar("SELECT delivery_sequence FROM hook.events e JOIN hook_private.ting_outbox o ON e.id=o.event_id WHERE last_error_code='consent_required'")
        .fetch_all(api.owner.pool()).await?;
    assert_eq!(refused, vec![3]);
    Ok(())
}

/// Records a call and returns its number among calls to the same path.
fn record(calls: &Calls, path: &str, headers: &HeaderMap, body: &Value) -> usize {
    let authorization = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    calls.lock().map_or(0, |mut calls| {
        calls.push((path.to_owned(), authorization, body.clone()));
        calls.iter().filter(|(called, _, _)| called == path).count()
    })
}

fn send(
    State(calls): &State<Calls>,
    headers: &HeaderMap,
    Json(body): &Json<Value>,
) -> (StatusCode, Json<Value>) {
    let serial = record(calls, "send", headers, body);
    let mut accepted = json!({"id": format!("msg_{serial}"), "key": body["key"], "status": "accepted",
        "silent": false, "created_at": "2026-10-10T00:00:00Z"});
    if body["delivery"] == "required" {
        accepted["delivery"] = json!("required");
    }
    (StatusCode::ACCEPTED, Json(accepted))
}

async fn subscribe(
    State(calls): State<Calls>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    record(&calls, "subscribe", &headers, &body);
    (
        StatusCode::CREATED,
        Json(
            json!({"id": "sub_1", "app_id": body["app_id"], "for": body["for"],
        "active": true, "required_delivery": false}),
        ),
    )
}

async fn query(
    State(calls): State<Calls>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    record(&calls, "query", &headers, &body);
    let sent = calls.lock().ok().and_then(|calls| {
        calls
            .iter()
            .filter(|(path, _, _)| path == "send")
            .enumerate()
            .find(|(index, _)| body["id"] == format!("msg_{}", index + 1))
            .map(|(_, (_, _, sent))| sent.clone())
    });
    let sent = sent.unwrap_or_default();
    let mut detail = json!({"id": body["id"], "type": "hook.webhookReceived", "for": sent["for"],
        "read": true, "silent": false,
        "deliveries": [{"webhook_id": "wh_1", "delivery_acked": true, "read_acked": true}]});
    if sent["delivery"] == "required" {
        detail["delivery"] = json!("required");
    }
    Json(detail)
}

fn setup(api: &TestApi) -> (String, String, String) {
    let stub = &api.accounts;
    stub.add_carbon("CAlice1", "c:alice");
    stub.add_carbon("CBob2", "c:bob");
    stub.add_carbon("CDave4", "c:dave");
    stub.add_silicon("SCos1", "si:cos", Some(("CAlice1", "c:alice")));
    (
        stub.token("SCos1", "silicon", "si:cos"),
        stub.token("CAlice1", "carbon", "c:alice"),
        stub.token("CBob2", "carbon", "c:bob"),
    )
}

async fn open_hook(api: &TestApi, cos: &str) -> Result<String> {
    let body = json!({"name": "Open", "signature": {"required": false}});
    let (status, hook) = api
        .call(
            Method::POST,
            "/api/v3/silicons/si:cos/hooks",
            Some(cos),
            Some(&body),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    Ok(format!(
        "/silicon/si:cos/{}",
        hook["endpoint_key"].as_str().unwrap_or_default()
    ))
}

async fn queued(api: &TestApi) -> Result<Vec<(String, bool)>> {
    Ok(sqlx::query_as(
        "SELECT recipient_id, observer_subscription_id IS NOT NULL FROM hook_private.ting_outbox
         WHERE accepted_at IS NULL ORDER BY recipient_id",
    )
    .fetch_all(api.owner.pool())
    .await?)
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one delivery scenario, step by step")]
async fn accepted_events_reach_the_silicon_and_its_observers_with_accounts_proofs() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, alice, bob) = setup(&api);
    let (_, status) = api
        .call(Method::GET, "/api/v3/delivery", Some(&cos), None)
        .await?;
    assert_eq!(status, json!({"enabled": true, "transport": "ting"}));

    let subscription = "/api/v3/silicons/si:cos/delivery/subscription";
    let (status, observed) = api
        .call(Method::POST, subscription, Some(&alice), None)
        .await?;
    assert_eq!(status, StatusCode::OK, "{observed}");
    assert_eq!(observed["receiving"], true);
    let enrolment = ting.calls("subscribe");
    assert_eq!(enrolment.len(), 1);
    assert!(
        enrolment[0].0.starts_with("Bearer sap_stub_"),
        "{enrolment:?}"
    );
    assert_eq!(enrolment[0].1["for"], json!("CAlice1"));
    assert_eq!(
        api.call(Method::POST, subscription, Some(&bob), None)
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api.call(Method::POST, subscription, Some(&cos), None)
            .await?
            .0,
        StatusCode::FORBIDDEN
    );

    let endpoint = open_hook(&api, &cos).await?;
    assert_eq!(
        api.deliver(&endpoint, &[], b"{\"n\":1}").await?.0,
        StatusCode::OK
    );
    assert_eq!(
        queued(&api).await?,
        vec![("CAlice1".to_owned(), true), ("SCos1".to_owned(), false)]
    );

    let ting_adapter = api
        .application
        .delivery()
        .cloned()
        .context("delivery is on")?;
    let publisher = Publisher::new(api.application.store().clone(), ting_adapter);
    while publisher.publish_one().await? {}
    assert_eq!(queued(&api).await?, vec![]);
    let sends = ting.calls("send");
    assert_eq!(sends.len(), 2);
    for (authorization, body) in &sends {
        assert!(
            authorization.starts_with("Bearer sap_stub_"),
            "{authorization}"
        );
        assert_eq!(body["type"], "hook.webhookReceived");
        assert_eq!(
            body["data"]["data"]["metadata"]["silicon"],
            json!({"uuid": "SCos1", "id": "si:cos"})
        );
    }
    let to_silicon = sends
        .iter()
        .find(|(_, body)| body["for"] == "SCos1")
        .context("send to Cos")?;
    assert_eq!(to_silicon.1["delivery"], "required");
    let to_alice = sends
        .iter()
        .find(|(_, body)| body["for"] == "CAlice1")
        .context("copy for Alice")?;
    assert!(
        to_alice.1.get("delivery").is_none(),
        "observer copies are ordinary notifications"
    );
    let proofs = api.accounts.proofs();
    assert!(
        proofs
            .iter()
            .any(|proof| proof["kind"] == "app_verification"
                && proof["receiving_app"] == "ting"
                && proof["scopes"] == json!(["tings.send"])),
        "{proofs:?}"
    );
    assert!(
        proofs
            .iter()
            .any(|proof| proof["kind"] == "user_verification"
                && proof["subject_token"] == alice.as_str()
                && proof["scopes"] == json!(["subscriptions.register"])),
        "{proofs:?}"
    );

    let event_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM hook.events")
        .fetch_one(api.owner.pool())
        .await?;
    let path = format!("/api/v3/silicons/si:cos/events/{event_id}/publication");
    let (status, publication) = api.call(Method::GET, &path, Some(&cos), None).await?;
    assert_eq!(status, StatusCode::OK, "{publication}");
    assert_eq!(
        (
            publication["state"].clone(),
            publication["recipient"].clone()
        ),
        (json!("accepted_by_ting"), json!("SCos1"))
    );
    assert_eq!(
        publication["recipient_receipt"]["read"], true,
        "{publication}"
    );

    // A custodian that hands the Silicon over stops receiving its events.
    api.accounts
        .set_custodian("SCos1", Some(("CDave4", "c:dave")));
    let moved = event(
        "evt_move",
        "silicon.custodian_changed",
        &json!({"uuid": "SCos1",
        "from": {"uuid": "CAlice1", "id": "c:alice"}, "to": {"uuid": "CDave4", "id": "c:dave"}}),
    );
    assert_eq!(api.webhook(&moved).await?.0, StatusCode::NO_CONTENT);
    assert_eq!(
        api.deliver(&endpoint, &[], b"{\"n\":2}").await?.0,
        StatusCode::OK
    );
    assert_eq!(queued(&api).await?, vec![("SCos1".to_owned(), false)]);
    Ok(())
}

/// One cause (here an unknown Ting app at Silicon Accounts) must not become a
/// proof request per queued send: a refusal pauses proof requests, the sends
/// stay queued, and the publication status says why.
#[tokio::test]
async fn a_refused_proof_pauses_proof_requests_while_sends_stay_queued() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    api.accounts.refuse_proofs(true);
    let endpoint = open_hook(&api, &cos).await?;
    for n in 0..5 {
        let body = format!("{{\"n\":{n}}}");
        assert_eq!(
            api.deliver(&endpoint, &[], body.as_bytes()).await?.0,
            StatusCode::OK
        );
    }
    let adapter = api
        .application
        .delivery()
        .cloned()
        .context("delivery is on")?;
    let publisher = Publisher::new(api.application.store().clone(), adapter);
    while publisher.publish_one().await? {}
    assert_eq!(
        api.accounts.refused_proofs(),
        1,
        "one request, then a pause"
    );
    assert_eq!(ting.calls("send").len(), 0);
    assert_eq!(
        queued(&api).await?.len(),
        5,
        "every send waits for a later attempt"
    );
    let codes: Vec<(Option<String>, i64)> = sqlx::query_as(
        "SELECT last_error_code, attempts FROM hook_private.ting_outbox WHERE accepted_at IS NULL",
    )
    .fetch_all(api.owner.pool())
    .await?;
    assert!(
        codes
            .iter()
            .all(|(code, attempts)| code.as_deref() == Some("proof_unavailable") && *attempts == 1),
        "{codes:?}"
    );
    Ok(())
}

/// A publisher as another copy of Hook has it, with its own proof for Ting.
fn another_copy(api: &TestApi, ting: &StubTing) -> Result<Publisher> {
    let client = TingClient::new(&ting.url, Duration::from_secs(5))
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let accounts = api.application.accounts().clone();
    Ok(Publisher::new(
        api.application.store().clone(),
        TingAdapter::new(client, accounts, TING_APP_ID),
    ))
}

async fn deliver_many(api: &TestApi, cos: &str, count: usize) -> Result<()> {
    let endpoint = open_hook(api, cos).await?;
    for n in 0..count {
        let body = format!("{{\"n\":{n}}}");
        assert_eq!(
            api.deliver(&endpoint, &[], body.as_bytes()).await?.0,
            StatusCode::OK
        );
    }
    Ok(())
}

fn keys(sends: &[(String, Value)]) -> HashSet<String> {
    sends
        .iter()
        .filter_map(|(_, body)| body["key"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn an_uncertain_send_keeps_its_place_until_retry() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    deliver_many(&api, &cos, 2).await?;
    sqlx::query(
        "UPDATE hook_private.ting_outbox SET last_error_code='transport_unavailable',
        next_attempt_at=now()+interval '1 minute' WHERE event_id IN
        (SELECT id FROM hook.events WHERE delivery_sequence=1)",
    )
    .execute(api.owner.pool())
    .await?;
    let publisher = another_copy(&api, &ting)?;
    assert!(!publisher.publish_one().await?);
    assert_eq!(ting.calls("send").len(), 0);
    sqlx::query("UPDATE hook_private.ting_outbox SET next_attempt_at=now()")
        .execute(api.owner.pool())
        .await?;
    assert!(publisher.publish_one().await?);
    let first = &ting.calls("send")[0].1;
    assert_eq!(first["data"]["data"]["metadata"]["delivery_sequence"], 1);
    Ok(())
}

#[tokio::test]
async fn two_copies_send_every_event_exactly_once_with_their_own_proofs() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    deliver_many(&api, &cos, 24).await?;
    let work = |publisher: Publisher| async move {
        let mut sent = 0;
        while publisher.publish_one().await? {
            sent += 1;
        }
        anyhow::Ok(sent)
    };
    let first_copy = another_copy(&api, &ting)?;
    let second_copy = another_copy(&api, &ting)?;
    // A single Silicon has only one active sender at a time. Hand the
    // stream over once before the two copies compete for the rest.
    assert!(first_copy.publish_one().await?);
    assert!(second_copy.publish_one().await?);
    let (first, second) = tokio::join!(work(first_copy), work(second_copy));
    let (first, second) = (first?, second?);
    assert_eq!(first + second + 2, 24);
    let sends = ting.calls("send");
    assert_eq!(sends.len(), 24);
    assert_eq!(keys(&sends).len(), 24, "no event twice");
    for (i, (_, send)) in sends.iter().enumerate() {
        assert_eq!(send["data"]["data"]["metadata"]["delivery_sequence"], i + 1);
    }
    assert_eq!(queued(&api).await?, vec![]);
    let proofs = api.accounts.proofs();
    assert_eq!(proofs.len(), 2, "one proof for each copy: {proofs:?}");
    let used: HashSet<&String> = sends.iter().map(|(proof, _)| proof).collect();
    assert_eq!(used.len(), 2, "and neither ended the other one");
    Ok(())
}

/// A copy dies after Ting took a send and before Hook wrote that down. Another
/// copy sends it again with the same key, by which Ting knows it.
#[tokio::test]
async fn a_send_cut_off_before_its_record_is_repeated_with_the_same_key() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    deliver_many(&api, &cos, 1).await?;

    ting.mute.store(true, Ordering::SeqCst);
    let dying = another_copy(&api, &ting)?;
    let task = tokio::spawn(async move { dying.publish_one().await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while ting.calls("send").is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("Ting received the first send")?;
    task.abort();
    let _aborted = task.await;
    ting.mute.store(false, Ordering::SeqCst);

    let other = another_copy(&api, &ting)?;
    assert!(
        !other.publish_one().await?,
        "nobody else touches it while the lease may still be in use"
    );
    sqlx::query("UPDATE hook_private.ting_outbox SET lease_until = clock_timestamp()")
        .execute(api.owner.pool())
        .await?;
    assert!(other.publish_one().await?);
    let sends = ting.calls("send");
    assert_eq!(sends.len(), 2);
    assert_eq!(sends[0].1, sends[1].1, "the same bytes, so the same key");
    assert_eq!(keys(&sends).len(), 1);
    assert_eq!(queued(&api).await?, vec![]);
    Ok(())
}

/// Runs a copy whose first tick comes at once and whose second one never does.
fn run_copy(
    api: &TestApi,
    ting: &StubTing,
    readiness: &Readiness,
    stopping: watch::Receiver<Option<Instant>>,
) -> Result<JoinHandle<()>> {
    Ok(tokio::spawn(publisher::run(
        another_copy(api, ting)?,
        Duration::from_secs(3_600),
        readiness.clone(),
        stopping,
    )))
}

fn api_readiness(api: &TestApi) -> Readiness {
    Readiness::new(
        api.application.store().clone(),
        RuntimeDatabaseRole::Api,
        LoginRule::Refuse,
    )
}

/// A rush of webhooks does not wait for one tick each.
#[tokio::test]
async fn one_tick_sends_everything_that_is_due() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    deliver_many(&api, &cos, 5).await?;
    let (_stop, stopping) = watch::channel(None);
    let running = run_copy(&api, &ting, &api_readiness(&api), stopping)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !queued(&api).await?.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        anyhow::Ok(())
    })
    .await
    .context("one tick sent everything")??;
    assert_eq!(ting.calls("send").len(), 5);
    running.abort();
    Ok(())
}

/// The copy has to stop while the first of five sends waits for Ting's answer.
/// It ends that one and then sends the other four.
#[tokio::test]
async fn a_stopping_copy_still_sends_what_it_accepted_last() -> Result<()> {
    let ting = StubTing::start().await?;
    let Some(api) = TestApi::start_with_ting(Some(&ting.url)).await? else {
        return Ok(());
    };
    let (cos, _, _) = setup(&api);
    deliver_many(&api, &cos, 5).await?;
    let readiness = api_readiness(&api);
    let (stop, stopping) = watch::channel(None);
    ting.mute.store(true, Ordering::SeqCst);
    let running = run_copy(&api, &ting, &readiness, stopping)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        while ting.calls("send").is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("Ting received the first send")?;
    readiness.stop();
    stop.send(Some(Instant::now() + Duration::from_secs(10)))?;
    assert_eq!(queued(&api).await?.len(), 5, "all wait when the stop comes");
    ting.mute.store(false, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(10), running).await??;
    assert_eq!(queued(&api).await?, vec![]);
    let sends = ting.calls("send");
    assert_eq!(sends.len(), 5);
    assert_eq!(keys(&sends).len(), 5, "no event twice");

    // Too late for another send: it stays for the next copy.
    deliver_many(&api, &cos, 1).await?;
    let (_stop, stopping) = watch::channel(Some(Instant::now()));
    run_copy(&api, &ting, &readiness, stopping)?.await?;
    assert_eq!(queued(&api).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn without_ting_nothing_is_queued_and_the_api_says_delivery_is_off() -> Result<()> {
    let Some(api) = TestApi::start().await? else {
        return Ok(());
    };
    let (cos, alice, _) = setup(&api);
    let (_, status) = api
        .call(Method::GET, "/api/v3/delivery", Some(&cos), None)
        .await?;
    assert_eq!(status["enabled"], false);
    assert!(
        status["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("SILICON_TING_BACKEND_URL"))
    );
    let (_, ready) = api.call(Method::GET, "/readyz", None, None).await?;
    assert_eq!(ready["delivery"]["ting"], "disabled");
    for (path, token) in [
        ("/api/v3/delivery/recipient", &cos),
        ("/api/v3/silicons/si:cos/delivery/subscription", &alice),
    ] {
        let (status, refused) = api.call(Method::POST, path, Some(token), None).await?;
        assert_eq!(
            (status, refused["error"]["code"].clone()),
            (StatusCode::CONFLICT, json!("delivery_disabled")),
            "{path}"
        );
    }

    let endpoint = open_hook(&api, &cos).await?;
    assert_eq!(api.deliver(&endpoint, &[], b"{}").await?.0, StatusCode::OK);
    assert_eq!(queued(&api).await?, vec![]);
    let event_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM hook.events")
        .fetch_one(api.owner.pool())
        .await?;
    let (status, publication) = api
        .call(
            Method::GET,
            &format!("/api/v3/silicons/si:cos/events/{event_id}/publication"),
            Some(&cos),
            None,
        )
        .await?;
    assert_eq!(
        (status, publication["state"].clone()),
        (StatusCode::OK, json!("delivery_disabled"))
    );
    let (status, events) = api
        .call(
            Method::GET,
            "/api/v3/silicons/si:cos/events",
            Some(&cos),
            None,
        )
        .await?;
    assert_eq!(
        (status, events["items"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(1)),
        "events are still kept"
    );
    Ok(())
}
