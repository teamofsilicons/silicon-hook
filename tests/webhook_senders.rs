//! Who sent a webhook when Hook stands behind load balancers, who is counted
//! and blocked for wrong signatures, and that a sender's sign-in stays hidden.
mod support;

use std::net::IpAddr;

use anyhow::{Context as _, Result};
use axum::body::Body;
use hmac::Mac as _;
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use silicon_hook::domain::safety::UNVERIFIED_REQUESTS_PER_BLOCK;
use support::api::{PUBLIC_BASE_URL, TestApi};

const BALANCER: &str = "10.0.3.7";

/// A hook that requires a signature.
struct Signed {
    api: TestApi,
    path: String,
}

impl Signed {
    async fn behind(networks: &[&str]) -> Result<Option<Self>> {
        let Some(api) = TestApi::start_behind(networks).await? else {
            return Ok(None);
        };
        api.accounts.add_silicon("SCos1", "si:cos", None);
        let token = api.accounts.token("SCos1", "silicon", "si:cos");
        let (status, created) = api
            .call(
                Method::POST,
                "/api/v3/silicons/si:cos/hooks",
                Some(&token),
                Some(&json!({"name": "Signed"})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let path = created["endpoint_url"]
            .as_str()
            .and_then(|url| url.strip_prefix(PUBLIC_BASE_URL))
            .map(|path| format!("/{path}"))
            .context("endpoint_url")?;
        Ok(Some(Self { api, path }))
    }

    /// Sends a webhook without a signature; the status Hook answers.
    async fn send(&self, peer: &str, forwarded: Option<&[u8]>) -> Result<StatusCode> {
        let mut request = Request::post(&self.path);
        if let Some(forwarded) = forwarded {
            request = request.header("x-forwarded-for", forwarded);
        }
        let peer: IpAddr = peer.parse()?;
        let (status, _, _) = self
            .api
            .send_from(peer, request.body(Body::from("{}"))?)
            .await?;
        Ok(status)
    }

    /// Every counted address with its strikes and whether it is blocked.
    async fn counted(&self) -> Result<Vec<(String, i32, bool)>> {
        Ok(sqlx::query_as(
            "SELECT host(remote_ip), strikes, blocked_until IS NOT NULL
             FROM hook_private.ip_blocks ORDER BY remote_ip",
        )
        .fetch_all(self.api.owner.pool())
        .await?)
    }
}

#[tokio::test]
async fn the_balancer_is_never_counted_or_blocked() -> Result<()> {
    let Some(hook) = Signed::behind(&["10.0.0.0/16"]).await? else {
        return Ok(());
    };
    for turn in 0..UNVERIFIED_REQUESTS_PER_BLOCK + 5 {
        // Without the header, with a broken one, and with only our own proxies.
        let nobody: [Option<&[u8]>; 3] = [None, Some(b"unknown"), Some(b"10.0.9.9")];
        for forwarded in nobody {
            assert_eq!(
                hook.send(BALANCER, forwarded).await?,
                StatusCode::OK,
                "{turn}"
            );
        }
    }
    assert_eq!(hook.counted().await?, []);

    // Not even a block that is already stored, such as in a copied database.
    sqlx::query(
        "INSERT INTO hook_private.ip_blocks (hook_id, remote_ip, blocked_until, first_seen_at, updated_at)
         SELECT id, $1::inet, now() + INTERVAL '1 day', now(), now() FROM hook.hooks",
    )
    .bind(BALANCER)
    .execute(hook.api.owner.pool())
    .await?;
    assert_eq!(hook.send(BALANCER, None).await?, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn a_blocked_sender_behind_the_balancer_blocks_nobody_else() -> Result<()> {
    let Some(hook) = Signed::behind(&["10.0.0.0/16"]).await? else {
        return Ok(());
    };
    for turn in 0..UNVERIFIED_REQUESTS_PER_BLOCK {
        // It writes another address each time; the balancer adds the real one.
        let forwarded = format!("198.51.100.{turn}, 203.0.113.9");
        let status = hook.send(BALANCER, Some(forwarded.as_bytes())).await?;
        assert_eq!(status, StatusCode::OK, "{turn}");
    }
    assert_eq!(
        hook.send(BALANCER, Some(b"198.51.100.99, 203.0.113.9"))
            .await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        hook.send(BALANCER, Some(b"203.0.113.20")).await?,
        StatusCode::OK,
        "another sender behind the same balancer"
    );
    assert_eq!(
        hook.counted().await?,
        [
            ("203.0.113.9".to_owned(), 0, true),
            ("203.0.113.20".to_owned(), 1, false)
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_forged_header_from_outside_counts_for_its_real_sender() -> Result<()> {
    let Some(hook) = Signed::behind(&["10.0.0.0/16"]).await? else {
        return Ok(());
    };
    for turn in 0..UNVERIFIED_REQUESTS_PER_BLOCK {
        // A stranger who reaches Hook directly blames somebody else, or says it
        // is the balancer.
        let forged = if turn % 2 == 0 {
            b"203.0.113.9".as_slice()
        } else {
            b"10.0.3.7"
        };
        assert_eq!(hook.send("192.0.2.4", Some(forged)).await?, StatusCode::OK);
    }
    assert_eq!(
        hook.send("192.0.2.4", Some(b"203.0.113.9")).await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        hook.send(BALANCER, Some(b"203.0.113.9")).await?,
        StatusCode::OK
    );
    assert_eq!(hook.counted().await?[0], ("192.0.2.4".to_owned(), 0, true));
    Ok(())
}

const SIGN_IN: &str = "Bearer made-up-sign-in";

/// The headers that the API shows for the one request in each part of the history.
async fn shown(api: &TestApi, token: &str) -> Result<Vec<Value>> {
    let mut shown = Vec::new();
    for part in ["events", "blocked-requests"] {
        let path = format!("/api/v3/silicons/si:cos/{part}");
        let (status, page) = api.call(Method::GET, &path, Some(token), None).await?;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().map(Vec::len), Some(1), "{page}");
        assert!(!page.to_string().contains("made-up-sign-in"), "{page}");
        shown.push(page["items"][0]["request"]["headers"].clone());
        if part == "events" {
            let id = page["items"][0]["id"].as_str().context("id")?;
            let path = format!("{path}/{id}");
            let (status, event) = api.call(Method::GET, &path, Some(token), None).await?;
            assert_eq!(status, StatusCode::OK, "{event}");
            assert!(!event.to_string().contains("made-up-sign-in"), "{event}");
            shown.push(event["request"]["headers"].clone());
        }
    }
    Ok(shown)
}

/// The signature check may use the sender's `Authorization` header. After that
/// nobody sees its value: not in the history, not in the database.
#[tokio::test]
async fn a_senders_sign_in_is_checked_but_neither_kept_nor_shown() -> Result<()> {
    let Some(api) = TestApi::start().await? else {
        return Ok(());
    };
    api.accounts.add_silicon("SCos1", "si:cos", None);
    let token = api.accounts.token("SCos1", "silicon", "si:cos");
    let hook = json!({"name": "Signs its sign-in", "signature": {
        "algorithm": "HMAC-SHA256",
        "payload": "concat(request.headers[\"authorization\"], \".\", request.raw_body)",
        "signature": "request.headers[\"x-signature\"]",
        "signature_encoding": "hex",
        "secret": "made-up-secret",
    }});
    let hooks = "/api/v3/silicons/si:cos/hooks";
    let (status, created) = api
        .call(Method::POST, hooks, Some(&token), Some(&hook))
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let key = created["endpoint_key"].as_str().context("endpoint_key")?;
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(b"made-up-secret")?;
    mac.update(format!("{SIGN_IN}.{{}}").as_bytes());
    let right = hex::encode(mac.finalize().into_bytes());
    for signature in [right.as_str(), "00"] {
        let headers = [
            ("authorization", SIGN_IN),
            ("x-provider", "Shop"),
            ("x-signature", signature),
        ];
        let path = format!("/silicon/si:cos/{key}");
        let (status, answer) = api.deliver(&path, &headers, b"{}").await?;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    let hidden = json!(["authorization", "[REDACTED]"]);
    let other = json!(["x-provider", "Shop"]);
    for headers in shown(&api, &token).await? {
        let headers = headers.as_array().context("headers")?;
        assert!(headers.contains(&hidden), "{headers:?}");
        assert!(headers.contains(&other), "{headers:?}");
    }
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT headers::text FROM hook.events
         UNION ALL SELECT headers::text FROM hook.blocked_requests",
    )
    .fetch_all(api.owner.pool())
    .await?;
    assert_eq!(kept.len(), 2);
    assert!(
        kept.iter().all(|row| !row.contains("made-up-sign-in")),
        "{kept:?}"
    );

    // Requests from before this rule still have the value in the database.
    let mut owner = api.owner.pool().acquire().await?;
    for statement in [
        "ALTER TABLE hook.events DISABLE TRIGGER events_are_immutable",
        "ALTER TABLE hook.blocked_requests DISABLE TRIGGER blocked_requests_are_immutable",
    ] {
        sqlx::query(statement).execute(&mut *owner).await?;
    }
    for statement in [
        "UPDATE hook.events SET headers = jsonb_build_array(jsonb_build_array('authorization', $1::text))",
        "UPDATE hook.blocked_requests SET headers = jsonb_build_array(jsonb_build_array('authorization', $1::text))",
    ] {
        let changed = sqlx::query(statement)
            .bind(SIGN_IN)
            .execute(&mut *owner)
            .await?;
        assert_eq!(changed.rows_affected(), 1);
    }
    for headers in shown(&api, &token).await? {
        assert_eq!(headers, json!([hidden]));
    }
    Ok(())
}
