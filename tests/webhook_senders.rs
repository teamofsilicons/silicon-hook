//! Who sent a webhook when Hook stands behind load balancers, and who is counted
//! and blocked for wrong signatures.
mod support;

use std::net::IpAddr;

use anyhow::{Context as _, Result};
use axum::body::Body;
use http::{Method, Request, StatusCode};
use serde_json::json;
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
