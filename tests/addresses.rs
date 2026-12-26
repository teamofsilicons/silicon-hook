//! Hook's own address and the one it reads from Accounts. Some providers sign the
//! URL they call: Hook checks that against its one address, in every form of path.

mod support;

use anyhow::{Context as _, Result};
use axum::body::Body;
use hmac::{Hmac, KeyInit as _, Mac as _};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use sha2::Sha256;
use support::{
    accounts,
    api::{PUBLIC_BASE_URL, TestApi},
};

const SECRET: &str = "provider-secret-that-is-long-enough";
const BODY: &str = r#"{"action":"opened"}"#;

/// Signs like a provider that covers the URL it calls: `request_url` as
/// called, then the webhook URL as Hook writes it.
fn signature(request_url: &str, hook_url: &str) -> Result<String> {
    use std::fmt::Write as _;
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes())?;
    mac.update(format!("{request_url}\n{hook_url}\n{BODY}").as_bytes());
    let mut hex = String::new();
    for byte in mac.finalize().into_bytes() {
        write!(hex, "{byte:02x}")?;
    }
    Ok(hex)
}

struct UrlSigned {
    api: TestApi,
    token: String,
    key: String,
}

impl UrlSigned {
    async fn start() -> Result<Option<Self>> {
        let Some(api) = TestApi::start().await? else {
            return Ok(None);
        };
        api.accounts.add_silicon("SCos1", "si:cos", None);
        let token = api.accounts.token("SCos1", "silicon", "si:cos");
        let hook = json!({"name": "Signs its URL", "signature": {
            "algorithm": "HMAC-SHA256",
            "payload": "join(separator: \"\\n\", request.url, hook.url, request.raw_body)",
            "signature": "request.headers[\"x-signature\"]",
            "signature_encoding": "hex",
            "secret": SECRET,
        }});
        let (status, created) = api
            .call(
                Method::POST,
                "/api/v3/silicons/si:cos/hooks",
                Some(&token),
                Some(&hook),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let url = created["endpoint_url"].as_str().context("endpoint_url")?;
        let key = url
            .strip_prefix(&format!("{PUBLIC_BASE_URL}silicon/si:cos/"))
            .context("new webhooks use the current address")?
            .to_owned();
        Ok(Some(Self { api, token, key }))
    }

    /// Calls `path` with `host`, signed for `signed_url`; whether it verified.
    async fn verifies(&self, host: &str, path: &str, signature: &str) -> Result<bool> {
        let before = self.verified().await?;
        let request = Request::post(path)
            .header("host", host)
            .header("x-signature", signature)
            .body(Body::from(BODY))?;
        let (status, _, body) = self.api.send(request).await?;
        assert_eq!(status, StatusCode::OK, "{host}{path}: {body}");
        Ok(self.verified().await? > before)
    }

    async fn verified(&self) -> Result<usize> {
        let (_, body) = self
            .api
            .call(
                Method::GET,
                "/api/v3/silicons/si:cos/events?limit=100",
                Some(&self.token),
                None,
            )
            .await?;
        body["items"]
            .as_array()
            .map(Vec::len)
            .context("events have items")
    }
}

fn host(address: &str) -> &str {
    address.trim_start_matches("https://").trim_end_matches('/')
}

#[tokio::test]
async fn every_form_of_a_webhook_url_verifies() -> Result<()> {
    let Some(hook) = UrlSigned::start().await? else {
        return Ok(());
    };
    let key = &hook.key;
    let lower = key.to_ascii_lowercase();
    for prefix in ["", "api/v1/", "api/v2/"] {
        for silicon in ["si:cos", "si%3Acos", "SCos1"] {
            for ending in [key.as_str(), &lower, &format!("{key}/")] {
                let path = format!("/{prefix}silicon/{silicon}/{ending}");
                let called = format!("{}{path}", PUBLIC_BASE_URL.trim_end_matches('/'));
                let segment = silicon.replace("%3A", ":");
                let written = format!("{PUBLIC_BASE_URL}silicon/{segment}/{key}");
                assert!(
                    hook.verifies(host(PUBLIC_BASE_URL), &path, &signature(&called, &written)?)
                        .await?,
                    "{called}"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn the_callers_host_never_enters_a_signature_check() -> Result<()> {
    let Some(hook) = UrlSigned::start().await? else {
        return Ok(());
    };
    let path = format!("/silicon/si:cos/{}", hook.key);
    let at = |address: &str| {
        let url = format!("{}{path}", address.trim_end_matches('/'));
        signature(&url, &url)
    };
    for foreign in ["evil.example", "hook.example.test:8443", "", "a b"] {
        assert!(
            !hook
                .verifies(foreign, &path, &at("https://evil.example/")?)
                .await?,
            "{foreign}"
        );
        assert!(
            hook.verifies(foreign, &path, &at(PUBLIC_BASE_URL)?).await?,
            "{foreign}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_issuer_is_read_from_the_accounts_backend() -> Result<()> {
    let Some(api) = TestApi::start().await? else {
        return Ok(());
    };
    api.accounts.set_down(true);
    let info = "/api/v3/auth/accounts";
    let (status, body) = api.call(Method::GET, info, None, None).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "accounts_unavailable");
    api.accounts.set_down(false);
    let (status, body) = api.call(Method::GET, info, None, None).await?;
    assert_eq!(status, StatusCode::OK, "a failed read is not remembered");
    assert_eq!(body["accounts_url"], accounts::ISSUER);
    assert_eq!(body["accounts_backend_url"], api.accounts.url.as_str());

    // `iss` is that name; a token that names the backend is another issuer's.
    api.accounts.add_silicon("SCos1", "si:cos", None);
    let status_path = "/api/v3/auth/status";
    let token = api.accounts.token("SCos1", "silicon", "si:cos");
    let (status, _) = api
        .call(Method::GET, status_path, Some(&token), None)
        .await?;
    assert_eq!(status, StatusCode::OK);
    let now = accounts::now();
    let claims: Value = json!({"iss": api.accounts.url, "sub": "SCos1", "aud": accounts::APP_ID,
        "exp": now + 600, "iat": now, "nbf": now, "jti": "j-backend", "kind": "silicon",
        "id": "si:cos", "mid": "hook:SCos1", "fid": "f-SCos1", "scope": "profile"});
    let (status, body) = api
        .call(
            Method::GET,
            status_path,
            Some(&api.accounts.sign(&claims)),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    Ok(())
}
