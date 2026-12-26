//! Persistent contract governance.
use std::sync::LazyLock;

use crate::{api::state::ApiState, error::AppError};
use axum::{Extension, Json};
use http::{HeaderMap, HeaderValue};

/// The commit this server was built from. The image of a pod sets it when the
/// server starts; the builds for a machine compile it in.
static COMMIT: LazyLock<String> = LazyLock::new(|| {
    build_commit(
        std::env::var("HOOK_BUILD_COMMIT").ok().as_deref(),
        option_env!("HOOK_BUILD_COMMIT"),
    )
    .to_owned()
});

/// An empty value counts as missing.
fn build_commit<'a>(started_with: Option<&'a str>, compiled_in: Option<&'a str>) -> &'a str {
    [started_with, compiled_in]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|commit| !commit.is_empty())
        .unwrap_or("unknown")
}

#[derive(sqlx::FromRow, serde::Serialize)]
pub(super) struct Contract {
    pub(super) status: String,
    #[serde(with = "time::serde::rfc3339::option")]
    deprecated_at: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    last_requested_at: Option<time::OffsetDateTime>,
    request_count: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    sunset_at: Option<time::OffsetDateTime>,
}

pub(super) async fn status_major(
    state: &ApiState,
    major: &str,
    record: bool,
) -> Result<Contract, AppError> {
    sqlx::query_as("SELECT * FROM hook_private.contract_status($1, $2)")
        .bind(major)
        .bind(record)
        .fetch_optional(state.application.store().pool())
        .await
        .map_err(AppError::internal)?
        .ok_or(AppError::ProviderUnavailable)
}

pub(super) async fn admit_major(state: &ApiState, major: &str) -> Result<HeaderMap, AppError> {
    admission_headers(&status_major(state, major, true).await?)
}

fn admission_headers(contract: &Contract) -> Result<HeaderMap, AppError> {
    if contract.status == "sunset" {
        return Err(AppError::gone("api_version_sunset"));
    }
    let mut headers = HeaderMap::new();
    if let Some(at) = contract.deprecated_at {
        headers.insert(
            "deprecation",
            HeaderValue::from_str(&format!("@{}", at.unix_timestamp()))
                .map_err(AppError::internal)?,
        );
        headers.insert(
            "link",
            HeaderValue::from_str(&format!(
                "<{}>; rel=\"deprecation\"; type=\"text/html\"",
                crate::endpoints::CONTRACTS_GUIDE
            ))
            .map_err(AppError::internal)?,
        );
    }
    Ok(headers)
}

pub(super) async fn negotiate(
    state: &ApiState,
    headers: &HeaderMap,
) -> Result<(HeaderMap, Json<serde_json::Value>), AppError> {
    let mut available = Vec::new();
    for &major in super::version::SUPPORTED_API_VERSIONS {
        if status_major(state, major, false).await?.status != "sunset" {
            available.push(major);
        }
    }
    let advertised = super::version::advertised_versions(headers)?;
    let selected = if available.len() == super::version::SUPPORTED_API_VERSIONS.len() {
        super::version::negotiate(advertised)?
    } else {
        super::version::negotiate_available(advertised, &available)?
    };
    Ok((
        super::version::response_headers(selected),
        Json(serde_json::json!({
            "service": "silicon-hook",
            "selected_api_version": selected,
            "supported_api_versions": available,
            "build": env!("CARGO_PKG_VERSION"),
            "commit": COMMIT.as_str(),
        })),
    ))
}

pub(super) async fn catalog(
    Extension(state): Extension<ApiState>,
) -> Result<(HeaderMap, Json<serde_json::Value>), AppError> {
    let mut contracts = Vec::new();
    // v1 and v2 are listed so clients can see that they ended.
    for major in ["v3", "v2", "v1"] {
        let contract = status_major(&state, major, false).await?;
        contracts.push(serde_json::json!({
            "api_version": major,
            "status": contract.status,
            "deprecated_at": contract.deprecated_at.map(time::OffsetDateTime::unix_timestamp),
            "sunset_at": contract.sunset_at.map(time::OffsetDateTime::unix_timestamp),
            "delivery_transport": "ting",
        }));
    }
    // Public discovery exposes lifecycle policy, never request counters or actor activity.
    Ok((
        super::handlers::secret_response_headers(),
        Json(serde_json::json!({
            "service":"silicon-hook", "contracts":contracts,
            "policy":{"breaking_changes":"new_major","sunset_after_idle_days":7,"sunset_requires_deprecation":true},
            "compatibility_matrix":crate::endpoints::CONTRACTS_GUIDE
        })),
    ))
}

#[cfg(test)]
mod tests {
    use super::build_commit;

    #[test]
    fn the_commit_comes_from_the_start_then_from_the_build() {
        assert_eq!(build_commit(Some("1a2b3c"), Some("4d5e6f")), "1a2b3c");
        assert_eq!(build_commit(None, Some("4d5e6f")), "4d5e6f");
        assert_eq!(build_commit(Some(""), Some("4d5e6f")), "4d5e6f");
        assert_eq!(build_commit(Some("1a2b3c"), None), "1a2b3c");
        for (started_with, compiled_in) in [(None, None), (Some(""), Some(" ")), (None, Some(""))] {
            assert_eq!(build_commit(started_with, compiled_in), "unknown");
        }
    }
}
