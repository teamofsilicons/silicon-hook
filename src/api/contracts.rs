//! The API versions served by this build.
use std::sync::LazyLock;

use crate::error::AppError;
use axum::Json;
use http::HeaderMap;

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

pub(super) fn negotiate(
    headers: &HeaderMap,
) -> Result<(HeaderMap, Json<serde_json::Value>), AppError> {
    let available = super::version::SUPPORTED_API_VERSIONS;
    let selected = super::version::negotiate(super::version::advertised_versions(headers)?)?;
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

pub(super) async fn catalog() -> (HeaderMap, Json<serde_json::Value>) {
    let contracts = ["v3", "v2", "v1"].map(|major| serde_json::json!({
        "api_version": major,
        "status": if super::version::SUPPORTED_API_VERSIONS.contains(&major) { "active" } else { "sunset" },
        "deprecated_at": null, "sunset_at": null, "delivery_transport": "ting",
    }));
    (
        super::handlers::secret_response_headers(),
        Json(serde_json::json!({
            "service":"silicon-hook", "contracts":contracts,
            "policy":{"breaking_changes":"new_major","sunset_after_idle_days":null,"sunset_requires_deprecation":true},
            "compatibility_matrix":crate::endpoints::CONTRACTS_GUIDE
        })),
    )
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
