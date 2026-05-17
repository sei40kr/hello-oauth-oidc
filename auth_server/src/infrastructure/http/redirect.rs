//! Helpers that build 302 redirects back to the client's
//! `redirect_uri` — both the success case (`code`, `state`) and the
//! OAuth-style error case (`error`, `error_description`, `state`).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::domain::client::RedirectUri;
use crate::infrastructure::http::oauth_error::AuthorizeErrorCode;

/// Append `query` to `base`, inserting `?` or `&` as appropriate.
fn append_query(base: &str, query: &str) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut out = String::with_capacity(base.len() + 1 + query.len());
    out.push_str(base);
    out.push(sep);
    out.push_str(query);
    out
}

fn encode_pairs(pairs: &[(&str, &str)]) -> String {
    serde_urlencoded::to_string(pairs).unwrap_or_default()
}

/// Build the success redirect (RFC 6749 §4.1.2): `code` plus the
/// caller-supplied `state` echoed verbatim.
#[must_use]
pub fn success_response(redirect_uri: &RedirectUri, code: &str, state: Option<&str>) -> Response {
    let mut pairs = Vec::with_capacity(2);
    pairs.push(("code", code));
    if let Some(s) = state {
        pairs.push(("state", s));
    }
    let target = append_query(redirect_uri.as_str(), &encode_pairs(&pairs));
    (StatusCode::FOUND, [(axum::http::header::LOCATION, target)]).into_response()
}

/// Build the OAuth-style error redirect (RFC 6749 §4.1.2.1).
#[must_use]
pub fn error_response(
    redirect_uri: &RedirectUri,
    code: AuthorizeErrorCode,
    description: &str,
    state: Option<&str>,
) -> Response {
    let code_str = code.as_wire();
    let mut pairs = Vec::with_capacity(3);
    pairs.push(("error", code_str));
    pairs.push(("error_description", description));
    if let Some(s) = state {
        pairs.push(("state", s));
    }
    let target = append_query(redirect_uri.as_str(), &encode_pairs(&pairs));
    (StatusCode::FOUND, [(axum::http::header::LOCATION, target)]).into_response()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::domain::client::RedirectUri;

    #[test]
    fn append_query_picks_correct_separator() {
        assert_eq!(append_query("https://a/cb", "x=1"), "https://a/cb?x=1");
        assert_eq!(
            append_query("https://a/cb?y=2", "x=1"),
            "https://a/cb?y=2&x=1",
        );
    }

    #[test]
    fn success_redirect_includes_code_and_state() {
        let uri = RedirectUri::new("https://app.example/cb").expect("valid");
        let resp = success_response(&uri, "abc", Some("xyz"));
        let loc = resp.headers().get(axum::http::header::LOCATION).unwrap();
        assert_eq!(loc, "https://app.example/cb?code=abc&state=xyz");
    }

    #[test]
    fn error_redirect_includes_state_and_url_encodes_description() {
        let uri = RedirectUri::new("https://app.example/cb").expect("valid");
        let resp = error_response(
            &uri,
            AuthorizeErrorCode::InvalidScope,
            "scope outside allow list",
            Some("xyz"),
        );
        let loc = resp
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(loc.starts_with("https://app.example/cb?"));
        assert!(loc.contains("error=invalid_scope"));
        assert!(loc.contains("error_description=scope+outside+allow+list"));
        assert!(loc.contains("state=xyz"));
    }
}
