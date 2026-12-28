//! CORS for the web client (app/src/lib/web): a browser page on another origin may call the
//! client API only when that origin is listed in CHATAPP_WEB_ORIGINS. Nothing changes when the
//! list is empty (the default): no CORS headers, as before.
//!
//! The API authenticates with a bearer token (or an unidentified-access key, or a zkgroup
//! presentation), never with cookies, so CORS here is not what keeps other sites from acting
//! as a user; it keeps the API from being used by pages the operator did not choose. The
//! WebSocket needs no CORS: browsers send it the token in the `token` query parameter
//! (auth.rs), and a page cannot read the frames of a socket it cannot authenticate.
//! The admin API has its own CORS (admin/mod.rs).

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::state::AppState;

/// Headers the web client sends besides the CORS-safelisted ones.
const ALLOW_HEADERS: &str = "authorization, content-type, unidentified-access-key, group-auth, range";
const ALLOW_METHODS: &str = "GET, POST, PUT, PATCH, DELETE";
/// Headers the client reads from responses besides the safelisted ones.
const EXPOSE_HEADERS: &str = "retry-after, etag, content-range";

/// `https://web.example.org` (scheme, host, optional port; no path): the canonical form, or
/// None. Browsers send origins in this form.
pub fn parse_origin(s: &str) -> Option<String> {
    let u = url::Url::parse(s).ok()?;
    if !matches!(u.scheme(), "https" | "http") || u.host_str().is_none() || !matches!(u.path(), "" | "/") || u.query().is_some() || u.fragment().is_some() {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    Some(u.origin().ascii_serialization())
}

/// The request's Origin when it is one of `allowed`.
fn allowed_origin(headers: &HeaderMap, allowed: &[String]) -> Option<HeaderValue> {
    let origin = headers.get(header::ORIGIN)?;
    let o = origin.to_str().ok()?;
    allowed.iter().any(|a| a == o).then(|| origin.clone())
}

pub async fn cors(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if st.cfg.web_origins.is_empty() || crate::admin::is_admin_path(req.uri().path()) {
        return next.run(req).await;
    }
    let origin = allowed_origin(req.headers(), &st.cfg.web_origins);
    let preflight = req.method() == Method::OPTIONS && req.headers().contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    if preflight {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        let h = resp.headers_mut();
        h.insert(header::VARY, HeaderValue::from_static("origin"));
        if let Some(o) = origin {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
            h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static(ALLOW_METHODS));
            h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static(ALLOW_HEADERS));
            h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
        }
        return resp;
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.append(header::VARY, HeaderValue::from_static("origin"));
    if let Some(o) = origin {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        h.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static(EXPOSE_HEADERS));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_parsed_strictly() {
        assert_eq!(parse_origin("https://web.dialog.pm").as_deref(), Some("https://web.dialog.pm"));
        assert_eq!(parse_origin("https://web.dialog.pm/").as_deref(), Some("https://web.dialog.pm"));
        assert_eq!(parse_origin("http://localhost:1420").as_deref(), Some("http://localhost:1420"));
        assert_eq!(parse_origin("HTTPS://Web.Dialog.PM:443").as_deref(), Some("https://web.dialog.pm"));
        assert_eq!(parse_origin("https://web.dialog.pm/app"), None);
        assert_eq!(parse_origin("https://web.dialog.pm?x=1"), None);
        assert_eq!(parse_origin("https://user@web.dialog.pm"), None);
        assert_eq!(parse_origin("ftp://web.dialog.pm"), None);
        assert_eq!(parse_origin("*"), None);
        assert_eq!(parse_origin("web.dialog.pm"), None);
    }

    #[test]
    fn only_listed_origins_are_allowed() {
        let allowed = vec!["https://web.dialog.pm".to_string()];
        let mut h = HeaderMap::new();
        assert!(allowed_origin(&h, &allowed).is_none());
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(allowed_origin(&h, &allowed).is_none());
        h.insert(header::ORIGIN, HeaderValue::from_static("https://web.dialog.pm.evil.example"));
        assert!(allowed_origin(&h, &allowed).is_none());
        h.insert(header::ORIGIN, HeaderValue::from_static("https://web.dialog.pm"));
        assert_eq!(allowed_origin(&h, &allowed).unwrap(), "https://web.dialog.pm");
    }
}
