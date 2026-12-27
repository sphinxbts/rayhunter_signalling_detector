//! HTTP Basic Auth middleware for the Rayhunter API and web UI.
//!
//! Authentication is enforced only when `config.api_auth` carries a non-empty
//! password (see [`crate::config::ApiAuthConfig::is_enabled`]). When it is unset
//! the middleware is a pass-through, preserving upstream's unauthenticated
//! behavior, so the feature is additive and off by default.
//!
//! Scope: over plaintext LAN HTTP this guards against casual same-network
//! clients reading or changing recordings and config; it is NOT a confidential
//! channel and NOT protection against a network attacker who can observe the
//! wire. The Wi-Fi key (and optionally `bind_address`) remain the primary
//! boundary. Credentials are compared in constant time and never logged.
//!
//! When auth is enabled, state-changing requests also get an `Origin`-based
//! CSRF check so a logged-in browser's cached credentials cannot be driven
//! cross-origin by a malicious LAN page.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::Engine as _;
use subtle::ConstantTimeEq as _;

use crate::server::ServerState;

/// axum middleware that enforces HTTP Basic Auth when a password is configured.
///
/// Fail-safe: if no password is configured the request passes through
/// unchanged. When a password is configured, a request is allowed only if it
/// carries a `Basic` credential whose decoded `user:pass` matches; anything
/// else (missing header, wrong scheme, malformed base64, wrong credentials)
/// gets `401` with a `WWW-Authenticate` challenge.
pub async fn require_auth(
    State(state): State<Arc<ServerState>>,
    req: Request,
    next: Next,
) -> Response {
    let auth = &state.config.api_auth;
    if !auth.is_enabled() {
        return next.run(req).await;
    }

    // CSRF defense: a browser auto-attaches cached Basic credentials to requests
    // for this origin, so a malicious LAN page could drive a state-changing call
    // (delete recordings, rewrite config) using the victim's logged-in session.
    // Reject a cross-origin mutating request (its `Origin` is present and does
    // not match our `Host`). Non-browser clients (CLI tools) send no `Origin`
    // and are unaffected; same-origin requests from our own UI match. Safe
    // methods (GET/HEAD/OPTIONS) are not CSRF-sensitive and pass.
    if is_cross_origin_write(req.method(), req.headers()) {
        return forbidden();
    }

    // is_enabled() guarantees a password; refuse outright if that ever stops
    // holding, so a logic change can never turn into an accept-anything path.
    // Same definition of "configured" as is_enabled(): an empty or
    // whitespace-only password counts as no password.
    let Some(expected_pw) = auth.effective_password() else {
        return unauthorized();
    };

    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if let Some(h) = presented
        && credentials_match(h, &auth.username, expected_pw)
    {
        return next.run(req).await;
    }
    unauthorized()
}

/// True iff this is a state-changing request that is not provably same-origin
/// (a cross-origin write => CSRF). Only a request with NO `Origin` header at all
/// (non-browser clients) is let through without comparison; safe methods are
/// never blocked. Everything else fails closed: an `Origin` that is repeated,
/// not valid UTF-8, not `http://` (this server speaks plain HTTP), or whose
/// authority does not match a single valid `Host` (compared ASCII
/// case-insensitively) is treated as cross-origin.
fn is_cross_origin_write(method: &Method, headers: &HeaderMap) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return false;
    };
    if origins.next().is_some() {
        return true;
    }
    let Some(origin_authority) = origin.to_str().ok().and_then(|o| o.strip_prefix("http://"))
    else {
        return true;
    };
    // An empty authority (`Origin: http://`) never names this server; reject it
    // here rather than relying on `Host` never being empty.
    if origin_authority.is_empty() {
        return true;
    }
    let mut hosts = headers.get_all(header::HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (Some(h), None) => h.to_str().ok(),
        _ => None,
    };
    match host {
        Some(h) => {
            !without_default_port(origin_authority).eq_ignore_ascii_case(without_default_port(h))
        }
        None => true,
    }
}

/// An `http` authority with an explicit default port (`:80`) names the same
/// origin as one without it (`Host: x` vs `Origin: http://x:80`), so drop it
/// before comparing. Only a trailing `:80` after a non-empty host is removed
/// (`[::1]:80` -> `[::1]`); anything else is returned unchanged.
fn without_default_port(authority: &str) -> &str {
    match authority.strip_suffix(":80") {
        Some(host) if !host.is_empty() && (!host.contains(':') || host.ends_with(']')) => host,
        _ => authority,
    }
}

/// The `403` response for a rejected cross-origin (CSRF) write.
fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, "Forbidden: cross-origin request\n").into_response()
}

/// The `401` response that prompts a browser to collect Basic credentials.
fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"Rayhunter\", charset=\"UTF-8\"",
        )],
        "Unauthorized\n",
    )
        .into_response()
}

/// True iff `header_value` is a `Basic` credential whose decoded `user:pass`
/// equals the configured `username`/`password`.
///
/// Parsing is bounds-checked and never panics on malformed input. The content
/// comparison uses `subtle`'s `ct_eq`, which does not short-circuit on the byte
/// values and compares both fields (no `&&`). It is not fully constant-time
/// overall: `ct_eq` returns early on a length mismatch, so the LENGTHS of the
/// presented username/password are still timing-observable -- acceptable here
/// (plaintext LAN HTTP, lengths are not the secret), noted so the guarantee is
/// not overstated.
fn credentials_match(header_value: &str, username: &str, password: &str) -> bool {
    // Bound the token before decoding: caps work (and the decode allocation) on
    // the 256 MiB MDM9607 if a client sends a huge Authorization header. The cap
    // is generous (64 KiB ~= a 48 KiB credential) so a realistic username/
    // password never hits it; it only stops abuse.
    const MAX_B64_LEN: usize = 64 * 1024;
    // RFC 7617: "Basic <token68>"; the scheme is case-insensitive.
    let b64 = match header_value.split_once(' ') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("basic") => rest.trim(),
        _ => return false,
    };
    if b64.len() > MAX_B64_LEN {
        return false;
    }
    let decoded = match base64::engine::general_purpose::STANDARD.decode(b64) {
        Ok(d) => d,
        Err(_) => return false,
    };
    // Credential is "user:pass"; split on the FIRST ':' so a password may
    // itself contain ':'. A credential with no ':' is malformed.
    let sep = match decoded.iter().position(|&b| b == b':') {
        Some(i) => i,
        None => return false,
    };
    let got_user = &decoded[..sep];
    let got_pass = &decoded[sep + 1..];

    let user_ok = got_user.ct_eq(username.as_bytes());
    let pass_ok = got_pass.ct_eq(password.as_bytes());
    (user_ok & pass_ok).unwrap_u8() == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(user: &str, pass: &str) -> String {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        format!("Basic {token}")
    }

    #[test]
    fn correct_credentials_match() {
        assert!(credentials_match(
            &basic("admin", "s3cret"),
            "admin",
            "s3cret"
        ));
    }

    #[test]
    fn wrong_password_or_user_rejected() {
        assert!(!credentials_match(
            &basic("admin", "nope"),
            "admin",
            "s3cret"
        ));
        assert!(!credentials_match(
            &basic("eve", "s3cret"),
            "admin",
            "s3cret"
        ));
    }

    #[test]
    fn scheme_is_case_insensitive() {
        let token = base64::engine::general_purpose::STANDARD.encode("admin:s3cret");
        assert!(credentials_match(
            &format!("basic {token}"),
            "admin",
            "s3cret"
        ));
    }

    #[test]
    fn password_may_contain_colon() {
        assert!(credentials_match(
            &basic("admin", "a:b:c"),
            "admin",
            "a:b:c"
        ));
    }

    #[test]
    fn malformed_inputs_rejected_without_panic() {
        // Wrong scheme, missing token, bad base64, no colon, empty.
        assert!(!credentials_match("Bearer abc", "admin", "s3cret"));
        assert!(!credentials_match("Basic", "admin", "s3cret"));
        assert!(!credentials_match(
            "Basic !!!not base64!!!",
            "admin",
            "s3cret"
        ));
        let nocolon = base64::engine::general_purpose::STANDARD.encode("adminpass");
        assert!(!credentials_match(
            &format!("Basic {nocolon}"),
            "admin",
            "s3cret"
        ));
        assert!(!credentials_match("", "admin", "s3cret"));
    }

    fn hdrs(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn cross_origin_writes_are_rejected_but_safe_and_same_origin_pass() {
        // Safe methods never blocked, even cross-origin.
        assert!(!is_cross_origin_write(
            &Method::GET,
            &hdrs(&[
                ("origin", "http://evil.example"),
                ("host", "192.168.1.1:8080")
            ])
        ));
        // No Origin (non-browser client) -> allowed.
        assert!(!is_cross_origin_write(
            &Method::POST,
            &hdrs(&[("host", "192.168.1.1:8080")])
        ));
        // Same-origin browser POST -> allowed.
        assert!(!is_cross_origin_write(
            &Method::POST,
            &hdrs(&[
                ("origin", "http://192.168.1.1:8080"),
                ("host", "192.168.1.1:8080")
            ])
        ));
        // Cross-origin POST -> blocked.
        assert!(is_cross_origin_write(
            &Method::POST,
            &hdrs(&[
                ("origin", "http://evil.example"),
                ("host", "192.168.1.1:8080")
            ])
        ));
        // "null" / schemeless Origin -> treated as cross-origin.
        assert!(is_cross_origin_write(
            &Method::POST,
            &hdrs(&[("origin", "null"), ("host", "192.168.1.1:8080")])
        ));
        // Host names compare case-insensitively.
        assert!(!is_cross_origin_write(
            &Method::POST,
            &hdrs(&[
                ("origin", "http://Rayhunter.LAN:8080"),
                ("host", "rayhunter.lan:8080")
            ])
        ));
    }

    #[test]
    fn default_port_is_the_same_origin() {
        for (origin, host) in [
            ("http://192.168.1.1:80", "192.168.1.1"),
            ("http://192.168.1.1", "192.168.1.1:80"),
            ("http://[::1]:80", "[::1]"),
        ] {
            assert!(
                !is_cross_origin_write(&Method::POST, &hdrs(&[("origin", origin), ("host", host)])),
                "{origin} vs {host}"
            );
        }
        // A different port is still a different origin, and ":80" is not
        // stripped from a longer port.
        for (origin, host) in [
            ("http://192.168.1.1:8080", "192.168.1.1"),
            ("http://192.168.1.1:8080", "192.168.1.1:80"),
            ("http://192.168.1.1:180", "192.168.1.1:1"),
        ] {
            assert!(
                is_cross_origin_write(&Method::POST, &hdrs(&[("origin", origin), ("host", host)])),
                "{origin} vs {host}"
            );
        }
        assert_eq!(without_default_port(":80"), ":80");
    }

    #[test]
    fn empty_password_is_no_password() {
        for pw in [None, Some(""), Some("   ")] {
            let auth = crate::config::ApiAuthConfig {
                password: pw.map(str::to_string),
                ..Default::default()
            };
            assert!(!auth.is_enabled(), "{pw:?}");
            assert_eq!(auth.effective_password(), None, "{pw:?}");
        }
        let auth = crate::config::ApiAuthConfig {
            password: Some("s3cret".to_string()),
            ..Default::default()
        };
        assert!(auth.is_enabled());
        assert_eq!(auth.effective_password(), Some("s3cret"));
    }

    #[test]
    fn ambiguous_origins_fail_closed() {
        let host = header::HeaderValue::from_static("192.168.1.1:8080");
        // Another scheme on the same authority is a different origin.
        for origin in ["https://192.168.1.1:8080", "file://192.168.1.1:8080"] {
            assert!(
                is_cross_origin_write(
                    &Method::POST,
                    &hdrs(&[("origin", origin), ("host", "192.168.1.1:8080")])
                ),
                "{origin}"
            );
        }
        // A non-UTF-8 Origin is not "absent": reject it.
        let mut h = HeaderMap::new();
        h.insert(
            header::ORIGIN,
            header::HeaderValue::from_bytes(b"http://192.168.1.1:8080\xff").unwrap(),
        );
        h.insert(header::HOST, host.clone());
        assert!(is_cross_origin_write(&Method::POST, &h));
        // An Origin with an empty authority is rejected outright, even against
        // an (equally empty) Host header that it would otherwise "match".
        for host in ["", "192.168.1.1:8080"] {
            assert!(
                is_cross_origin_write(
                    &Method::POST,
                    &hdrs(&[("origin", "http://"), ("host", host)])
                ),
                "empty Origin authority with Host {host:?}"
            );
        }
        // Two Origin headers, even if one matches: reject.
        let mut h = HeaderMap::new();
        h.append(
            header::ORIGIN,
            header::HeaderValue::from_static("http://192.168.1.1:8080"),
        );
        h.append(
            header::ORIGIN,
            header::HeaderValue::from_static("http://evil.example"),
        );
        h.insert(header::HOST, host.clone());
        assert!(is_cross_origin_write(&Method::DELETE, &h));
        // Two Host headers: reject.
        let mut h = HeaderMap::new();
        h.insert(
            header::ORIGIN,
            header::HeaderValue::from_static("http://192.168.1.1:8080"),
        );
        h.append(header::HOST, host.clone());
        h.append(
            header::HOST,
            header::HeaderValue::from_static("evil.example"),
        );
        assert!(is_cross_origin_write(&Method::POST, &h));
        // Origin present but no Host: reject.
        assert!(is_cross_origin_write(
            &Method::POST,
            &hdrs(&[("origin", "http://192.168.1.1:8080")])
        ));
    }

    #[test]
    fn empty_username_field_still_requires_exact_match() {
        // An empty configured username matches only an empty presented username.
        assert!(credentials_match(&basic("", "s3cret"), "", "s3cret"));
        assert!(!credentials_match(&basic("admin", "s3cret"), "", "s3cret"));
    }
}
