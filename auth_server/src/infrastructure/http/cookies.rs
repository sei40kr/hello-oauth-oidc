//! Session cookie helpers.

use std::time::Duration;

use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};

use crate::application::session::SessionId;

/// Build the response cookie that pins a freshly minted session id.
#[must_use]
pub fn session_cookie(name: &'static str, id: &SessionId, ttl: Duration) -> Cookie<'static> {
    let mut c = Cookie::new(name, id.expose().to_owned());
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_path("/");
    // The browser ignores fractional seconds; truncating is fine.
    if let Ok(secs) = i64::try_from(ttl.as_secs()) {
        c.set_max_age(time::Duration::seconds(secs));
    }
    c
}

/// Pull a session-id string out of the request cookie jar.
#[must_use]
pub fn read_session_id(jar: &CookieJar, name: &str) -> Option<SessionId> {
    jar.get(name)
        .map(|c| c.value().to_owned())
        .and_then(|v| SessionId::new(v).ok())
}
