//! Cross-site request forgery (CSRF) protection.

use http::{Method, header};
use subtle::ConstantTimeEq;
use url::Url;

use super::{Session, session_cookie};
use crate::cookie::{decrypt_value, to_header};
use crate::error::{Result, abort_with};
use crate::http::request::{BodyKind, within_body_timeout};
use crate::http::{Middleware, Next};
use crate::http::{Request, Response};

const XSRF_COOKIE: &str = "XSRF-TOKEN";

/// The `403` error that [`PreventRequestForgery`] returns when a request's CSRF token is missing
/// or doesn't match the session's. Its response includes the `X-CSRF-Error: token-mismatch`
/// header so frontend clients can tell it apart from other `403` responses.
///
/// Match this type in [`Errors::render`](crate::errors::Errors::render) or
/// [`Errors::respond`](crate::errors::Errors::respond) to handle expired forms without catching
/// other `403` responses, such as authorization denials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, laravel_core::errors::Status)]
#[error("CSRF token mismatch.")]
#[status(403)]
pub struct TokenMismatch;

/// Rejects cross-site requests that change state, with a `403` [`TokenMismatch`] response and an
/// `X-CSRF-Error: token-mismatch` header.
///
/// `GET`, `HEAD`, and `OPTIONS` requests always pass. Any other request passes when the browser
/// says it comes from the same origin, with `Sec-Fetch-Site: same-origin`. Otherwise, the request
/// must carry the session's CSRF token in one of three places: a `_token` field, an
/// `X-CSRF-TOKEN` header, or the `X-XSRF-TOKEN` header that JavaScript clients, including
/// Inertia, send from the `XSRF-TOKEN` cookie. Precognition responses leave that cookie unchanged.
///
/// `PreventRequestForgery` reads the session, so it must run after
/// [`StartSession`](super::StartSession), as it does in the `web` group. Without a session, it
/// responds with a `500`. The [`origin_only`](Self::origin_only) mode doesn't need a session.
///
/// When a request carries more than one token, the `_token` field wins, then `X-CSRF-TOKEN`, then
/// `X-XSRF-TOKEN`. The middleware looks for `_token` only in form and JSON bodies. It never reads
/// the body of a route without a body limit, such as a route with
/// [`LimitBody::none`](crate::http::middleware::LimitBody::none), so send the token in a header
/// for those routes. In a multipart form, the middleware reads a `_token` field that comes before
/// the first file without consuming the upload. A `_token` after a file counts only when the
/// request has no token header.
///
/// ```
/// use laravel::http::MiddlewareConfig;
/// use laravel::http::middleware::PreventRequestForgery;
///
/// fn configure(middleware: &mut MiddlewareConfig) {
///     middleware.replace(PreventRequestForgery::new().except(["webhooks/*"]));
/// }
/// ```
#[derive(Debug, Clone, Default)]
pub struct PreventRequestForgery {
    except: Vec<String>,
    origin_only: bool,
    allow_same_site: bool,
}

impl PreventRequestForgery {
    /// Protect every path, with the CSRF token as a fallback when the origin check fails. This is
    /// the default in the `web` group.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Leave these paths unprotected. A `*` is a wildcard, as in `webhooks/*`. Leading and
    /// trailing slashes don't matter.
    #[must_use]
    pub fn except<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.except.extend(paths.into_iter().map(Into::into));
        self
    }

    /// Check only the request's origin, with no CSRF token fallback, and stop setting the
    /// `XSRF-TOKEN` cookie. A request that fails the check gets a `403`.
    ///
    /// The check reads `Sec-Fetch-Site` when the browser sends it, and browsers send it only over
    /// HTTPS. Without that header, the `Origin` header must be the request's own origin, as
    /// [`Request::origin`] reports it, written the way browsers write it: lowercase, without a default
    /// port, and without a path, such as `https://example.com`. A missing, `null`, or different
    /// `Origin` gets a `403`.
    ///
    /// Behind a reverse proxy, [trust the proxy](crate::http::MiddlewareConfig::trust_proxies), and
    /// make sure it passes the original host and port in `X-Forwarded-Host` (or `Host`) and the scheme
    /// in `X-Forwarded-Proto`. Otherwise [`Request::origin`] doesn't match the browser's `Origin`, and
    /// the check refuses the form.
    ///
    /// This mode doesn't read the session, so its routes don't need
    /// [`StartSession`](super::StartSession). Use it for pages that must not set a cookie, such as
    /// pages a CDN caches. Keep [trusted hosts](crate::http::MiddlewareConfig::trust_hosts) configured:
    /// the `Origin` check compares against the request's `Host`, so over plain HTTP a page on a domain
    /// that DNS rebinding points at your server passes the check. Trusted hosts refuse that `Host`.
    #[must_use]
    pub const fn origin_only(mut self) -> Self {
        self.origin_only = true;
        self
    }

    /// Also accept `Sec-Fetch-Site: same-site`, for requests from other subdomains of the same
    /// site.
    #[must_use]
    pub const fn allow_same_site(mut self) -> Self {
        self.allow_same_site = true;
        self
    }

    fn has_valid_origin(&self, request: &Request) -> Result<bool> {
        match request.header("sec-fetch-site") {
            Some("same-origin") => Ok(true),
            Some("same-site") if self.allow_same_site => Ok(true),
            None if self.origin_only
                && !request.headers().contains_key("sec-fetch-site")
                && has_same_origin(request) =>
            {
                Ok(true)
            }
            _ if self.origin_only => Err(abort_with(403, "Origin mismatch.")),
            _ => Ok(false),
        }
    }

    async fn tokens_match(request: &mut Request, session: &Session) -> Result<bool> {
        let timeout = *request.shared_config().server.body_timeout;
        let token = within_body_timeout(timeout, Self::token(request)).await?;

        Ok(token.is_some_and(|token| bool::from(token.as_bytes().ct_eq(session.token().as_bytes()))))
    }

    async fn token(request: &mut Request) -> Result<Option<String>> {
        let may_read_body = request.max_body().is_some();
        let is_unread_multipart = request.has_unread_multipart();

        let field = if is_unread_multipart {
            request.peek_field("_token").await?
        } else {
            if may_read_body && request.body_kind() != BodyKind::Other {
                request.load_input().await?;
            }
            input_token(request)
        };

        if let Some(token) = field.filter(|token| !token.is_empty()) {
            return Ok(Some(token));
        }
        if let Some(token) = request.header("x-csrf-token").filter(|token| !token.is_empty()) {
            return Ok(Some(token.to_owned()));
        }
        if let Some(token) = xsrf_token(request)? {
            return Ok(Some(token));
        }

        if is_unread_multipart && may_read_body {
            request.load_input().await?;
            return Ok(input_token(request));
        }

        Ok(None)
    }
}

impl Middleware for PreventRequestForgery {
    async fn handle(&self, mut request: Request, next: Next) -> Result<Response> {
        // The origin_only mode never compares a token, so it doesn't need the session.
        let session = if self.origin_only {
            None
        } else {
            Some(required_session(&request)?)
        };

        let is_reading = matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS);
        let is_excepted = self.except.iter().any(|pattern| request.resembles(pattern));

        let allowed = is_reading
            || is_excepted
            || self.has_valid_origin(&request)?
            || match &session {
                Some(session) => Self::tokens_match(&mut request, session).await?,
                None => false,
            };

        if !allowed {
            return Err(TokenMismatch.into());
        }

        // Only the token mode has a session, so only it refreshes the cookie.
        let refresh_session = session.filter(|_| !request.is_precognitive());
        let config = request.shared_config();
        let mut response = next.run(request).await;

        // JavaScript reads this non-HttpOnly cookie and sends its token back in X-XSRF-TOKEN...
        if let Some(session) = refresh_session {
            let cookie = session_cookie(&config, XSRF_COOKIE, session.token())
                .http_only(false)
                .build();

            if let Some(value) = to_header(&cookie) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
        }

        Ok(response)
    }
}

fn required_session(request: &Request) -> Result<Session> {
    request
        .extension::<Session>()
        .cloned()
        .ok_or_else(|| crate::error::fail("PreventRequestForgery needs a session: it must run after StartSession"))
}

/// Whether the request's `Origin` header names the origin the request was made to, as
/// [`Request::origin`] reports it. Browsers send `Origin` on a write even when they leave out
/// `Sec-Fetch-Site`, as they do over plain HTTP.
///
/// The header must hold exactly one value, and it must be written exactly as a browser writes an
/// origin. See [`canonical_origin`].
fn has_same_origin(request: &Request) -> bool {
    let mut values = request.headers().get_all(header::ORIGIN).iter();
    let origin = match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok().and_then(canonical_origin),
        _ => None,
    };
    let Some(origin) = origin else {
        return false;
    };

    Url::parse(&request.origin()).is_ok_and(|own| own.origin() == origin)
}

/// The origin that an `Origin` value names, when the value is already in canonical form: a lowercase
/// scheme and host, no default port, and no path, user information, query, or fragment. A value in
/// any other form, such as `null`, `HTTP://LOCALHOST`, or `http://localhost:80`, is refused, so the
/// comparison never depends on how a URL parser normalizes its input.
fn canonical_origin(value: &str) -> Option<url::Origin> {
    let origin = Url::parse(value).ok()?.origin();
    (origin.is_tuple() && origin.ascii_serialization() == value).then_some(origin)
}

fn input_token(request: &Request) -> Option<String> {
    request.top_level_string("_token")
}

fn xsrf_token(request: &Request) -> Result<Option<String>> {
    let Some(encrypted) = request.header("x-xsrf-token") else {
        return Ok(None);
    };

    // Validate the encrypted cookie's name prefix so only the XSRF-TOKEN cookie's value is accepted...
    Ok(decrypt_value(XSRF_COOKIE, encrypted, request.encrypter()?))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use rstest::rstest;

    use super::*;

    /// A `POST /contact` to `localhost` with the given `Origin` values and `Sec-Fetch-Site`.
    fn post(origins: &[&str], fetch_site: Option<&str>) -> Request {
        let mut builder = http::Request::post("/contact").header(header::HOST, "localhost");
        for origin in origins {
            builder = builder.header(header::ORIGIN, *origin);
        }
        if let Some(fetch_site) = fetch_site {
            builder = builder.header("sec-fetch-site", fetch_site);
        }
        Request::from_http(builder.body(Body::empty()).unwrap())
    }

    fn post_to_host(host: &str, origin: &str) -> Request {
        Request::from_http(
            http::Request::post("/contact")
                .header(header::HOST, host)
                .header(header::ORIGIN, origin)
                .body(Body::empty())
                .unwrap(),
        )
    }

    fn origin_only() -> PreventRequestForgery {
        PreventRequestForgery::new().origin_only()
    }

    fn allowed(forgery: &PreventRequestForgery, request: &Request) -> bool {
        forgery.has_valid_origin(request).is_ok_and(|allowed| allowed)
    }

    #[rstest]
    #[case::same_origin(vec!["http://localhost"], true)]
    #[case::missing(vec![], false)]
    #[case::null(vec!["null"], false)]
    #[case::empty(vec![""], false)]
    #[case::uppercase_scheme(vec!["HTTP://localhost"], false)]
    #[case::uppercase_host(vec!["http://LOCALHOST"], false)]
    #[case::explicit_default_port(vec!["http://localhost:80"], false)]
    #[case::trailing_slash(vec!["http://localhost/"], false)]
    #[case::foreign_host(vec!["http://evil.test"], false)]
    #[case::subdomain(vec!["http://www.localhost"], false)]
    #[case::ip_address(vec!["http://127.0.0.1"], false)]
    #[case::wrong_scheme(vec!["https://localhost"], false)]
    #[case::wrong_scheme_with_default_port(vec!["https://localhost:443"], false)]
    #[case::wrong_port(vec!["http://localhost:8080"], false)]
    #[case::user_information(vec!["http://evil.test@localhost"], false)]
    #[case::path(vec!["http://localhost/contact"], false)]
    #[case::query(vec!["http://localhost?"], false)]
    #[case::fragment(vec!["http://localhost#"], false)]
    #[case::percent_encoded_host(vec!["http://%6cocalhost"], false)]
    #[case::backslash(vec!["http:\\\\localhost"], false)]
    #[case::tab(vec!["http://local\thost"], false)]
    #[case::non_ascii(vec!["http://localhöst"], false)]
    #[case::duplicated_same_origin(vec!["http://localhost", "http://localhost"], false)]
    #[case::duplicated_foreign(vec!["http://localhost", "http://evil.test"], false)]
    fn origin_only_compares_the_origin_without_sec_fetch_site(#[case] origins: Vec<&str>, #[case] expected: bool) {
        assert_eq!(allowed(&origin_only(), &post(&origins, None)), expected);
    }

    #[rstest]
    #[case::host_port_matches_origin_port("localhost:8080", "http://localhost:8080", true)]
    #[case::default_port_in_host_is_absent_from_origin("localhost:80", "http://localhost", true)]
    #[case::explicit_default_port_in_origin_is_refused("localhost:80", "http://localhost:80", false)]
    #[case::port_443_is_not_the_http_default("localhost:443", "http://localhost", false)]
    #[case::origin_without_host_port("localhost:8080", "http://localhost", false)]
    #[case::ipv6_with_port("[::1]:8080", "http://[::1]:8080", true)]
    #[case::ipv6_without_port("[::1]", "http://[::1]", true)]
    #[case::ipv6_wrong_port("[::1]:8080", "http://[::1]", false)]
    #[case::ipv6_non_canonical("[::1]", "http://[0:0::1]", false)]
    fn origin_only_compares_the_host_and_port(#[case] host: &str, #[case] origin: &str, #[case] expected: bool) {
        assert_eq!(allowed(&origin_only(), &post_to_host(host, origin)), expected);
    }

    #[test]
    fn origin_only_accepts_an_https_origin_for_an_https_request() {
        let request = |origin: &str| {
            Request::from_http(
                http::Request::post("https://localhost/contact")
                    .header(header::ORIGIN, origin)
                    .body(Body::empty())
                    .unwrap(),
            )
        };

        assert!(allowed(&origin_only(), &request("https://localhost")));
        assert!(!allowed(&origin_only(), &request("http://localhost")));
    }

    #[rstest]
    #[case::same_origin_header_decides_even_if_origin_differs(Some("same-origin"), vec!["http://evil.test"], true)]
    #[case::cross_site_header_decides_even_if_origin_matches(Some("cross-site"), vec!["http://localhost"], false)]
    #[case::same_site_needs_allow_same_site(Some("same-site"), vec!["http://localhost"], false)]
    #[case::none_is_refused(Some("none"), vec!["http://localhost"], false)]
    #[case::empty_is_refused(Some(""), vec!["http://localhost"], false)]
    #[case::non_ascii_is_refused_and_doesnt_fall_back_to_origin(Some("sé"), vec!["http://localhost"], false)]
    #[case::header_alone_refuses_without_origin(Some("cross-site"), vec![], false)]
    fn present_sec_fetch_site_decides_alone(
        #[case] fetch_site: Option<&str>,
        #[case] origins: Vec<&str>,
        #[case] expected: bool,
    ) {
        assert_eq!(allowed(&origin_only(), &post(&origins, fetch_site)), expected);
    }

    #[test]
    fn allow_same_site_still_applies_in_origin_only_mode() {
        let forgery = origin_only().allow_same_site();

        assert!(allowed(&forgery, &post(&[], Some("same-site"))));
        assert!(allowed(&forgery, &post(&["http://localhost"], None)));
        assert!(!allowed(&forgery, &post(&["http://www.localhost"], None)));
    }

    #[rstest]
    #[case::matching_origin(vec!["http://localhost"], None)]
    #[case::foreign_origin(vec!["http://evil.test"], None)]
    #[case::duplicated_origin(vec!["http://localhost", "http://localhost"], None)]
    #[case::non_ascii_sec_fetch_site(vec!["http://localhost"], Some("sé"))]
    fn token_mode_never_accepts_an_origin_without_sec_fetch_site(
        #[case] origins: Vec<&str>,
        #[case] fetch_site: Option<&str>,
    ) {
        let request = post(&origins, fetch_site);

        assert!(matches!(
            PreventRequestForgery::new().has_valid_origin(&request),
            Ok(false)
        ));
    }

    #[test]
    fn token_mode_keeps_the_sec_fetch_site_check() {
        let same_origin = post(&[], Some("same-origin"));
        let cross_site = post(&["http://localhost"], Some("cross-site"));

        assert!(allowed(&PreventRequestForgery::new(), &same_origin));
        assert!(matches!(
            PreventRequestForgery::new().has_valid_origin(&cross_site),
            Ok(false)
        ));
    }
}
