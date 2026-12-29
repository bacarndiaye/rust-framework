# CSRF Protection

- [Introduction](#introduction)
- [How Laravel protects your application](#how-laravel-protects-your-application)
- [Sending the token](#sending-the-token)
    - [Forms](#forms)
    - [JavaScript and Inertia](#javascript-and-inertia)
- [Excluding URIs from protection](#excluding-uris-from-protection)
- [Accepting requests from subdomains](#accepting-requests-from-subdomains)
- [Routes without a session](#routes-without-a-session)

<a name="introduction"></a>
## Introduction

Cross-site request forgery (CSRF) is an attack in which another website makes a logged-in user's browser send a request to your application. For example, imagine your application has a `/user/email` route that accepts a `POST` request to change the user's email address. Without protection, a malicious site could include a form that posts the attacker's own email address to that route, and submit it as soon as the page loads:

```html
<form action="https://your-application.com/user/email" method="POST">
    <input type="email" name="email" value="malicious-email@example.com">
</form>

<script>
    document.forms[0].submit();
</script>
```

The user's browser sends their session cookie along with the request. So if the attacker lures one of your users to that page, your application changes the user's email address to the attacker's.

Laravel protects your application from these requests by default. The `web` [middleware group](middleware.md#middleware-groups) includes a middleware that checks every request except `GET`, `HEAD`, and `OPTIONS` requests. Since those three methods are never checked, make sure your routes that respond to them don't change any data.

<a name="how-laravel-protects-your-application"></a>
## How Laravel protects your application

The `PreventRequestForgery` middleware in the `web` group checks each request in two steps:

1. If the browser's `Sec-Fetch-Site` header says the request comes from your application's own origin, the middleware lets it through. Modern browsers send this header over HTTPS, so this step covers nearly every request from your own pages.
2. Otherwise, the request must carry the CSRF token stored in the user's [session](session.md). If the token is missing or doesn't match, the middleware rejects the request with a `403` response carrying an `X-CSRF-Error: token-mismatch` header.

Another site can't read your user's token, so it can't forge a request that carries it. Laravel also changes the token each time the user logs in or out.

If your application uses [Inertia](inertia.md), you may send users back to their form with a message instead of showing them the `403` page. To learn more, check out the Inertia guide's section on [expired pages](inertia.md#expired-pages).

<a name="sending-the-token"></a>
## Sending the token

Most requests from your own pages pass the `Sec-Fetch-Site` check, so `PreventRequestForgery` never needs to look at their CSRF token. However, older browsers don't send the `Sec-Fetch-Site` header, and no browser sends it over plain HTTP, so those requests must carry the token instead. To make sure every request works, send the CSRF token from all of your forms and JavaScript requests.

<a name="forms"></a>
### Forms

An HTML form sends the token in a hidden `_token` field. You don't need to write the field yourself. In a [view](templates.md#forms-and-csrf), call `csrf_field()` inside the form, and Laravel renders the hidden field with the current token:

```html
<form method="POST" action="/profile">
    {{ csrf_field() }}

    <!-- Renders <input type="hidden" name="_token" value="..."> -->
</form>
```

<a name="javascript-and-inertia"></a>
### JavaScript and Inertia

The `PreventRequestForgery` middleware in the `web` group puts the CSRF token in an `XSRF-TOKEN` cookie. Axios and [Inertia](inertia.md) read that cookie and automatically send its value back in an `X-XSRF-TOKEN` header.

Some clients, such as the browser's built-in `fetch`, don't read the cookie. For those, send the token in an `X-CSRF-TOKEN` header instead. First, render the token in a `<meta>` tag in your layout view with `csrf_token()`:

```html
<meta name="csrf-token" content="{{ csrf_token() }}">
```

Then read the tag each time you send a request, rather than once when the page loads, because the token changes when the user logs in:

```js
fetch("/messages", {
    method: "POST",
    headers: {
        "Content-Type": "application/json",
        "X-CSRF-TOKEN": document.querySelector('meta[name="csrf-token"]').content,
    },
    body: JSON.stringify({ body: "Hello!" }),
});
```

<a name="excluding-uris-from-protection"></a>
## Excluding URIs from protection

Sometimes you may need to exclude a few URIs from CSRF protection. For example, if you process payments with Stripe and use its webhooks, Stripe's servers post to your application directly, and Stripe has no way of knowing your user's CSRF token. When applicable, verify those requests with the signature the provider sends instead.

A webhook rarely needs the session, so the best place for it is usually `src/routes/api.rs`. Laravel skips CSRF checks on stateless API requests, even when you [enable sessions for your frontend](api-authentication.md#single-page-apps). If you'd like to keep a webhook in `src/routes/web.rs`, you may exclude it from `PreventRequestForgery` instead.

To exclude several URIs at once, such as every webhook route, replace the `PreventRequestForgery` middleware in `src/app.rs` with one that lists the URIs to skip. A `*` matches any part of a URI, so `stripe/*` excludes `/stripe/webhook`, `/stripe/refunds`, and every other URI under `/stripe`:

```rust
use laravel::http::middleware::PreventRequestForgery;

.with_middleware(|middleware, _| {
    middleware.replace(
        PreventRequestForgery::new().except(["stripe/*", "webhooks/*"]),
    );
})
```

To exclude a single route, you may instead call `without_middleware` on the route's definition in your route file. This keeps the exclusion next to the route it applies to:

```rust
use laravel::http::middleware::PreventRequestForgery;

route
    .post("/stripe/webhook", webhooks::stripe)
    .without_middleware::<PreventRequestForgery>();
```

<a name="accepting-requests-from-subdomains"></a>
## Accepting requests from subdomains

Some applications span several subdomains that post to each other. For example, a page on `dashboard.example.com` might post a form to `example.com`. The browser marks that request as coming from the same site rather than the same origin, so `PreventRequestForgery` checks it for a CSRF token. To let requests from your other subdomains through without a token, replace the middleware in `src/app.rs` with one that calls `allow_same_site`:

```rust
use laravel::http::middleware::PreventRequestForgery;

.with_middleware(|middleware, _| {
    middleware.replace(PreventRequestForgery::new().allow_same_site());
})
```

<a name="routes-without-a-session"></a>
## Routes without a session

The `web` group starts a [session](session.md), which adds a cookie to every response. A public page that should be the same for every visitor, such as a contact form that a CDN caches, can't use that group. Its routes still need protection, so register them outside the `web` group with `routing.routes` (see [the default route files](routing.md#the-default-route-files)) and give them `PreventRequestForgery` with `origin_only`. This mode checks the request's origin and never reads the session:

```rust
use laravel::http::middleware::PreventRequestForgery;

route
    .middleware(PreventRequestForgery::new().origin_only())
    .group(|route| {
        route.get("/contact", contact::create);
        route.post("/contact", contact::store);
    });
```

The middleware reads the `Sec-Fetch-Site` header when the browser sends it, and it ignores the `Origin` header in that case. Browsers don't send `Sec-Fetch-Site` over plain HTTP. Without it, the middleware accepts the request only when its `Origin` header is exactly the request's own origin, written the way browsers write it: `https://example.com` for a request to `https://example.com`. The check is strict. A missing, `null`, duplicated, or differently written `Origin` gets a `403` response, including uppercase letters, an explicit default port such as `:443` on `https`, or a trailing slash.

Because the check reads the request's own origin, the middleware has to see the address your visitors used:

- **Behind a reverse proxy**, [trust the proxy](middleware.md#trusting-proxies) so the proxy's `X-Forwarded-Host` (or `Host`) and `X-Forwarded-Proto` headers are used. The proxy must pass the original host and port, and the original scheme. Otherwise the origin differs from the browser's `Origin` and the form is refused.
- **Keep [trusted hosts](middleware.md#trusting-hosts) configured** for your domains. Over plain HTTP, a page on a domain that DNS rebinding points at your server sends a `Host` and an `Origin` that match each other, so the `Origin` check alone can't tell it apart from your own page. Trusted hosts refuse that `Host`.

Forms on these routes differ from forms in the `web` group in two ways:

- Leave out `csrf_field()`. It needs a session, so it fails on a route without one.
- A validation error responds with `422` and the error messages, instead of redirecting back to the form with the errors, because a redirect back needs a session.

This mode never checks a CSRF token and doesn't set the `XSRF-TOKEN` cookie.
