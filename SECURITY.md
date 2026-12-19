# Security

## Reporting a problem

Please report vulnerabilities privately to the repository owners (GitHub's
"Report a vulnerability" button on the Security tab, where enabled), not in a
public issue. Include what you did, what happened and what you expected.

## What FireWatch holds

Detection logic and sample log events. Both are sensitive: rules show an
attacker what you look for, and samples can contain real hostnames, usernames
and command lines.

## Design

**Access**
- Every `/api` route except `/api/health` and login needs a bearer token.
  Tokens ride in a header, not a cookie, so there is no CSRF surface.
- Tokens are random, stored only as a SHA-256 hash, expire after 12 hours idle
  and 7 days at most, and are revoked when a password changes or an account
  is disabled or changes role.
- Passwords are hashed with PBKDF2-HMAC-SHA256 (600,000 rounds, per-user
  salt), 12 characters minimum. A password set by someone else (the generated
  first-run password, or one an admin typed for a new user) must be replaced
  at first sign-in, and that is enforced on the server.
- Login is rate limited per address and username, and takes the same time
  whether or not the username exists.
- Three roles (admin, engineer, viewer), checked on the server for each route.
  The last active admin cannot be demoted or disabled.

**Tenancy**
- The organization always comes from the session, never from the request.
  Every query on rules, samples, pins, versions, users and the audit log
  filters on it; another organization's ids return 404.

**Rules are untrusted input**
- YAML is parsed with the safe loader; anchors and aliases are refused.
- Sizes are bounded: rule bytes, selections, fields, values, condition length
  and nesting.
- Regular expressions are length-limited, may not use backreferences or
  lookaround, and each match runs under a 50 ms limit. A pattern that
  backtracks badly fails the test instead of hanging a worker.
- A test run has a time budget, and test runs are rate limited per user.
- Rules are evaluated by FireWatch's own matcher. No rule text is ever
  executed, formatted into a query, or passed to a shell.

**Web**
- The UI builds the page from DOM nodes and text; nothing from the server is
  parsed as HTML.
- A strict Content-Security-Policy: scripts, styles and fonts from the same
  origin only, no inline script or style, no third-party origin.
  `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, and
  `no-store` on API responses.
- Request bodies are capped (256 kB by default), counted on bytes received.
- Errors return a generic message; details go to the server log.
- The interactive API docs are not served.

**Storage**
- With `FIREWATCH_ENCRYPTION_KEY` set, rule text (including history) and
  custom sample events are encrypted at rest with Fernet. Without it they are
  plaintext and the server says so loudly at start-up.
- Titles, technique ids, verdicts and the audit log are not encrypted.
- The audit log records who did what and when. It does not record passwords,
  attempted usernames, rule bodies or event fields.

**Network**
- Binds to loopback by default and refuses a non-loopback bind without TLS
  unless `FIREWATCH_ALLOW_INSECURE=1`.

## Known limits

- The rate limiter and session store assume one server process. Run more than
  one and each has its own limiter; put a shared limiter in front.
- No single sign-on or multi-factor authentication yet. Put it behind your
  identity-aware proxy if you need them.
- The browser keeps the session token in `sessionStorage` (cleared when the
  tab closes). A script-injection bug would expose it; the CSP and the
  text-only rendering are the defence.
