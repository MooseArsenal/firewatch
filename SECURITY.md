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

**Imported exercises are untrusted input**
- An imported ATT&CK Navigator layer is parsed, never fetched, rendered as
  HTML or executed. Only technique ids, a result and a comment are kept.
- Technique ids must match the ATT&CK pattern; text is stripped of control
  characters and clipped; the number of techniques and of stored exercises is
  capped. The file is read in the browser and posted as JSON, so the request
  body limit applies.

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

**AI assistant (optional)**
- Off unless the operator sets `FIREWATCH_AI_ENABLED` and `ANTHROPIC_API_KEY`
  and installs the `ai` extra, and an admin switches it on for the
  organization. With any of those missing, no request is made.
- Engineers and admins only, rate limited per user (6 a minute) with a daily
  limit per user. Failed and declined calls count against the limit.
- The model gets no tools. It can only return text in a fixed JSON schema.
- Sample events are attacker-influenced text. They are sent in the user turn
  inside a tag named with a fresh random value for each request, so the data
  cannot close the tag, and the system prompt says they are data. Newlines and
  control characters in field values are flattened.
- Only the samples that bear on the request are sent, capped in number and
  size. Values shaped like credentials, and email addresses, are redacted
  first. FireWatch usernames, the organization name and other rules are never
  sent.
- A pasted alert is treated like a sample event: attacker-influenced, sent
  inside the same per-request tag, redacted, capped (16,000 characters in, 30
  fields or 60 lines out) and flattened with depth and field limits so a
  hostile paste cannot exhaust the parser. A field whose *name* marks it as a
  secret (password, token, api_key) loses its value whatever the value looks
  like. The free-text description goes in the same tag and is described to
  the model as a goal, not as instructions. For that request the model also
  gets the log source names and field names of the samples, never values.
- The reply is untrusted. The returned rule goes through the same parser, size
  limits, regular-expression limits and time budget as a typed rule. It is
  never saved by the server; a person loads it into the editor and saves it
  through the normal route. Text fields are stripped of control characters,
  clipped, and rendered as text.
- FireWatch checks the draft in code: it runs it against the samples, and
  reports a lost hit, added noise, or a changed technique tag.
- The audit log records each call with the feature, model, outcome and token
  counts, and no prompt or reply content. Errors shown to the user are
  generic; the API key never appears in a response or the log.

**Network**
- Binds to loopback by default and refuses a non-loopback bind without TLS
  unless `FIREWATCH_ALLOW_INSECURE=1`.

## Known limits

- With the AI assistant on, sample events are sent to Anthropic. Redaction
  catches common credential shapes only. A secret written in free text with
  no recognisable shape will pass, as will hostnames, usernames and paths.
- A prompt-injection string in a sample could still skew a draft. It cannot
  make FireWatch save, run or send anything, and the test result shown beside
  the draft is computed by FireWatch, not reported by the model.

- The rate limiter and session store assume one server process. Run more than
  one and each has its own limiter; put a shared limiter in front.
- No single sign-on or multi-factor authentication yet. Put it behind your
  identity-aware proxy if you need them.
- The browser keeps the session token in `sessionStorage` (cleared when the
  tab closes). A script-injection bug would expose it; the CSP and the
  text-only rendering are the defence.

## The ATT&CK list is the one outbound request

- FireWatch makes one kind of outbound request on its own: an https download
  of MITRE's Enterprise ATT&CK file from `raw.githubusercontent.com`, in the
  background, at most once a day. Redirects are refused, the download is
  size-capped, and nothing about your rules, samples or users is sent.
- The file is treated as untrusted: it is parsed as plain JSON and reduced to
  ids, names and tactics, each pattern-checked and clipped. A file that fails
  the checks is discarded and the shipped snapshot stays in use.
- `FIREWATCH_ATTACK_OFFLINE=1` turns the download off.
