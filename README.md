# FireWatch

Detection-as-code workbench. Write Sigma rules, test them against sample
events the way you would unit-test code, and see which ATT&CK techniques you
can actually detect.

Part of the MooseArsenal suite. Bulwark finds weaknesses, Siege Tower plans the
attack, Gauntlet rehearses the response, Garrison trains the analysts.
FireWatch answers the question none of them do: **would we see it?**

## What it does

- **Tests rules against real samples.** Every rule runs against every sample
  event. Each sample carries an analyst verdict, so a result means something:
  a *hit* on a true positive, *noise* on a false positive, a *miss* on an
  attack the rule should have caught.
- **Shows honest coverage.** A technique counts as covered only when an enabled
  rule fires on a real sample of it. A rule that is merely tagged with a
  technique shows as *unproven*.
- **Keeps a record.** Each save is a version with a note and an author. Pin an
  expectation ("must fire on this", "must stay quiet on that") and the rule
  goes *failing* if a later edit breaks it.
- **Exports** the coverage map as an ATT&CK Navigator layer.

It ships with 105 sample events (the alerts from the Garrison triage drill:
60 true positives, 24 false positives, 21 benign true positives) and a starter
pack of 23 rules. Two starter rules are noisy on purpose, so there is something
to tune on day one.

FireWatch only evaluates rules against stored samples. It does not connect to
a SIEM, an endpoint or any other system.

## Run it

Python 3.10 or newer.

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e .
python -m server
```

Open <http://127.0.0.1:8010>. On first run the console prints a generated
admin password; you are asked to replace it at first sign-in. To choose your
own, set `FIREWATCH_ADMIN_PASSWORD` before the first start.

Before putting real log data in it, turn on encryption at rest:

```bash
python -m server.security keygen     # prints a key
export FIREWATCH_ENCRYPTION_KEY=...   # keep it somewhere safe
```

All settings are listed in [.env.example](.env.example).

## Rule health

| Health | Meaning |
|---|---|
| Verified | Fires on a real sample of its technique, and on no false positive. |
| Noisy | Fires on at least one false-positive sample. |
| Failing | A pinned expectation is not met. |
| Unproven | Fires on no sample of its technique, so nothing shows it works. |

A benign true positive (real behaviour that was authorised, such as an admin
using PsExec under a change ticket) counts as proof the rule works, and is not
noise: the rule did its job and the analyst closes the alert from context.

## Sigma support

FireWatch runs rules; it does not translate them into a SIEM query language.

Supported: selections as maps, lists of maps and keyword lists; value lists;
`*` and `?` wildcards; the modifiers `contains`, `startswith`, `endswith`,
`all`, `re`, `cased`, `exists`, `cidr`; conditions with `and`, `or`, `not`,
parentheses, `1 of`, `all of`, `them` and name patterns such as `selection_*`.
Matching is case-insensitive unless `cased` is given. Field names are matched
case-insensitively.

Not supported, and rejected with a message instead of being ignored:
aggregations and correlations (`| count()`, `near`, `timeframe`), rule
collections, and the `base64`, `utf16`, `windash` and numeric-comparison
modifiers. A backslash is always a literal backslash (there is no `\*` escape).

## Sample events

A sample is a flat set of fields, a verdict and an ATT&CK technique. Add your
own under **Sample events**: paste a JSON object, say whether it was a true
positive, false positive or benign true positive, and it joins every test run.
Remove real usernames, hostnames and secrets first.

The built-in samples are analyst-facing alert summaries, so their field names
vary by source (Sysmon names, EDR names, CloudTrail names). Rules for your own
environment should be tested against samples in your own log schema.

## Roles

| Role | Can |
|---|---|
| Viewer | Read rules, samples and coverage; run a saved rule. |
| Engineer | Also write, test, pin, enable and delete rules; add samples. |
| Admin | Also manage users and read the audit log. |

## Security

See [SECURITY.md](SECURITY.md) for the design and how to report a problem.

## Tests

```bash
pip install -e ".[dev]"
python -m pytest -q
```

## Limits and known gaps

- The coverage map places each technique under one primary tactic to keep the
  grid simple. ATT&CK lists several tactics for some techniques.
- The technique list is the 151 techniques the bundled samples and Garrison
  use (ATT&CK v20.1), not the whole matrix. Rules tagged with other techniques
  still appear, under "Other".
- One SQLite file and an in-process rate limiter: sized for a team, one
  server process.
- No SIEM export, no import from Siege Tower or Gauntlet yet, and no AI
  assistance yet.

## License

MIT
