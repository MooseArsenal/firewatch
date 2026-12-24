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

It ships with 109 sample events (four multi-event samples and the 105 alerts from the Garrison triage drill:
60 true positives, 24 false positives, 21 benign true positives) and a starter
pack of 25 rules. Two starter rules are noisy on purpose, so there is something
to tune on day one.

FireWatch only evaluates rules against stored samples. It does not connect to
a SIEM, an endpoint or any other system. The one exception is the optional AI
assistant below, which is off unless you turn it on.

## Run it

Python 3.11 or newer.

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

## AI assistant (optional, off by default)

An engineer can ask Claude for three things from the rule editor:

- **Describe it, or paste an alert.** Say what you want to detect in plain
  words ("alert when Word starts PowerShell with an encoded command"), or
  paste one alert or log event as JSON or as `Field: value` lines, or both.
  FireWatch shows what the assistant understood, then tests the draft against
  every sample you hold *and* against the alert you pasted, and says plainly
  whether it fires on it. You say up front whether the pasted alert is an
  attack to catch or something the rule should stay quiet on. One click keeps
  the alert as a sample event, so every later run includes it.
- **Draft a rule** for an ATT&CK technique, from the sample events you hold
  for it.
- **Suggest tuning** for the rule in the editor, from the samples it gets
  wrong (noise, misses, broken expectations).

Either way FireWatch parses the result with the same limits as a rule you
typed, runs it against every sample, and shows the test result next to the
draft. It warns if a tuning suggestion loses a hit, adds noise or changes the
ATT&CK tags. Nothing is saved: you load the draft into the editor and save it
yourself, or ignore it.

It takes three switches, and stays off without all of them:

```bash
pip install -e ".[ai]"
export FIREWATCH_AI_ENABLED=1
export ANTHROPIC_API_KEY=...          # from the Claude Console
```

Then an admin switches it on for the organization on the Admin page.

**What leaves the server when it is on:** the technique and your hint, or the
rule text; and up to 8 (draft) or 12 (tune) sample events, with their fields,
verdict and note. For "describe it", your description, the alert you pasted
(up to 30 fields, or 60 lines if it cannot be read as fields), and the log
source names and field names of your samples, without their values. Values that look like passwords, tokens, keys or hashes, and
email addresses, are replaced before sending. That redaction is a safety net,
not a guarantee, so do not turn the assistant on if your samples must not
leave your network. Each user has a daily request limit
(`FIREWATCH_AI_DAILY_QUOTA`, 40 by default). Calls are written to the audit
log with token counts and no content.

A request that the model's safety checks decline is retried once on the model
Anthropic recommends for that case (server-side fallback, a beta feature of
the Claude API). The default model is `claude-opus-5-5`; change it with
`FIREWATCH_LLM_MODEL`.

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

Not supported, and rejected with a message instead of being ignored: the old
aggregation syntax (`| count()`, `near`, `detection.timeframe`), rule
collections, correlation `aliases`, and the `base64`, `utf16`, `windash` and
numeric-comparison modifiers. A backslash is always a literal backslash (there is no `\*` escape).

### Rules over several events

Some attacks only show as a pattern: one address failing to log on to many
accounts, or a run of failures and then a success. Write these as a Sigma
correlation: the detection rules it counts, then the correlation, in one file
separated by `---`. Each counted rule needs a `name`.

```yaml
title: Failed logon
name: failed_logon
detection:
  selection:
    EventID: 4625
  condition: selection
---
title: Password spraying
tags: [attack.t1110.003]
correlation:
  type: value_count
  rules: [failed_logon]
  group-by: [IpAddress]
  timespan: 5m
  condition:
    field: TargetUserName
    gte: 8
```

Types: `event_count` (matching events), `value_count` (distinct values of
`condition.field`), `temporal` (every listed rule matched) and
`temporal_ordered` (in the order listed). Conditions use `gte`, `gt`, `lte`,
`lt` and `eq`. The window starts at each matching event and runs for
`timespan`. An event without a `group-by` field is not counted.

A correlation is tested against multi-event samples (below). Against a
one-event sample it only fires if one event is enough.

## Sample events

A sample is a flat set of fields, a verdict and an ATT&CK technique. Add your
own under **Sample events**: paste a JSON object, say whether it was a true
positive, false positive or benign true positive, and it joins every test run.
Remove real usernames, hostnames and secrets first.

For a pattern across several events, paste a JSON list of events instead (up
to 200). Each event needs a time: a timestamp field (`@timestamp`,
`timestamp`, `UtcTime`, `TimeCreated`, `EventTime`, `TimeGenerated` or `time`,
in ISO 8601) or `_offset` in seconds. A rule without a correlation fires on a
multi-event sample if it fires on any of its events. Four multi-event samples
are built in: a password spray, a misconfigured service account that looks
like one, password guessing followed by a success, and an authorised audit.

## Exercises: import from Siege Tower and Gauntlet

After a red-team engagement or a tabletop, import what was actually done and
see it against your coverage. Both products export an ATT&CK Navigator layer:

- **Siege Tower:** open the engagement and use **ATT&CK layer**.
- **Gauntlet:** download the session's ATT&CK layer.

Under **Exercises**, choose the file. FireWatch lists each technique with its
result in the exercise (succeeded, blocked, not detected, and so on) beside
your coverage of it, and sorts the list: first the techniques that got through
or went unseen and have no verified rule. A layer from any other tool imports
as a plain list of techniques.

Only technique IDs, results and comments are kept. An import does not create
rules or samples.

The built-in samples are analyst-facing alert summaries, so their field names
vary by source (Sysmon names, EDR names, CloudTrail names). Rules for your own
environment should be tested against samples in your own log schema.

## Roles

| Role | Can |
|---|---|
| Viewer | Read rules, samples and coverage; run a saved rule. |
| Engineer | Also write, test, pin, enable and delete rules; add samples; use the AI assistant when it is on. |
| Admin | Also manage users, read the audit log, and switch the AI assistant on or off. |

## Security

See [SECURITY.md](SECURITY.md) for the design and how to report a problem.

## Tests

```bash
pip install -e ".[dev]"
python -m pytest -q
```

CI installs the exact versions in `requirements.lock.txt` and checks every
download against its recorded hash. To get the same set locally:

```bash
python -m pip install --require-hashes -r requirements.lock.txt
python -m pip install --no-deps -e .
```

The header of that file says how to regenerate it after changing
`pyproject.toml`.

## Light and dark

The top bar has a light/dark switch. The choice is kept in the browser
(`firewatch-theme`), not on the server. Colours, severity colours and fonts are
the same across the MooseArsenal suite.

## Limits and known gaps

- The coverage map places each technique under one primary tactic to keep the
  grid simple. ATT&CK lists several tactics for some techniques.
- The technique list is MITRE's live Enterprise ATT&CK list. FireWatch ships a
  snapshot of it, and the server downloads the current one from MITRE's
  GitHub repository in the background at start-up, at most once a day. Set
  `FIREWATCH_ATTACK_OFFLINE=1` to stop that and use the snapshot only. Ids that
  ATT&CK has replaced are counted under the id it uses now.
- One SQLite file and an in-process rate limiter: sized for a team, one
  server process.
- No SIEM export. Imports from Siege Tower and Gauntlet carry techniques and
  results, not log events, so they show what to cover but cannot prove a rule.
- Correlations are evaluated over the events in one sample. There is no
  streaming, and a sample holds at most 200 events.
- The AI assistant has been tested against a stand-in for the Claude API, not
  yet against the live service. Treat its first real drafts with extra care.

## License

MIT
