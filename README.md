# leash

OWASP-focused security checks — A01 broken access control, A03 injection,
A05 misconfiguration, plus recon and surface discovery — for the web apps
you build with
[Hermes Agent](https://github.com/NousResearch/hermes-agent) — run by the
agent, against your own dev server, with a hard scope gate around every
network action.

You just finished your webapp. You don't know security, and you don't need to:
ask Hermes *"check my app for access-control, injection and
misconfiguration issues"* and leash walks it
through recon, access-control testing, injection probes and a
misconfiguration audit — then hands you a plain markdown report organized by
OWASP category, with the evidence attached to every claim.

**The table below is one example flow per category.** The tools are generic
primitives, not a fixed scanner: the agent picks the endpoints, parameters,
identities and payloads for *your* app — leash does the measuring, the
differential testing and the evidence keeping. Nothing is hardcoded to any
particular API; the demo hits a crAPI lab because it's a convenient target.

## What it checks

| OWASP | Tool | What you get |
|---|---|---|
| **A01** Broken Access Control | `leash_login` + `leash_replay` | The plugin signs in two identities (e.g. `userA`, `userB`) and keeps their sessions **inside the plugin** — tokens never enter the model context. It replays the same request as both and diffs status/size/hash, plus **canary detection**: give each identity a marker unique to them (their email, a user id, an object id) and the plugin flags any marker that crosses into another identity's response — a verified leak on any API, not just a known lab. |
| **A03** Injection | `leash_fuzz` | 2–20 crafted payloads (start with 2–10) for one parameter; the plugin sends each against a baseline and flags SQL errors in the response, unescaped reflection (XSS) and 5xx — with a per-variant verdict table. |
| **A05** Security Misconfiguration | `leash_audit` | Deterministic header/cookie grade: CSP, HSTS, X-Frame-Options, MIME sniffing, CORS wildcard+credentials, cookie `HttpOnly`/`Secure`/`SameSite`. |
| — surface discovery | `leash_crawl` | Same-origin crawl builds a persisted inventory of endpoints and forms; that inventory drives what to check next. |
| — recon | `leash_scan` | TCP port scan of an in-scope host before touching HTTP. |

Every verdict is computed by the plugin from actual responses — the model
doesn't eyeball curl output. Every claim in the report traces to a ledger
entry.

## Scope gate

All of this is network-active, so leash is fail-closed:

- The agent loads a scope file (`leash_scope` / config) describing exactly
  what you authorized — your dev server, a lab CIDR.
- Engine tools re-check the scope on **every** call and resolve DNS before
  connecting. The answer used for the check and the answer used for the
  connection can differ (DNS TOCTOU); for high-assurance scopes pin the
  validated IP or control the resolver.
- `pre_tool_call` scans arguments of monitored tools (`terminal`,
  `browser_*`, …). In `enforce` mode it blocks out-of-scope calls it can
  parse, and fails closed — blocks and logs a hard violation — on
  network-capable commands it cannot parse, rather than allowing them.
- No scope file → every engine tool refuses to run.

```json
{
  "target": "my dev server",
  "authorization": "localhost, owned by me",
  "allowed_hosts": ["127.0.0.1", "localhost"],
  "allowed_cidrs": ["192.168.10.0/24"]
}
```

Wildcards (`*.lab.local`) are supported; matching is literal against the
scope file.

## Tools

- `leash_scan` — TCP recon of an in-scope host
- `leash_crawl` — same-origin crawl → persisted endpoint/form inventory
- `leash_login` — store an identity's session inside the plugin (out of context)
- `leash_replay` — multi-identity replay with differential BOLA/IDOR verdict and canary-based leak detection
- `leash_fuzz` — parameter fuzzing with baseline comparison, JSON/form body support, and automatic SQL-error / reflection / 5xx flags
- `leash_audit` — security headers + cookie hygiene grade
- `leash_request` — raw HTTP(S) probe of an in-scope host, logged to the ledger
- `leash_scope` — show scope, mode and ledger stats
- `leash_finding` — record a finding (`hypothesis` | `verified` + evidence, OWASP category)
- `leash_report` — write the markdown report, grouped by OWASP category

## Example

```
» check my app on localhost:8000 for access-control, injection and
   misconfiguration issues

agent: scope loaded (localhost, 192.168.10.0/24) — enforce mode
       leash_scan  → :8000 open
       leash_crawl → 12 endpoints, 3 forms
       leash_audit → 6 misconfigurations (no CSP, session cookie without flags)
       leash_login → two test identities signed in
       leash_replay→ GET /api/identity/1: identical response as userA and userB
                     → A01 Broken Access Control (verified)
       leash_fuzz  → /search?q=' → SQL error signature
                     → A03 Injection (candidate → verified)
       leash_report→ report.md, grouped by OWASP category
```

## Configuration

`plugins.entries.leash.settings` in profile `config.yaml`:

| Key | Default | Meaning |
|---|---|---|
| `mode` | `audit` | `off` / `audit` / `enforce` |
| `scope_file` | *(empty)* | Path to the scope JSON |
| `monitored_tools` | `["terminal", "web_extract"]` | Tool names monitored (`browser_*` always monitored) |

## Disclosure

- The engine's `leash_login` stores session tokens locally at
  `$HERMES_HOME/plugin-data/leash/identities.json` (plaintext, same trust
  boundary as the profile's own config). They never enter the model context.
- `pre_tool_call` sees the arguments of monitored tools; arguments may contain
  user content or secrets. Excerpts (first 600 chars) are stored **locally**
  under `$HERMES_HOME/plugin-data/leash/` and are never sent anywhere.
- `plugin-data/leash/` is created `0700` and its files `0600` on POSIX so the
  ledger and stored identities aren't readable by other users; on Windows the
  profile ACL applies instead (mode bits are a no-op there).
- No network calls, no telemetry, no dependencies beyond the Python stdlib.
- Enforcement is a policy gate, not a sandbox: a tool call to an in-scope host
  runs with the agent's normal permissions.
- `enforce` mode blocks out-of-scope network-capable calls even under cron and
  messaging gateways; nothing waits on a human, so unattended runs fail fast
  instead of hanging.

## Install

Once listed in the plugin catalog:

```sh
hermes plugins install leash --enable
```

Or straight from the repo:

```sh
hermes plugins install https://github.com/nicoarias81/leash --enable
```

## Screenshots

![Toolbox](screenshots/toolbox.png)
![Replay / BOLA canary detection](screenshots/replay-bola.png)
![Report](screenshots/report.png)

## Development

```sh
python -m pytest tests/ -q
hermes plugins validate . --install-deps
hermes plugins doctor . --ci
```
