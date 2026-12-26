# SecurityCheck Agent

An agent that audits a website **you own or are authorized in writing to test**, looking for vulnerabilities and business-logic abuse that could take the site down, leak data, or cost the owner money or customers.

> **Authorized, defensive use only.** This tool exists to help site owners find and fix weaknesses. It refuses to run without a scope file naming the owner's written authorization, and scope limits are enforced in code, not by prompt. Testing systems you are not authorized to test is illegal in most countries. Don't.

**Status:** early development. The safety core, do-no-harm gate, evidence store, read-only recon, the orchestrator loop, the first passive check modules (exposed files, headers, CORS, redirects, third-party scripts, error pages, mail DNS, TLS, nuclei), a Markdown/JSON reporter, and the first authenticated checks (login via the do-no-harm gate, session cookies, user enumeration, login throttling, JWT structure) are built. Checks that need logging in or changing data come next. See [PLAN.md](PLAN.md) for the full design and build steps.

| Step | What | State |
|------|------|-------|
| B0 | Project, scope-file schema, `seccheck validate` | Done |
| B1 | Safety core: scope guard, rate limit, budget, kill switch, audit log | Done |
| B2 | Scoping proxy, DNS pinning, scoped headless browser | Done (scanner wiring finished in B8) |
| B3 | Do-no-harm gate (safe / doubtful / unsafe, approval prompt, skip log) and applicability planner | Done |
| B4 | Test lab: Juice Shop, DVWA, callback server, test inbox, test accounts | Done |
| B5 | Evidence store with redaction at capture (no tokens, cookies or PII on disk), `seccheck evidence verify` | Done |
| B6 | Recon: read-only crawl (HTTP or headless browser), JS endpoint and route extraction, forms, flows, tech stack → `sitemap.json`; `seccheck recon` | Done |
| B7 | Orchestrator loop: plan from the site map, run modules, verify each finding, chain findings (C8.3), site content kept as data (R11) → `results.json`; `seccheck run` | Done |
| B8 | First check modules, passive and production-safe: C1 exposure, C7 client-side, C8.4 mail DNS, C8.5 TLS; nuclei in a Docker sandbox behind the scoping proxy | Done |
| B9 | Basic reporter: `report.md` + `report.json` with findings, coverage of every check, skipped actions; hash-chained audit log; `seccheck report` | Done |
| B10 | C2 authentication: gated login, session-cookie flags, token-in-body, user enumeration, login throttling, JWT structure | Partly (C2.1, C2.3, C2.6, C2.10) |
| B11 | C3 access control between the run's own test accounts: IDOR, other accounts' records in listings, admin APIs reachable by a user, data served without login (GET only) | Partly (C3.1, C3.2, C3.4) |
| B12 | C4 money logic on staging, own test baskets only: passive money-flow review, quantity validation, coupon ownership (nothing checked out or paid; added items removed) | Partly (C4.0, C4.2, C4.3) |
| B13 | R7 spend ledger: one place to pay, hard caps (per order, total, count), refunds every order at the end (also after a stop), reconciliation table in results and report | Done (no check places orders yet) |
| B13a | Catch-up: logged-in crawl and the high-priority checks left over from C2, C3, C4 and C7 | Done (logged-in crawl, form login, 7 account/access checks, and the 6 money checks C4.1/C4.4/C4.5/C4.6/C4.7/C4.11 with a capped parallel-burst allowance) |
| B14 | C5 injection, C6 availability (capped), the rest of C8 | Done (C6.4 and C6.8 left out by design; all of C5: SQLi, XSS, command injection/SSTI, path traversal, SSRF, XXE, file upload, email injection, CSV injection; all read-only C6: missing rate limits, unbounded pagination, slow-endpoint timing map, cache bypass / origin-IP exposure, scraping resistance; read-only rest of C8: PII in API responses, export/share-link leaks, search-engine exposure; gated feature abuse: email/SMS bombing, content abuse; bounded large-payload and account-export checks) |
| B15 | C10 chatbot checks (prompt injection, data leaks, money promises, cost limits, permissions, output handling, off-topic answers) and the §7 config questionnaire (`seccheck config-review`) | Done (tested on a scripted lab bot, not yet on a real AI model) |
| B16 | `report.html` (one self-contained file with the evidence inside), a score that orders findings within a severity, and `seccheck retest` (fixed / still present / could not be retested) | Done |
| B17 | Benchmark on Juice Shop and DVWA: found, missed and false alarms against hand-written answer keys, tracked across versions (`seccheck benchmark`, [scorecard](lab/benchmark/SCORECARD.md)) | Done |
| B17c | The 16 checks that had no step: accounts and multi-step flows, then money, then recon and cache | Done |
| B17d | Open fixes from the first scorecard: private documents by the address recon saw (C3.6), chatbots that need a fixed field, one false CSRF alarm less (C7.2) | Done |
| B18 | Scheduled runs that say what changed (`seccheck scheduled`, `seccheck schedule`) and PDF reports (`seccheck report <run> --format pdf`); platform modules (C9) | Done (C9.1 platform, C9.2 GraphQL and C9.3 WebSockets built and tested on mock sites) |
| B18a | Review of the whole agent code, including the web console; comes after the remaining checks | Done (10 safety-core defects fixed with regression tests; the rest reviewed clean) |
| B19 | A local web console (`seccheck console`) with a dashboard across runs (start a run, watch each section's progress and pass/finding counts, read the final report in-page). C6.4 ReDoS and C6.8 load test left out by design; destructive account deletion (C8.8) left for a throwaway-account test | Done (same findings as the command line on Juice Shop and DVWA) |
| B20 | Recognise features and risky links on sites in Bosnian/Croatian/Serbian, German and Spanish. For any other language the report says it isn't covered; list the delete, cancel and logout addresses of such sites in `excluded_paths` before a run | Done on mock sites |

## How it stays safe

The full rules are in [PLAN.md §0–1](PLAN.md). In short:

- **Scope file required (R1).** `scope.yaml` lists allowed hosts, excluded paths, and the owner's authorization reference and expiry. No valid scope, no run.
- **One enforcement path.** Every request goes through: kill switch → scope guard → DNS pin → budget → rate limit → audit log → send. Redirects are re-checked at every hop.
- **Tools can't wander off.** The browser and external scanners go through a local scoping proxy that applies the same rules; off-scope requests get a 403 and never reach the network. Each host's IP is pinned for the run, so DNS can't be re-pointed at internal systems mid-run.
- **Staging vs production (R2).** Production gets passive and low-impact checks only. Real purchases on production need a separate, capped owner approval (R7) and are refunded at the end.
- **Attack-like requests on production are asked about.** Injection and SSRF probes, the nuclei scan, the rate-limit, page-size, failed-login and one-time-code tests, and the password-change test need a yes first (most of them once per check). An unattended production run skips them unless `pre_approved_checks` lists them.
- **Do no harm (P2/R8).** Anything that could damage the site, its data or real users is not sent on the agent's own judgment: it asks the operator, or skips and reports why. Unsafe actions are never sent. The network layer refuses any state-changing request the gate hasn't issued a permit for.
- **Only what applies (P1/R9).** After recon, each check runs only if the site has what it needs; the rest are listed as not applicable, disabled or blocked by tier, each with a reason.
- **Full audit log (R6).** Append-only, hash-chained record of every request sent or refused. The report checks the chain and prints its head hash so the owner can keep a copy elsewhere.
- **Redaction at capture (R12).** Evidence is scrubbed of cookies, auth headers, tokens, passwords and PII before it is written, not just when the report is made.
- **Credentials stay out of files.** Test-account credentials come from environment variables, never from `scope.yaml` or reports.

## Quick start

Requires Python 3.12+.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m playwright install chromium
```

Validate a scope file and list the checks:

```powershell
.venv\Scripts\seccheck validate examples\scope.staging.example.yaml
.venv\Scripts\seccheck checks C4
```

Run the tests:

```powershell
.venv\Scripts\python -m pytest -q
```

Start the local test lab (Docker, 127.0.0.1 only) and check its scope:

```powershell
.venv\Scripts\seccheck lab up
.venv\Scripts\seccheck validate lab\scope.juiceshop.yaml --env-file lab\.env.lab
```

Map a target (read-only; writes `runs/<id>/sitemap.json` and shows which checks apply):

```powershell
.venv\Scripts\seccheck recon lab\scope.juiceshop.yaml --env-file lab\.env.lab
```

Full run: recon, plan, run the installed check modules, verify and chain findings. Writes `runs/<id>/results.json` with one outcome per check:

```powershell
.venv\Scripts\seccheck run lab\scope.juiceshop.yaml --env-file lab\.env.lab
```

At the end it writes `report.html`, `report.md` and `report.json` next to `results.json` (`--no-report` to skip). To make the report again for an earlier run, without sending anything:

```powershell
.venv\Scripts\seccheck report runs\<id> --scope lab\scope.juiceshop.yaml --env-file lab\.env.lab
```

After a fix, test the earlier findings again. This makes a new run and report that says for each one: fixed, still present, or could not be retested:

```powershell
.venv\Scripts\seccheck retest <id> --scope lab\scope.juiceshop.yaml --env-file lab\.env.lab
```

For C1.2, nuclei runs in Docker on a network whose only way out is the scoping proxy. Set it up once (pulls a pinned 1.3 GB image and the templates); without it, C1.2 checks version headers only, and `--no-nuclei` skips it:

```powershell
.venv\Scripts\seccheck tools nuclei-setup
```

`--sitemap runs\<id>\sitemap.json` reuses an earlier recon instead of crawling again. With `on_doubtful: ask`, doubtful actions are asked about in the terminal; `--no-prompt`, or a run with nobody at the terminal, skips them.

Measure the tool itself against the lab's known issues (approves doubtful actions, so it only runs on this machine):

```powershell
.venv\Scripts\seccheck benchmark run
```

See [lab/README.md](lab/README.md).

Copy an example from [`examples/`](examples/) to `scope.yaml` to write your own. Real scope files are git-ignored.

## Layout

```
src/seccheck/
  models/   scope.yaml schema, check catalog (86 checks), findings, run results
  safety/   scope guard, DNS pinning, rate limit, budget, kill switch, audit log,
            scoped HTTP/TCP, scoping proxy, do-no-harm gate and permits
  checks/   check-module interface and registry, applicability planner, and the
            modules: exposure (C1), nuclei (C1.2), client_side (C7), mail_tls (C8.4/C8.5),
            auth (C2) with the gated-login foundation (auth_session), platform (C9.1),
            graphql (C9.2), websockets (C9.3)
  orchestrator/  run loop, verification, chaining rules (C8.3), advisor and
            untrusted-content fencing (R11)
  evidence/ evidence store with redaction at capture
  report/   Markdown and JSON reports from a run folder
  language.py  the words of other languages, turned into the English ones the rules use
  recon/    crawler, HTML/JS parsing, feature and flow detection, site map
  lab/      callback server, test inbox client, lab account setup, benchmark scoring
  tools/    scoped headless browser, external scanner settings, nuclei Docker sandbox
  cli.py    seccheck command
examples/   example scope files
lab/        Docker test lab, its scope files, and the benchmark's answer keys and scorecard
tests/
PLAN.md     design, rules, check list, build steps
```

## License

[MIT](LICENSE)
