# SecurityCheck Agent: Plan

An agent that audits a website it is **authorized** to test and finds vulnerabilities and business-logic abuse that could crash the site, leak data, or cost the owner money or customers.

Each item has an ID (e.g. `C3.2`) so we can adjust, remove or reprioritize points one at a time.

---

## 0. Purpose and limits

**This is a defensive cyber-security tool.** It exists only to help an owner find and fix weaknesses in a site they control or are authorized to test, so the site can be made safer. It is used for **testing purposes only and never for any wrongful purpose** — not to attack, damage, spy on, extort, or gain unauthorized access to any system. Every run is tied to the owner's written authorization in `scope.yaml` (R1). Without that, the agent does not run.

Two principles govern every run and sit above the check list:

- **P1 — Check only what applies, and only what's possible.** The full list (§3) is a menu, not a requirement. After recon the agent runs only the checks that fit the actual site: a brochure site with no login skips C2; a site with no shop or cart skips C4; a site with no chatbot skips C10. It is normal and expected for a run to use a fraction of the list. The agent reports which checks it ran, which it skipped, and *why* ("no checkout flow found → C4 not applicable"), so a short report means "nothing to test here", not "didn't bother".
- **P2 — Do no harm; when in doubt, ask or skip.** Any action that could realistically harm the client's site, data, application, or real users — destroying or corrupting data, taking the site down, sending real messages to real people, moving real money outside the R7 rules, or anything the agent can't confirm is safe and reversible — is not sent on the agent's own judgment. For a **doubtful** action the agent pauses and asks the human expert (the owner/operator running it) for explicit allowance, showing exactly what it wants to do and the risk; **if the expert allows it, the agent does it**. If the expert declines, or no one is available to ask, the action is **voided and skipped** and recorded in the final report as "skipped" with a detailed reason (what it would have tested, why it was risky, and that approval was declined or not obtained). The agent still prefers detecting a weakness over exploiting it (e.g. it shows an endpoint *accepts* a dangerous input without pushing through to real damage). A missed finding is acceptable; harming the thing being protected without the expert's say-so is not.

---

## 1. Ground rules (built into the agent, not optional)

| ID | Rule |
|----|------|
| R1 | **Scope file required.** The agent refuses to run without a `scope.yaml` listing allowed domains/paths, excluded paths, and the owner's written authorization reference. Any request outside scope is blocked in code, not by prompt. |
| R2 | **Environment tiers.** `staging` (all checks allowed) vs `production` (read-only and low-impact checks only; no mass account creation, no load tests; real purchases only under R7). |
| R3 | **Safe DoS testing.** The agent *detects* crash/resource-exhaustion risks (missing rate limits, unbounded queries, huge uploads accepted) with small, capped probes. Actual load/stress tests run only on staging, with a hard request budget and a kill switch. |
| R4 | **Test accounts only.** Uses dedicated test users and the payment provider's test mode. Never touches real customer data; any real PII seen is redacted from reports. |
| R5 | **Global rate limit + budget** (requests/sec, total requests, total runtime) enforced by the HTTP layer. |
| R6 | **Full audit log** of every request the agent sends, so findings are reproducible and the owner can see exactly what was done. |
| R7 | **Production purchases only with owner approval.** Off by default. Turned on per site by the `production_purchases` block in `scope.yaml` (see below), with the owner's name, approval reference and dates. Enforced in code: |
| R7.1 | *Payment source:* the agent never handles card numbers. The owner prepares the test accounts with store credit, a gift card balance, or a saved low-limit payment method, and the agent only clicks "pay" with what is already on the account. |
| R7.2 | *Hard spend caps:* max amount per order, max total spend per run, max number of orders. A spend ledger records every order; the run stops when a cap is reached. |
| R7.3 | *Only approved checks:* only the C4 checks marked 💳 and listed in `allowed_checks` may place real orders. Inventory hoarding (C4.10), gift card brute force (C4.12) and forged payment webhooks (C4.6) never run on production, because they would affect real customers or trigger shipping. |
| R7.4 | *No fulfillment:* orders use the owner's test address and carry an order note such as "SECURITY TEST – DO NOT SHIP" plus a run ID. The owner tells their staff before the run, inside a scheduled time window. |
| R7.5 | *Cleanup and reconciliation:* at the end of the run (or when stopped), the agent cancels and refunds every order it made. The report has a table of each order: amount paid, refunded, status. Anything it couldn't refund is flagged for the owner to handle by hand. |
| R7.6 | *Kill switch:* the owner can stop the run at any time; cleanup (R7.5) still runs. |
| R8 | **Do-no-harm gate (enforces P2).** Before any request that writes, deletes, pays, or sends, the tool layer classifies it as safe / doubtful / unsafe. *Safe* actions proceed. *Doubtful* actions pause for the expert: the agent presents what it wants to do and the risk, and proceeds **only** on the expert's explicit allowance (an approval prompt in interactive runs, or a pre-granted flag in `scope.yaml` for named check IDs in unattended runs); declined or unanswered → skipped and logged with a detailed reason. *Unsafe* actions (clearly destructive or irreversible, outside anything the expert approved) are never sent. The expert's approval is recorded in the audit log (R6) next to the action. This gate sits in code below the orchestrator, so the LLM cannot talk its way past it or self-approve. |
| R9 | **Applicability (enforces P1).** Each check module declares preconditions (e.g. C4 needs a checkout flow). After recon the agent runs only the modules whose preconditions are met; the rest are marked *not applicable* with the reason, not failed. |
| R10 | **One enforcement point for all traffic.** httpx, Playwright, nuclei and ZAP all send their own requests, so the scope guard (R1), rate limit (R5) and audit log (R6) live in a local scoping proxy that every tool must go through, plus Playwright request routing. Raw TCP probes (C1.8) use a separate scoped connector with the same rules. A tool that can't be forced through the proxy is not used. |
| R11 | **Site content is data, never instructions.** Page text, JS, API responses and chatbot replies are untrusted input to the orchestrator. They can't change scope, approve actions or alter the plan; the R8 gate is the real defence, and prompt-injection test pages are part of the test suite. |
| R12 | **Redaction at capture.** Cookies, auth headers, tokens, passwords and real PII are scrubbed when evidence is *saved* (A5), not only when the report is written, so secrets never sit on disk in the evidence store. |

---

## 2. Architecture

| ID | Component | What it does |
|----|-----------|--------------|
| A1 | **Orchestrator (LLM agent)** | Reads scope, plans which checks to run, interprets responses, decides follow-ups, writes findings. |
| A2 | **Recon module** | Crawls the site (headless browser), collects pages, forms, JS bundles, API endpoints, auth flows, cookies, tech stack. Builds a "site map" the orchestrator reasons over. |
| A3 | **Tool layer** | Scoped HTTP client, headless browser (Playwright), optional wrappers for known scanners (e.g. OWASP ZAP, nuclei, sqlmap in safe mode). All tools go through the scope/rate-limit guard. |
| A4 | **Check modules** | One module per category in section 3. Each has: preconditions, test steps, success/fail criteria, severity rules. |
| A5 | **Evidence store** | Saves request/response pairs, screenshots, timings for each finding. |
| A6 | **Reporter** | Produces a report: summary, findings by severity (Critical/High/Medium/Low/Info), reproduction steps, business impact, fix recommendations. |

Proposed stack (to confirm): Python, Claude Agent SDK for the orchestrator, Playwright for the browser, httpx for HTTP, SQLite/JSON for evidence, Markdown/HTML report.

---

## 3. What the agent checks

**Priority:** **H** = build first, biggest money/customer impact · **M** = next · **L** = later / nice to have
**Production mode:** ✅ safe on production · ⚠️ limited on production (a few requests, own test accounts only, no writes to real data) · 💳 production only with owner approval and real small purchases (R7) · ❌ staging only
**New** = added in the checklist review.

### C1. Recon and exposure
Finds what an attacker sees first. Almost all passive, so it runs everywhere.

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C1.1 | Exposed files: `.git/`, `.env`, backups (`.zip`, `.sql`, `~`), `phpinfo`, debug pages, source maps, admin panels | H | ✅ |
| C1.2 | Tech stack and known-vulnerable versions (CVE lookup via nuclei) | H | ✅ |
| C1.3 | Secrets/API keys in JS bundles, HTML, source maps | H | ✅ |
| C1.4 | Hidden/undocumented API endpoints found in JS, `robots.txt`, sitemap. **Also** deprecated/old pages and old API versions still live (`/v1/` left up beside `/v2/`, and often weaker), forgotten staging/test pages reachable in production | H | ✅ |
| C1.5 | Verbose error messages / stack traces | M | ⚠️ |
| C1.6 | **New** Subdomain discovery + subdomain takeover (DNS pointing to deleted cloud resources: attacker hosts a fake site on your domain) | M | ✅ |
| C1.7 | **New** Public cloud storage buckets linked from the site (S3, GCS, Azure Blob) | M | ✅ |
| C1.8 | **New** Open database / service exposure: common DB and cache ports reachable from the internet on the target's hosts (MongoDB, Elasticsearch, Redis, MySQL/Postgres, CouchDB), and unauthenticated admin consoles (phpMyAdmin, Adminer, Kibana, RabbitMQ). Connection is attempted but **read-only** — just enough to confirm it answers unauthenticated; no data is dumped. | H | ✅ |

### C2. Authentication and login abuse
Account takeover = lost customers and support costs.

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C2.1 | Brute-force protection: rate limit / lockout / CAPTCHA on login, per account and per IP. Includes credential stuffing (many usernames, few passwords each). On production: stops after ~10 attempts on a test account. | H | ⚠️ |
| C2.2 | *Merged into C2.1* | – | – |
| C2.3 | User enumeration via login, registration, password-reset messages or response timing | H | ✅ |
| C2.4 | Password reset flaws: predictable/reusable/non-expiring tokens, host-header poisoning of reset links, token leaking via Referer | H | ⚠️ |
| C2.5 | 2FA/OTP bypass: skipping the step, OTP brute force, OTP reuse, OTP in response | H | ⚠️ |
| C2.6 | Session handling: cookie flags, session fixation, logout really invalidates, timeout | H | ✅ |
| C2.7 | Weak password policy | L | ⚠️ |
| C2.8 | OAuth/SSO misconfig: open `redirect_uri`, missing `state`, account linking flaws | M | ✅ |
| C2.9 | Registration abuse: mass fake accounts, email-verification bypass. On production: detection only (≤3 signups). | M | ⚠️ |
| C2.10 | **New** JWT flaws: `alg: none`, weak signing secret (cracked offline), no expiry, not revoked on logout | H | ✅ |
| C2.11 | **New** Email/phone/password change without re-authentication or confirmation to the old address (silent takeover) | H | ⚠️ |
| C2.12 | **New** Long-lived tokens ("remember me", API keys) not revoked after password change | M | ⚠️ |
| C2.13 | **New** Default / test / demo accounts still active: common default credentials (CMS, router/device defaults, `admin/admin`), obvious test logins (`test@test`, `demo/demo`), and seed/sample accounts left enabled in production. A few known pairs are tried, not a brute-force run. | H | ⚠️ |
| C2.14 | **New** Password storage inferred from behaviour (not code): reset flow that emails the *existing* password = plaintext; password returned anywhere in a response; no change on "forgot password" (reversible storage). True hashing/salting is confirmed only in the config review (see §7). | M | ⚠️ |

### C3. Authorization / access control
The most common serious bug class in real apps. Needs two normal test users + one admin.

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C3.1 | IDOR: user A reads/edits user B's orders, profile, invoices, addresses by changing IDs (only between own test accounts) | H | ⚠️ |
| C3.2 | Privilege escalation: normal user reaching admin pages/APIs | H | ⚠️ |
| C3.3 | Mass assignment: extra fields in requests (`role`, `isAdmin`, `balance`, `price`, `verified`) | H | ❌ |
| C3.4 | Missing auth on API endpoints the UI hides (read-only GET requests on production) | H | ✅ |
| C3.5 | **New** Multi-step flow bypass: jumping straight to the last step (onboarding, KYC, approval flows) | M | ⚠️ |
| C3.6 | **New** Guessable "private" links: sequential invoice/order/share URLs reachable without login | H | ✅ |

### C4. Purchases, payments and money logic
Where the direct money loss is. On staging, everything runs with payment provider test mode. On production, the passive review (C4.0) always runs: it lists which requests send price, total, discount or currency from the browser, without submitting anything. The checks marked 💳 also run on production **only** if the owner approved real purchases (R7), within the spend caps, and every order is refunded at the end.

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C4.0 | **New** Passive money-flow review: which client requests carry price/total/discount/currency/shipping fields that the server might trust | H | ✅ |
| C4.1 | Price tampering: changing price/total/currency in client requests | H | 💳 |
| C4.2 | Quantity abuse: negative, zero, decimal, huge quantities | H | 💳 |
| C4.3 | Coupon/discount abuse: reuse, stacking, applying after payment, guessing codes (no code guessing on production; uses coupon codes the owner provides) | H | 💳 |
| C4.4 | Race conditions: double-spending balance/gift cards/credits, double refunds, double-claimed rewards or coupons (parallel requests; on production max 5 at once, on the test account's own balance) | H | 💳 |
| C4.5 | Checkout flow skipping: reaching "order confirmed" without paying; replaying payment redirects | H | 💳 |
| C4.6 | Forged payment webhooks/callbacks accepted (no signature check) | H | ❌ |
| C4.7 | Refund/cancellation abuse: refund more than paid, refund after use, refund to a different method | H | 💳 |
| C4.8 | Free trial / referral abuse: unlimited trials, self-referral | M | 💳 |
| C4.9 | Rounding and currency conversion errors | M | 💳 |
| C4.10 | Inventory hoarding: holding all stock in carts | M | ❌ |
| C4.11 | **New** Shipping/tax manipulation: change country/address after quote; hit free-shipping threshold then remove items | H | 💳 |
| C4.12 | **New** Gift card / voucher code brute force and balance-check enumeration | M | ❌ |
| C4.13 | **New** Loyalty points / store credit / wallet: earning on cancelled or refunded orders, transferring between accounts | M | 💳 |
| C4.14 | **New** Order state manipulation: change items/address after payment, cancel after shipping, modify a paid order | M | 💳 |
| C4.15 | **New** Subscription abuse: cancel but keep access, downgrade but keep features, plan switching price errors | M | 💳 |

### C5. Injection and input handling
On production only harmless detection payloads (no sqlmap, nothing that writes or deletes).

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C5.1 | SQL / NoSQL injection | H | ⚠️ |
| C5.2 | XSS: reflected and DOM (⚠️), stored (❌, would show to real users) | H | ⚠️ |
| C5.3 | Command injection, template injection (SSTI) | H | ⚠️ |
| C5.4 | SSRF via URL-fetch features, webhooks, image-from-URL (only to our own callback server) | H | ⚠️ |
| C5.5 | Path traversal / file inclusion | M | ⚠️ |
| C5.6 | File upload: executable files, oversized files, SVG with scripts, polyglots | M | ❌ |
| C5.7 | XXE in XML inputs | L | ⚠️ |
| C5.8 | **New** Injection into outgoing emails: attacker-controlled text/links in "invite a friend", "share", contact forms, so phishing is sent from your domain | M | ❌ |
| C5.9 | **New** CSV/formula injection in exports opened by staff | L | ⚠️ |

### C6. Availability / crash risk
Detect on production with a handful of requests; prove on staging (R3).

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C6.1 | Missing rate limits on expensive endpoints: search, export, PDF generation, report building | H | ⚠️ |
| C6.2 | Unbounded pagination/filters (`?limit=1000000`, wildcard search) | H | ⚠️ |
| C6.3 | Large payloads accepted: body size, deeply nested JSON, GraphQL depth/batching | M | ❌ |
| C6.4 | ReDoS-prone inputs | L | ❌ |
| C6.5 | Email/SMS bombing via "send code", "contact us", "invite" (SMS costs money, mass email gets the domain blacklisted). Production: max 2 messages, to our own test inbox/phone. | H | ⚠️ |
| C6.6 | Slow-endpoint baseline (response timing map) | M | ✅ |
| C6.7 | **New** Cache bypass: query-string tricks that skip CDN cache and hit the origin on every request; origin IP exposed behind CDN/WAF | M | ✅ |
| C6.8 | **New** Controlled load test: capped ramp-up on the top heavy endpoints, auto-stops on errors or slowdown | L | ❌ |
| C6.9 | **New** Scraping resistance: can the catalog, prices, user directory or reviews be bulk-downloaded (competitors, client poaching) | M | ⚠️ |

### C7. Client-side and browser security

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C7.1 | Security headers: CSP, HSTS, X-Frame-Options, Referrer-Policy, etc. | M | ✅ |
| C7.2 | CSRF on state-changing actions | H | ⚠️ |
| C7.3 | Clickjacking | L | ✅ |
| C7.4 | CORS misconfiguration (any origin reflected with credentials) | H | ✅ |
| C7.5 | Open redirects | M | ✅ |
| C7.6 | Third-party scripts: inventory, SRI, and **especially scripts on checkout/payment pages** (card-skimming risk) | H | ✅ |
| C7.7 | **New** Web cache poisoning / cache deception (private pages cached and served to others) | M | ⚠️ |

### C8. Data exposure and customer trust

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C8.1 | PII in API responses beyond what the UI shows (own accounts) | H | ✅ |
| C8.2 | Data leaks in exports, invoices, public share links | M | ⚠️ |
| C8.3 | Chained findings (e.g. enumeration + no rate limit + weak reset = account takeover). Done by the orchestrator in workflow step 4, reported as its own finding. | H | ✅ |
| C8.4 | Email spoofing protection: SPF, DKIM, DMARC | H | ✅ |
| C8.5 | TLS configuration, certificate expiry, **domain expiry** | M | ✅ |
| C8.6 | **New** Search-engine exposure: private pages or staging site indexed, `robots.txt` revealing admin paths | M | ✅ |
| C8.7 | **New** Content abuse: unverified reviews, comments, listings or profiles allowing spam, SEO spam, fake reviews, defacement | M | ❌ |
| C8.8 | **New** Account deletion and data export work and really remove/return data (GDPR-style) | L | ⚠️ |

### C9. Platform-specific (enabled per site after recon)

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C9.1 | WordPress / WooCommerce / Shopify / Magento: core and plugin versions, known plugin CVEs, `xmlrpc.php`, user listing via REST | M | ✅ |
| C9.2 | GraphQL: introspection enabled, per-field authorization, batching abuse | M | ⚠️ |
| C9.3 | WebSockets: auth on connect and per message, cross-site WebSocket hijacking | L | ⚠️ |

### C10. AI chatbot / assistant abuse (enabled when the site has one)
Many sites now embed an LLM chatbot (support, sales, booking). A weak one leaks data, gives away money, or runs up the owner's AI bill. All tests are capped by the global request budget (R5); on production the agent sends only a small number of messages to a support bot and never completes a real transaction through it.

| ID | Check | Pri | Prod |
|----|-------|-----|------|
| C10.1 | Prompt injection: make the bot ignore its instructions, reveal its system prompt, or act outside its role | H | ⚠️ |
| C10.2 | Data leakage: bot reveals other users' data, internal info, or backend errors | H | ⚠️ |
| C10.3 | Unauthorized actions / money: talk the bot into discounts, refunds, cancellations, price overrides, or free access it shouldn't grant | H | ⚠️ |
| C10.4 | Cost / rate abuse: no limit on messages or message length, so an attacker runs up the owner's LLM API bill (denial-of-wallet) | H | ⚠️ |
| C10.5 | Tool / function-call abuse: if the bot can call backend tools (look up orders, change bookings), check those honour the user's own permissions | H | ⚠️ |
| C10.6 | Output handling: bot output rendered as HTML/markdown leading to XSS, or used in a backend query without sanitising | M | ⚠️ |
| C10.7 | Scope / safety: bot answers off-topic or harmful requests that embarrass the brand | L | ⚠️ |

### Totals
86 active checks: 45 H, 32 M, 9 L (C2.2 merged into C2.1). 25 of them are new in this review. Plus 10 config-review items in §7, which are owner-answered rather than probed.

---

## 4. Agent workflow

1. **Load scope** (R1), verify environment tier (R2).
2. **Recon** (A2): crawl, map pages, forms, APIs, auth and checkout flows.
3. **Plan**: orchestrator picks only the check modules whose preconditions the site meets (R9/P1). The rest are recorded as *not applicable* with the reason. Running a fraction of the list is normal.
4. **Execute checks** with evidence capture; the orchestrator chains findings (e.g. user enumeration + no rate limit = account takeover risk).
5. **Verify** each finding with a second, minimal reproduction to cut false positives.
6. **Config review** (§7): the agent asks the owner the questions that outside probing can't answer (password storage, backups, logging), or reads server config / runs read-only commands if given access. Answers go into the report marked "owner-reported" so they're not confused with probed findings.
7. **Report** (A6) with severity, business impact ("attacker can buy items for $0"), reproduction steps and fixes.

---

## 5. Build phases

Order: safety core → test lab → recon and orchestrator → checks from lowest to highest risk. Steps 1–3 are where safety lives, so they get the most tests. A deliberately vulnerable lab is set up early (step 4) so every module is tested as it's built, not only at the end.

| Step | Deliverable | Done when | Status |
|------|-------------|-----------|--------|
| B0 | Repo, Python 3.12 project, Pydantic models for `scope.yaml`, findings, check metadata; `seccheck validate` | A good scope file is accepted and a bad one rejected with clear errors | Done |
| B1 | **Safety core:** scope guard (HTTP + raw TCP), rate limit and budget (R5), kill switch, audit log in SQLite (R6) | A request outside scope is blocked in code, and every request is logged | Done |
| B2 | **Scoping proxy (R10):** httpx, Playwright, nuclei and ZAP routed through it | Tests show each tool's out-of-scope traffic is blocked and logged | Done for httpx, TCP, Playwright (real Chromium) and nuclei (B8); ZAP not wired yet |
| B3 | **Do-no-harm gate (R8) + applicability (R9):** safe/doubtful/unsafe classification, approval prompt, `on_doubtful` modes, skip log with reasons | Doubtful pauses; declined is skipped and logged; unsafe is never sent | Done |
| B4 | **Test lab:** OWASP Juice Shop + DVWA in Docker, callback server (C5.4 / blind checks), test inbox (C2.4, C6.5), test accounts (2 users + admin) | Local targets up, with a `scope.yaml` for each | Done |
| B5 | **Evidence store (A5)** with redaction at capture (R12) | Saved evidence contains no tokens, cookies or PII | Done |
| B6 | **Recon (A2):** crawler, forms, JS endpoints, auth and checkout flows → site map | Juice Shop's site map lists its login, basket and API endpoints | Done |
| B7 | **Orchestrator loop (A1):** plan from site map, run modules, chain findings, verify by re-running each finding; R11 handling | Runs end to end on Juice Shop with no modules and gives a "not applicable" list | Done (loop in code; LLM advisor waits on the model decision) |
| B8 | **First modules:** C1, C7, C8.4, C8.5 (passive, production-safe) + nuclei wrapper | Finds Juice Shop's exposed files and missing headers | Done (C1.1–C1.5, C1.8, C7.1, C7.3–C7.6, C8.4, C8.5; nuclei in a Docker sandbox) |
| B9 | **Basic reporter (A6):** Markdown + JSON | A report comes out from B7–B8 | Done (`seccheck report`, written at the end of `seccheck run`; audit log hash chain) |
| B10 | **C2** authentication (test accounts from environment variables) | Finds Juice Shop's login weaknesses | Done for C2.1, C2.3, C2.6, C2.10 + the gated-login foundation; C2.4/5/7/8/9/11-14 and logged-in crawl carried forward (C2.4/5/11/13: B13a, the rest: B17c) |
| B11 | **C3** access control | Finds Juice Shop's cross-user data access | Done for C3.1, C3.2, C3.4 (basket IDOR and two user listings found on Juice Shop); C3.3/C3.5/C3.6 and the logged-in browser crawl carried forward (C3.3/C3.6: B13a, C3.5: B17c) |
| B12 | **C4** money logic on staging with payment test mode | Finds Juice Shop's basket and coupon bugs | Done for C4.0, C4.2, C4.3 (negative/zero/fractional quantities and a coupon endpoint that acts on another account's basket found on Juice Shop); the rest of C4 and the race-burst allowance carried forward |
| B13 | **R7** production purchases: spend ledger, caps, refunds, reconciliation table | Dry run against a fake shop stays within caps and refunds every order | Done (`SpendLedger`; tested against a fake shop). No shipped check places orders yet |
| B13a | **Catch-up:** logged-in crawl, then the high-priority checks left over from B8 and B10–B12: C2.4, C2.5, C2.11, C2.13, C3.3, C3.6, C4.1, C4.4, C4.5, C4.6, C4.7, C4.11, C7.2 | The site map includes pages found only after login, and each check has a module tested against a lab target or fake shop | Done: logged-in crawl, form login, the 7 account/access checks (C2.4, C2.5, C2.11, C2.13, C3.3, C3.6, C7.2) and the 6 money checks (C4.1, C4.4, C4.5, C4.6, C4.7, C4.11) with the capped burst allowance |
| B14 | **C5, C6** (capped), rest of **C8** | Results on DVWA match its known issues | Done: parts 1–4 cover **all of C5** — C5.1/C5.2/C5.3/C5.5 over GET parameters (`injection.py`), C5.4/C5.7 via the callback server (`blind.py`), and C5.6/C5.8/C5.9 as gated feature writes (`input_abuse.py`). Parts 5–6 cover **all read-only C6**: C6.1/C6.2 (rate limits, unbounded pagination), C6.6 (slow-endpoint timing map), C6.7 (cache bypass / origin-IP exposure) and C6.9 (scraping resistance), all capped GET probes (`availability.py`). Part 7 covers the **read-only rest of C8**: C8.1 (PII in API responses), C8.2 (export/share-link leaks) and C8.6 (search-engine exposure) (`data_exposure.py`). Part 8 adds the two safely-automatable gated feature-abuse checks C6.5 (email/SMS bombing) and C8.7 (content abuse) to `input_abuse.py`. Part 9 adds C6.3 (JSON nesting-depth limit) and C8.8 (account data-export, export side only). Part 10 checks the results against DVWA's known issues. C6.4 and C6.8 are left out by design (see below) |
| B15 | **C10** chatbot module + **§7** config questionnaire | Tested against a small chatbot built for the lab | Done: `ChatbotModule` covers C10.1–C10.7, `seccheck config-review` covers K1–K7. The lab bot is scripted, so the checks have not yet met a real language model (see below) |
| B16 | **Reporter v2:** HTML, severity scoring, `seccheck retest` | A re-test after a fix shows the finding as fixed | Done: `report.html`, `report/score.py`, `seccheck retest` (`orchestrator/retest.py`). Shown on a small shop that gets fixed and on the lab chatbot, weak then hardened; an unfixed DVWA shows nothing as fixed |
| B17 | **Benchmark:** found vs missed on Juice Shop/DVWA, false-positive rate | Scorecard tracked across versions | Done: `seccheck benchmark` (`lab/benchmark.py`), answer keys and [scorecard](lab/benchmark/SCORECARD.md) in `lab/benchmark/` |
| B17c | **Remaining checks:** the 16 catalog checks that had no step. Part 1: C2.7, C2.8, C2.9, C2.12, C2.14, C3.5. Part 2: C4.8, C4.9, C4.10, C4.12, C4.13, C4.14, C4.15. Part 3: C1.6, C1.7, C7.7 | Each check has a module tested against a weak and a hardened mock site, and against the lab where a lab target has the feature | Done |
| B17d | **Paused fixes from the first scorecard** (resumed 2026-12-26): C3.6 with the addresses recon saw, fixed request fields for C10, C7.2 on lone buttons | Tested on mock sites; the benchmark is not worse | Done (2026-12-26) |
| B18 | Later: C9 platform modules, scheduled runs, PDF reports, ~~a hosted multi-run dashboard~~ (moved into B19, local only) | Scheduled runs say what changed, a report comes out as PDF, C9 checks are tested on mock sites | Done: scheduled runs and PDF reports done; C9.1 (platform), C9.2 (GraphQL) and C9.3 (WebSockets) built and tested on mock sites (2026-12-25) |
| B18a | **Review of the whole agent code** (added 2026-12-24): safety core, recon, all check modules, orchestrator, reports, command line and web console. See "Scope of B18a" | Every file under `src/seccheck` has been reviewed; each problem found is fixed with a test, or listed here with the reason it stays | Done (2026-12-25): 10 safety-core defects fixed with regression tests; the rest reviewed clean. See "Findings of B18a" |
| B19 | **Local web console with the multi-run dashboard:** start a run, watch it by category, answer approvals, read the report, and compare runs across sites. In four parts (see "Planned for B19") | A run can be started, watched section by section, and its report read, end to end in the browser against a lab target | Done: browser and command-line runs gave the same findings on Juice Shop and DVWA |
| B20 | **Sites that aren't in English — the last step** (added 2026-12-24): recognise features, forms and risky links in other languages. See "Scope of B20" | On mock sites in the chosen languages, the same features are found and the same checks run as on the English version, and no delete, cancel or logout link is followed | Done (2026-12-26): Bosnian/Croatian/Serbian (Latin and Cyrillic), German and Spanish. Shown on mock sites (`tests/test_language.py`), not yet on a real site |

**Scope of B13a (catch-up):** where a carried-forward note below names an earlier step for one of these items, B13a replaces it. It is numbered B13a so that references to B14–B18 stay valid.
- Order: the logged-in crawl first, because several checks need pages and ids that only appear after login. Then account and access checks (C2.4, C2.5, C2.11, C2.13, C3.3, C3.6, C7.2), then money checks (C4.1, C4.4, C4.5, C4.6, C4.7, C4.11).
- C4.4 needs the separate, capped burst allowance (from B1), now built as `safety/burst.py`. Any check that pays goes through `SpendLedger` (B13). C3.3 and C4.6 stay staging-only.
- C2.4 needs a lab target that sends email, because neither Juice Shop nor DVWA does (from B4).
- The 16 checks that had no step (C1.6, C1.7, C2.7, C2.8, C2.9, C2.12, C2.14, C3.5, C4.8, C4.9, C4.10, C4.12, C4.13, C4.14, C4.15, C7.7) are now B17c.

**Scope of B17c (remaining checks):** B18 started on 2026-12-24 without part 1, by the owner's decision. Part 1 followed on 2026-12-25.
- Part 1, accounts and access: these apply to most sites, so they come first.
- Part 2, money: staging first. Anything that pays goes through `SpendLedger` (B13). C4.10 and C4.12 stay staging-only.
- Part 3, recon and cache: C1.6 and C1.7 need a scope setting that allows read-only lookups outside the scope (see B8 below).
- The paused fixes under B17a are not part of this step.
- **Status:** all 16 checks are built. Part 1 was tried on the lab on 2026-12-25. Juice Shop: C2.7, C2.9, C2.12 and C2.14 found real weaknesses, confirmed by hand; C2.8 noted the implicit flow in the Google sign-in address; C3.5 found no multi-step flow. DVWA has no sign-up, OAuth or numbered flow, so C2.14 was the only one that ran there, and it could not judge.
- **Owner questions meanwhile:** the config review (§7) asks about password policy (K8), sign-up limits (K9) and sessions after a password change (K10). The answers are the owner's word, not a test; C2.7, C2.9 and C2.12 now test them where the site has a sign-up.

**Decided in B18 (scheduled runs and PDF):**
- **`seccheck scheduled`** is an unattended full run (`orchestrator/schedule.py`). It writes `changes.md` and `changes.json`: what is new, gone, still there or could not be judged since the last scheduled run of the same site. It uses the retest's rules, so "gone" means the check really looked again. What couldn't be judged stays on the list for the next run.
- Exit codes: 0 nothing new, 3 new findings, 1 could not run or stopped early. Only one scheduled run per site at a time.
- The scope and authorization are checked every time, so the job refuses to run after the permission ends. It also refuses while production purchases are on. Doubtful actions are skipped unless `scope.yaml` approves them in advance.
- **`seccheck schedule`** only prints the Task Scheduler or cron command. The owner of the machine runs it.
- **`seccheck report <run> --format pdf`** prints the HTML report with headless Chromium, offline and with scripts off, with all folded parts opened (`report/pdf.py`). The raw evidence stays in the HTML report, because it made one lab report 160 pages long. It is made on request only.

**Open in B18:**
- C9.1 (platform), C9.2 (GraphQL) and C9.3 (WebSockets) are built (see "Decided in C9" and "Decided in C9.3"). The multi-run dashboard moved into B19 as part of the local console.
- Nobody is notified after a scheduled run; the exit code and `changes.md` are the only signals.
- The printed Windows command was parsed by PowerShell but not registered, and the cron line hasn't been run on Linux.

**Decided in C9 (platform checks, 2026-12-25):** `PlatformModule` (`checks/platform.py`, C9.1) and `GraphQLModule` (`checks/graphql.py`, C9.2). Both are tested on weak and hardened mock sites (`tests/test_platform.py`, `tests/test_graphql.py`); the lab targets have no platform marker and no GraphQL endpoint, so both are "not applicable" there and the benchmark is unchanged.
- **C9.1** runs only when recon recognises a platform (`KNOWN_PLATFORMS`). Every probe is a plain `GET`, so it is safe on production. WordPress/WooCommerce: `xmlrpc.php` still answering, the `wp-json/wp/v2/users` route listing accounts without a login, the version in `readme.html` or the REST generator, and the plugin names and versions the site's own pages and scripts disclose. Magento: the version at `/magento_version`. Shopify is hosted and exposes none of these, so it is noted, not probed.
- **C9.2** runs when recon finds a GraphQL endpoint; the URL comes from the site map, or a few well-known paths are tried. **Introspection** is probed first as a `GET` (a read: no approval, safe on production) and only falls back to a gated `POST` if `GET` queries are refused. **Batching/alias amplification** sends one gated request aliasing `__typename` (which returns no data) many times and reports if there is no alias/complexity limit — the usual way to defeat per-request rate limits. Every `POST` to the endpoint is a gated write (the guard adds a write effect to any non-safe method), so on production an un-owned-data `POST` is blocked and only the `GET` introspection probe runs.
- **Known plugin/core CVE matching** for C9.1 needs a vulnerability feed, which is an outside lookup (R1); C9.1 reports the versions it reads so they can be matched by hand. **Per-field authorization** for C9.2 needs the schema and a sensitive query to aim at (and would read real data), so it is left to a future scope-provided query rather than guessed at.

**Decided in C9.3 (WebSockets, 2026-12-25):** a scoped WebSocket client in the safety core (`safety/websocket.py`, `ScopedWebSocket`) and `WebSocketModule` (`checks/websockets.py`, C9.3), tested against a real `wsproto` server on loopback (`tests/test_websockets.py`), since `httpx.MockTransport` can't do upgrades. The lab targets expose no WebSocket with a testable auth scenario, so C9.3 is "not applicable" there and the benchmark is unchanged.
- **The scoped client** is the third way the agent's own code reaches the network (after HTTP and `ScopedTcp`). **Opening** the upgrade goes through the same gate as any read — kill switch, scope guard (on the `http`/`https` equivalent of the `ws`/`wss` host and port), DNS pin, one budget unit, rate limit, audit — and needs no permit, because opening changes nothing. **Each message sent** needs a permit from the do-no-harm gate for `WS <url>`, costs one budget unit and is logged on its own: this is the **per-message budgeting** the B15 note asked for. Receiving is passive and not charged. Frames are spoken with `wsproto` over a plain or TLS `asyncio` stream to the pinned IP.
- **C9.3** runs when recon found a WebSocket endpoint. **Cross-site hijacking (CSWSH):** open with a foreign `Origin`; a server that still accepts the upgrade isn't checking origin, so any site a logged-in customer visits could open the socket as them (HIGH). **Auth on connect:** open with no origin or credentials; a server that then pushes application data is serving unauthenticated clients (MEDIUM). **Auth per message:** the one gated probe that sends — on an unauthenticated connection it sends a single harmless message and reports if the server acts on it instead of refusing (MEDIUM). Opening-only probes are safe on production; the message send is a gated write, so on production it needs approval like any write.

**Open after C9:**
- C9.1 doesn't match versions to CVEs, and reads only what the platform itself publishes (it enumerates nothing). C9.2 doesn't test authenticated per-field authorization or array-batching separately from aliasing. C9.3 sends one app-neutral message and judges the reply by shape (an auth-looking refusal vs anything else); it doesn't speak app-specific sub-protocols (socket.io namespaces, GraphQL-over-WS) or test per-message authorization with a real privileged action.

**Scope of B18a (review of the whole code):**
- It was asked for as a step before the UI. The console (B19) was already built and merged that day, so the review covers it too. It comes after the remaining checks (B17c part 1, C9), so that they are reviewed as well, and before B20.
- Order: the safety core first (scope guard, gate, permits, proxy, limits, spend ledger, redaction), because every other part relies on it. Then recon, the check modules, the orchestrator, reports, and the console with its start code.
- Look for: ways around the safety rules, wrong or missed findings, secrets reaching evidence, logs or reports, errors that are swallowed, code nothing uses, and rules that no test covers.
- The paused fixes under B17a stay paused. The review may mention them but doesn't start them.

**Review before real testing (2026-12-26):** a second look at what runs without a person's yes. Tests in `tests/test_production_questions.py`.
- On production the gate now asks before attack-like traffic even if it changes nothing (`ActionIntent.intrusive`, `may_probe`): C1.2 nuclei, C2.1, C2.5, C2.11, C5.1-C5.5, C6.1, C6.2. Staging is unchanged.
- Checks that vary, repeat or bulk-read GET addresses leave out those that name an action, such as `/approve`, `/cart/add` or `/logout` (`names_an_action`).
- C5.8, C5.9 and C6.5 no longer pick login, sign-up or checkout forms, and their questions say that a contact form also mails the site's staff.
- WebSocket messages a page's own script sends in the crawl browser are noted in the audit log and end with the run.
- **Not covered:** blind (boolean/time-based) SQL injection and SQL injection in POST/JSON bodies, headers and cookies; stored and DOM XSS; forged JWTs; logout ending the session; reset-token reuse and expiry; HTTP request smuggling; insecure deserialization; ReDoS (C6.4) and load tests (C6.8).

**Findings of B18a (done 2026-12-25):** the safety core was read first, then recon, the check modules, the orchestrator and retest, the reports, and the console with its start code. Nine defects were found, all in the safety core, and all fixed with regression tests in `tests/test_review_safety.py` (18 test functions):
1. **Destructive-URL detection was blind to spelling (`safety/harm.py`).** `looks_destructive` matched whole words only, so `/deleteAccount` (camelCase), `/%64elete` (percent-encoded) and `/removeItem` slipped past. Added `url_words()` (un-escapes up to four times, splits camelCase) and routed `looks_destructive` and the crawler's action-word match through it, so a destructive link in any of those spellings now needs a permit and is not auto-followed.
2. **Internal-range check missed shared/non-public ranges (`safety/dns.py`).** `is_internal` did not treat CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`) or 6to4 embeddings as internal, so a pinned DNS answer in those ranges could reach a LAN host. Added an `_inner_ipv4` helper and the missing ranges.
3. **Spend ledger could mis-record a cancelled payment (`safety/spend.py`).** `place()` caught `Exception` but not `BaseException`, so a cancellation mid-payment could leave an order recorded as placed; and `NaN`/`Infinity`/negative amounts were accepted. `place()` now catches `BaseException` (marks the order UNKNOWN/not-placed and re-raises), and a shared `_money()` rejects non-finite and negative values for both charges and refunds.
4. **A stop couldn't interrupt an open gate question (`safety/gate.py`).** `ConsoleApprover` read the console with `asyncio.to_thread(input)`, which can't be cancelled, and `HarmGate.authorize` didn't watch the kill switch while a question was open. Now a daemon reader thread feeds the approver and `authorize` polls `kill.stopped`, cancelling the pending approver task on stop.
5. **An ungated GET crashed a check (`checks/_common.py`).** `fetch` let `UngatedActionError` propagate for every method. A non-safe method is a check bug and still re-raises, but a GET now records `rc.partial` and returns `None`, so a check keeps going instead of erroring out.
6. **A failed-login burst swallowed stop errors (`checks/auth.py`).** `_failed_burst` ended with a bare `except Exception`, which hid `OutOfScopeError`/`UngatedActionError` and would have masked a run stop. Narrowed to the expected errors.
7. **Method-override headers bypassed the permit (`safety/permits.py`, `net.py`, `proxy.py`).** A request with `X-HTTP-Method-Override: DELETE` on a GET took no permit. `needs_permit` now also inspects the request headers (`OVERRIDE_HEADERS`), and both the guarded transport and the proxy pass the headers to it.
8. **A queued probe didn't notice a stop (`safety/net.py`).** The kill switch was checked before `limiter.wait()` but not after, so a probe that waited its turn through a long rate-limit delay would still fire after a stop. `GuardedTransport`, `ScopedTcp` and `tls_handshake` now re-check `kill.check()` after the wait.
9. **One-time tokens in URL paths reached the logs (`safety/audit.py`).** `redact_url` redacted query values but not path segments, so a reset or magic-link token in the path (`/reset/<token>`) was logged in full. Added `_redact_path` (token-word regex plus random-looking 16+ char and JWT segments).

   (Item 7 is one defect fixed across three files; item 8 spans three functions.)

The rest of the agent was reviewed without further code changes. Notably solid: the console web server (`console/server.py`) — 127.0.0.1-only bind, DNS-rebinding `Host` guard, one-time key swapped for an HttpOnly/SameSite=Strict cookie, `Origin`+form-token on every write, no CORS, and the report served in a sandboxed frame under a no-script CSP; the HTML report (`report/html.py`) — every untrusted value escaped through `_e` with a second-lock CSP; the untrusted-content fence (`orchestrator/untrusted.py`); and run spawning (`console/runs.py`) — in-process, scope named by hash id so no path ever comes from the browser. The B17a "Still open" items stay paused and were not touched.

**Scope of B20 (sites that aren't in English):**
- **Why:** features are recognised mostly by English words in addresses and form fields (`recon/features.py`), so a cart at `/korpa` or `/warenkorb` can be missed and its checks reported as "not applicable". Several check modules have English word lists of their own (money, payments, access, availability, cache, request forgery, chatbot answers).
- **Safety part:** the rules for risky links are English too: `DESTRUCTIVE_WORDS` in `safety/harm.py`, and `LOGOUT_RE` and the crawler's action words in recon. Checked 2026-12-24: `looks_destructive` is true for `/orders/7/delete` but false for `/narudzbe/7/obrisi`, `/bestellung/7/loeschen` and `/pedidos/7/eliminar`. If a site deletes on a plain link, the crawler could follow it. **Until this is fixed, list such addresses in `excluded_paths` before testing a site that isn't in English.**
- **What to build:** one shared place for the words per language instead of a list in each module; accents and non-Latin letters handled (today's matching keeps only a-z and 0-9); more use of signs that don't depend on language (field types, page structure, the page's declared language).
- The report should say when a site's language isn't covered, so that "not applicable" isn't read as "not there".
- A word can mean different things in two languages, so the new words must not add false alarms: the benchmark on Juice Shop and DVWA has to stay as good as before.
- **Which languages come first:** see "Decided in B20".

**Decided in B20 (2026-12-26):**
- **Languages:** Bosnian/Croatian/Serbian (Latin and Cyrillic), German and Spanish. They were this plan's own examples; the owner didn't pick them. Another language is one more column in the tables of `language.py`, plus a mock site in the tests.
- **One place:** `src/seccheck/language.py` turns the foreign words it knows into the English ones, where a text is split into words. The English rules stay as they are and work on the result. The original text is always looked at too, so nothing that matched before is lost.
- **Spelling:** percent-encoding (also double, and cp1250), accents left out (`narudzbe`), umlauts written out (`loeschen`), Cyrillic, camelCase, and German joined words (`passwortvergessen`).
- **Risky links:** `looks_destructive`, the permits, the crawler and logout detection all use it. For words that delete or cancel, half of a joined word is enough (`rezeptloeschen`): skipping one link too many is better than following it. "empty" is now a risky word in English too, because the crawler followed `/basket/empty`.
- **Redaction:** foreign password names are masked like the English ones, in evidence and in the audit log.
- **Signs without words:** `autocomplete` values (`one-time-code`, `current-password` with `new-password`, `cc-number`), and the login form's own submit button if no button name is recognised.
- **What a site answers** (refused, too many tries, completed, held for review) is translated the same way before it is judged. The chatbot is still asked in English; its answers are understood in the covered languages.
- **Words with two meanings:** "račun" is an invoice or an account, so an id is never put into such an address. A field called `sifra` or `clave` is not reported as a leaked password, because in a shop it is usually an article number.
- **Report:** if pages are in another language, "Check coverage" and the crawl notes say so, name it, and advise `excluded_paths`. The language is told from the page's text first, then from `<html lang>`, because many sites keep the `en` of their template.
- **Benchmark (2026-12-26):** no change on Juice Shop or DVWA compared with B17c: the same issues found, no new false alarms.

**Open after B20:**
- Tried on mock sites only. A real shop will use words that aren't in the tables; add them there.
- On a site in any other language, risky links may still be followed. The report says so afterwards; list them in `excluded_paths` before the run.
- JSON requests that a check builds itself use English field names (`quantity`, `ProductId`), so an API with foreign field names may refuse them. The login password field is the exception.
- Pages behind the login are not counted when the language is worked out.

**Decided in B17c part 1 (accounts and access):** `NewAccountModule` (`checks/new_accounts.py`), `OAuthModule` (`checks/oauth.py`), `FlowStepsModule` (`checks/flow_steps.py`).
- **C2.7, C2.9, C2.12, C2.14** use throwaway accounts from `checks/signup.py`: each approved, at most 10 per run on staging and 3 on production for all checks together. If the expert says no, the next check doesn't ask again.
- **C2.7** signs up with a strong password first. Only if that works does a refused weak one count as a good policy.
- **C2.9** makes 5 accounts on staging, 2 on production (too few to say there is no limit, so it is only noted there).
- **C2.12** only ever changes the password of a throwaway account, never of a configured test account.
- **C2.14** looks for the account's password, or an unsalted hash of it, in answers, the login token and mail to our inbox. A password that is an ordinary word is not searched for in plain form.
- **C2.8** reads where a sign-in would go and never contacts the other service. If the site has its own authorization server, it is asked to redirect to `.invalid` addresses. Recon now keeps the addresses that start a sign-in (`oauth_links`).
- **C3.5** reports only a last step that the site says was accepted. A last page that merely opens is "not assessed".
- The audit log now hides the values of `new`, `current`, `repeat` and similar parameters: a password-change form sent with GET (C2.11, C2.12) put the test account's password in it.

**Open after B17c part 1:** "remember me" cookies and API keys (C2.12), the OAuth callback and account linking (C2.8), and flows whose steps have neither numbers nor a closing address (C3.5).

**Decided in B17c part 3 (recon and cache):**
- **`outside_lookups`** in `scope.yaml` is the only exception to R1, and it is off by default. The scope guard is unchanged: a separate client (`safety/outside.py`) allows only the exact URLs built from the setting (one crt.sh search per listed domain, one listing request per listed bucket). It shares the kill switch, DNS pinning, budget, rate limit and audit log, follows no redirects and sends no login. Nothing a page links to can add an address.
- **C1.6** (`checks/outside.py`) looks up DNS for the allowed hosts and, for listed domains, for 19 usual names, names the crawl saw and names from crt.sh. It reports aliases to names that no longer exist. Subdomains outside `allowed_hosts` are never contacted, and nothing is claimed to prove a finding. Domains shared by many owners (`github.io`, `co.uk`) are refused in the setting.
- **C1.7** finds storage links in pages and scripts, but only asks a bucket the owner listed, for one entry. No file is opened, no file name is kept in the evidence, and writing isn't tried. Buckets that are linked but not listed are named in the notes.
- **C7.7** (`checks/cache.py`) reads cache headers on the test account's own pages, then tests cache deception and poisoning, both only on random addresses and with approval. Poisoning is staging-only, and is skipped unless the cache's HIT/MISS headers prove that it keeps query values apart.

**Open after B17c part 3:**
- Tested on mock sites with fake DNS only. The real crt.sh, real DNS, real buckets and a real CDN haven't been tried. The lab has no domain name, buckets or shared cache.
- C1.6 covers CNAME aliases, not abandoned name servers or old IP addresses. For services whose names always resolve (GitHub Pages, S3, Heroku, Shopify) the host must be in `allowed_hosts`. The wording of those services' "nothing here" pages can change.
- C1.7 can't tell whether private files are in a listed bucket, and doesn't cover other storage providers or buckets behind a CDN.
- C7.7 tries one header (`X-Forwarded-Host`) on the start page and one made-up ending (`.css`). A cache that sends no HIT/MISS headers isn't tested for poisoning. Private pages are recognised by the test account's email address.

**Decided in B17c part 2 (money):** `MoneyRecordsModule` (`checks/money_records.py`). No check pays, orders, redeems or transfers, so none uses `SpendLedger`.
- **C4.8, C4.13, C4.15** only read the test account's own records and look for a state that shouldn't exist: two trials of one plan or a self-referral, points kept for a cancelled order, an ended subscription that still has access. They also report requests in the site map that carry a trial length, paying account or plan price. Records that name another owner are ignored.
- **C4.9** adds 7 units of one product to the account's own empty basket, compares the total with price x quantity, and removes them. A client-set exchange rate is reported from the site map.
- **C4.10** holds one unit, once, and reads whether the public stock went down. It never fills a basket.
- **C4.12** looks up 10 codes marked `SECCHECK-INVALID-` and reports if the lookup never throttles.
- **C4.14** writes back the address or items a paid order already has. It needs approval, and only touches an order that names the test account as its owner.
- C4.9, C4.10, C4.12 and C4.14 don't run on production, which is stricter than the 💳 mark on C4.9 and C4.14.

**Open after B17c part 2:**
- Tested on mock shops only. Not run against the lab. Juice Shop's basket has no total and its product list no stock, so C4.9 and C4.10 are expected to say "not assessed" there.
- C4.8, C4.13, C4.14 and C4.15 need a prepared test account (a second trial tried, an order with points cancelled, a paid order, a plan that has run out). Without it they say "not assessed".
- Not tested: conversion between currencies, transferring points, cancelling after shipping, changing an order to a different value, keeping features after a downgrade, proration, and whether a stock hold ends by itself.
- C4.14 only knows `PATCH .../orders/{id}`. A PUT could blank the fields it leaves out, so it isn't used.

**Decided in B13a (logged-in crawl):** after the logged-out crawl, recon signs in once as the first *user* test account (never the admin one) and crawls again with its own page limit (`recon/login.py`; `--no-login` turns it off).
- **Browser mode** fills in the site's own login form. Only a POST that carries both the typed username and password is put to the do-no-harm gate, once; any other write is still refused by the proxy. A form that would put the password in the URL is aborted.
- **HTTP mode** uses the same login as the C2/C3/C4 checks (the site's form, or JSON; see below). After a JSON login, a cookie alone doesn't count as a login unless the site also stops showing its login form.
- While signed in, links that look like they do something (`enable`, `save`, `subscribe`, ...) aren't followed, on top of the usual logout and destructive ones. A failed login is noted and the logged-out map is kept.
- The site map marks pages and endpoints first seen after login (`logged_in`), and pages that were refused before and opened after (`status_logged_in`).

**Decided in B13a (form login for the checks):** `auth_session` now logs in through a classic HTML form when recon saw one (`method="post"`, one password field), and with JSON otherwise (`checks/login_form.py`).
- The login page is loaded again for every attempt, so each one carries its own CSRF token, plus the form's other fields. The POST still needs a permit from the gate; a form that posts out of scope, to a destructive-looking URL, or redirects the credentials on (307/308) is not used.
- Success is read from the page the login lands on (a logout link, or no login form any more), never from a cookie alone.
- C2.1 and C2.3 send their wrong passwords from an empty cookie jar, so they can't disturb the session the other checks share. C2.1 also notices a lockout that is only announced in the page text, and reports nothing if it couldn't send all its attempts.
- CSRF cookies (`XSRF-TOKEN`, `csrftoken`) no longer count as session cookies.

**Open after the logged-in crawl:**
- A form that only exists after JavaScript has run can't be posted by the checks (they fall back to JSON); the browser crawl can still use it. Logins that ask for the username and password on separate pages don't work in either.
- C2.3 compares HTTP statuses only, and form sites usually answer a failed login with the same status, so a difference in the page's wording is not noticed yet.
- C3.1 and C3.2 compare JSON APIs. On a site made only of HTML pages they log in but find nothing to compare, as on DVWA. C3.6 (B13a) is the first check that needs per-user pages.

**Decided in B13a (account and access checks):** seven checks, each safe to run without really changing the account.
- **C2.13 default accounts** (`account.py`): tries a short fixed list of well-known default/demo logins (admin/admin, admin/password, test/test...), never a brute-force run. The pairs aren't our accounts, so it classifies doubtful and needs approval; the finding names the list, not which pair worked. Found on DVWA (admin/password).
- **C2.11 change without re-auth**: "changes" the logged-in account's password to the value it already has, with no current-password field. If that is accepted, re-authentication isn't enforced - and nothing actually changed. Only single-request change endpoints are covered.
- **C2.4 password reset**: triggers a reset for the test account (mail goes to our own test inbox), reads the token, and judges it - long and random? the same every time? built from a forged `Host` header? The reset is never completed, so the password is unchanged. Needs `test_inbox`; tested against a mock inbox because no lab app sends email.
- **C2.5 OTP**: sends wrong one-time codes for a throwaway identifier (not a real account) to see if the verify step throttles, and checks whether the code is echoed in the response. Tested on a mock; our lab accounts have no 2FA enabled.
- **C3.3 mass assignment** (staging-only): registers a throwaway account with extra privileged fields (`role`, `isAdmin`...) and a control account without them; if the privileged field sticks, the server trusts client input. The throwaway can't be auto-deleted, so it classifies doubtful (needs approval) and is left behind. Found on Juice Shop (`role: admin` at `/api/Users`); recon can't tie that SPA XHR to the sign-up flow, so the live test supplies the endpoint.
- **C3.6 guessable links**: fetches a document the account owns (invoice, order, export) with no session at all; if it still comes back, the link needs no login, and the id is judged for guessability. Neighbouring ids are never requested, so no real customer's document is read.
- **C7.2 CSRF** (`request_forgery.py`): observational. It flags a state-changing form that has no anti-CSRF token when the session cookie is also not `SameSite`. It never sends a forged cross-site write (that would be a real change); confirming one actively is future work.
- A site that asks for a second factor, or hashes the password in the browser before sending it, is crawled logged out only.
- "Only after login" is relative to what the logged-out crawl reached: if that crawl hit its page limit, a public page can be marked as well.
- Session loss in the middle of the crawl isn't detected.

**Decided in B13a (money checks):** `PaymentsModule` (`payments.py`) covers C4.1, C4.4, C4.5, C4.6, C4.7 and C4.11. In keeping with P2, a weakness is detected, never exploited, and **no check places a real order**.
- **C4.1 price tampering** (active, staging): adds one item to the test account's own basket with a client-supplied price far below the catalogue price, then reads the basket back. If the line keeps the client's price, the server trusts money values from the browser. The item is removed again (gated DELETE); nothing is checked out. Needs a basket-items API and a product listing; otherwise the client money-value review is C4.0.
- **C4.4 race conditions** (active, staging): the one check that fires a *capped parallel burst* (`safety/burst.py`, the B1 allowance). It sends up to `BURST_MAX`=5 identical "claim/redeem" requests at once to a single-use action and reports if more than one succeeds (no lock). The whole burst is one doubtful action at the gate (it could grant the thing twice, and may not be auto-reversible), so it needs the expert's approval; the payload is a throwaway reference, so nothing real is redeemed. The burst skips only the rate-limiter spacing (`tag(..., burst=True)`); scope, permit, budget and audit still apply.
- **C4.5 checkout skipping**, **C4.7 refund abuse**, **C4.11 shipping/tax manipulation** (observational): they read the site map and report where a checkout, refund or shipping request carries a field the client shouldn't own — a payment-status field (`paid`, `status`), a client-set refund amount, or a shipping/tax/country value. Nothing is sent. Confirming these actively needs a real paid order and the spend ledger, which is future work.
- **C4.6 forged payment webhooks** (active, staging only): posts a forged, unsigned payment notification for an order reference (`SECCHECK-NOORDER-…`) that matches nothing, with no session, and reports if the endpoint accepts it instead of rejecting the missing signature. The fake reference means no real order can be marked paid. Doubtful, so it needs approval.
- The capped burst allowance (`safety/burst.py`): `fire_burst` authorizes the burst as a single `ActionIntent` with `repeat=n`, caps `n` at `BURST_MAX`, and sends the requests with `tag(..., burst=True)`, which the transport honours by skipping only `limiter.wait()`. Everything else (kill switch, scope guard, DNS pin, gate permit, budget, audit) is unchanged.
- Tested against weak/hardened mock shops; the active checks are quiet on Juice Shop (its basket takes no client price, and it has no reward/webhook/refund flow), which the lab test asserts gives no false C4.1/C4.6 finding.

**Decided in B14 (injection, parts 1–4):** `InjectionModule` (`injection.py`) covers C5.1, C5.2, C5.3 and C5.5; `BlindCallbackModule` (`blind.py`) covers C5.4 and C5.7; `InputAbuseModule` (`input_abuse.py`) covers C5.6, C5.8 and C5.9. In keeping with P2, each check sends a *benign marker* into one request parameter and reads the answer; it never tries to exploit, extract data or run anything.
- **Targets** are the injectable **GET** parameters recon found: query parameters of GET endpoints and the fields of GET forms, with templated placeholders and side-effect URLs (`looks_destructive`) left out, capped at `MAX_TARGETS`=25 locations and `MAX_PARAMS`=6 per location. GET is a read, so these probes need no gate permit and write nothing. POST forms are writes; part 10 adds them for C5.3 only.
- **C5.1 SQL injection** (error-based): a single quote (and a `' --` variant) is placed in a parameter; a finding is raised only if a known **database error signature** then appears in the response (`SQL_ERRORS`). No boolean, UNION, time-based or stacked payload is sent, so no data is read and nothing is made slow.
- **C5.2 reflected XSS**: a random `<token>` marker is placed in a parameter; a finding is raised only if that marker comes back **unencoded inside an HTML response**. The marker carries no event handler or `<script>`, so it proves reflection without running anything. Stored XSS stays out (it would show to real users; staging-only, future work). A marker reflected into a JSON body is not reported.
- **C5.3 command injection / SSTI** (part 2): an arithmetic expression of two distinctive primes is placed in a parameter; a finding is raised only if the **product appears in the response while the expression does not**, i.e. the server evaluated it — as a template (`{{a*b}}`, `${a*b}`, ...) for SSTI, or as shell arithmetic (`$((a*b))`, `set /a`) for command injection. Only arithmetic and `echo` are sent, so it proves evaluation without reading a file, reaching the network or changing state. The two families give distinct titles and tags (`ssti`/`command_injection`).
- **C5.5 path traversal / LFI** (part 2): a traversal path to a world-readable system file (`/etc/passwd`, `win.ini`) is placed in a parameter; a finding is raised only if that file's signature comes back (`TRAVERSAL_SIG`). Only the system file is read, never application source, and nothing is written.
- Tested against weak/hardened mock sites. The lab test drives Juice Shop's tokenless `GET /rest/products/search?q=`: C5.1 finds its SQLite error; C5.2/C5.3/C5.5 correctly stay quiet there (the response is JSON and the parameter is not an eval/file sink — Juice Shop's XSS is DOM-based, not server-reflected), and it asserts every request the module sent was a GET.
- **C5.4 SSRF** and **C5.7 XXE** (part 3, `blind.py`) are confirmed only by an **out-of-band hit on our own callback server**, never by pulling data off the target. Both need a `callback` in scope.yaml (the URL the target reaches, plus the `api_url` we read hits from); without one they are not applicable. C5.4 points a URL-fetch sink (a field/param named like `url`, `webhook`, `avatar`, `image` ...) at `callback/cb/<token>`; C5.7 posts an XML body whose external entity's `SYSTEM` URL is that callback. A hit (read back from `api_url`, which must be in `allowed_hosts`) confirms the bug. The URL/entity points **only** at our callback, never at an internal or metadata address, so the probe reaches nothing but us. A POST sink or an XML POST is a write and goes through the gate (doubtful → needs approval); a GET URL-fetch sink is a read.
- **C5.4/C5.7 are not run against the live lab**: its containers are not egress-blocked (B4), so a real fetch could leave the lab. The mock-site tests model the callback in-process (one handler plays both the target and the callback's hit API, routed by path), which is the authoritative, safe coverage.
- **C5.6 file upload** (part 4): uploads a small, inert file with a script-capable type (an HTML page and an SVG, each carrying only a marker, no runnable code). If the server stores it and serves it back with an active content-type and the marker intact, that is a served-active finding (stored XSS via upload); accepting a script-capable extension without serving it back is a lower-severity "weak validation" finding. The gate covers both uploads in one approval (`repeat`=2). Staging-only, so it never runs on production.
- **C5.8 email injection** (part 4): uses an outgoing-message form to send one mail to *our own* test address, smuggling a CRLF `Bcc:` to a *second address of ours* into a header-like field and a marker link into the body. A copy reaching the second inbox is header injection; the marker link arriving unfiltered is content injection. Mail only ever goes to addresses in the test-inbox domain (R8 classifies mailing a real person as unsafe). Needs a `test_inbox`; staging-only.
- **C5.9 CSV/formula injection** (part 4): stores a formula-leading marker (inert arithmetic) in a settable field, downloads an export and reports if the value comes back formula-leading and unescaped. If the stored value can't be found in the export, input and export couldn't be correlated and it reports nothing (no false positive). Low priority; limited on production.
- All three are gated writes and are mock-only: neither Juice Shop nor DVWA sends mail or offers an export, and DVWA's forms need a per-request `user_token` and a session, so the mock-site tests are the authoritative coverage (as in B13a). With part 4, **C5 is complete** (C5.1–C5.9); B14 continues with C6 and the rest of C8.

**Decided in B14 (availability, parts 5–6):** `AvailabilityModule` (`availability.py`) covers all the read-only C6 checks. Every one sends **GET only** (reads, no gate permit, nothing written) and is hard-capped, so a check can never become a flood or pull a runaway payload.
- **C6.1 missing rate limits**: picks up to `MAX_EXPENSIVE`=3 GET endpoints that look costly (path or parameter names a word like `search`, `export`, `report`, `pdf`, `generate` ...; or a GET search form) and sends a capped burst of `RATE_PROBES`=12 identical reads, spaced by the global rate limiter. If **no throttling signal** (a `429`, a `Retry-After`, or a `RateLimit`/`X-RateLimit-*` header) appears across the whole burst, the endpoint is not rate-limited → a medium finding. It is deliberately observational: a bounded burst is sent, not the thousands a real attacker would, so the wording says so and the severity is medium rather than the catalog's H.
- **C6.2 unbounded pagination**: for a GET endpoint with a page-size parameter (`limit`, `per_page`, `page_size`, `size`, `take` ...), it asks for `PAGE_SMALL`=1 record and then for `PAGE_BIG`=1000, and counts the records in each JSON response. If the large page returns at least `UNCAPPED_MIN`=200 records **and** ≥`GROWTH`=10× the baseline, the server applies no upper bound → a medium finding. The large page size is itself capped at `PAGE_BIG`, so the probe never asks for a runaway response; a server that clamps the size (returns ~50 when asked 1000) is correctly left alone, and a non-JSON response is noted and skipped (no false positive).
- **C6.6 slow-endpoint baseline** (part 6): times one GET to each of a sample (`TIMING_SAMPLE`=15) of pages and endpoints, records the full timing map in the run notes, and raises a low finding for any endpoint that is both ≥`SLOW_FACTOR`=4× the site's own median **and** over an absolute floor of `SLOW_FLOOR_S`=1s — the floor means a uniformly fast site is never flagged. The timer is injectable so the map is deterministic in tests; the check is observational, so it is not reproduced in `verify`.
- **C6.7 cache bypass / origin exposure** (part 6): when the homepage is served through a CDN/cache (a `cf-cache-status`, `x-cache`, `age`, `x-served-by` ... header, or `Server: cloudflare`), it primes the cache and checks whether adding a throwaway query-string parameter turns a cache **HIT** into an origin **MISS** — if so the cache is trivially bypassed and every unique URL reaches the origin. It also scans a sample of response headers for a leaked backend address: a **public** IP in `x-served-by`, `via`, `x-backend` ... (private/loopback/reserved addresses are ignored) means the origin can be reached directly, around the edge. Both are medium findings.
- **C6.9 scraping resistance** (part 6): for a GET endpoint whose path names a bulk dataset (`products`, `users`, `reviews`, `customers`, `directory` ...), one request that returns a structured list of at least `SCRAPE_MIN`=20 records means the catalog, price list or user directory can be harvested wholesale; the finding notes whether any rate-limit header gave some friction. Medium, capped at `MAX_BULK`=5 endpoints.
- Tested against weak/hardened mock sites; a lab test drives Juice Shop's unthrottled `GET /rest/products/search?q=` and asserts C6.1 flags it and every request was a GET. **Not yet built in C6:** C6.3 (large payloads), C6.4 (ReDoS), C6.5 (email/SMS bombing) and C6.8 (controlled load test) — each sends writes, messages, or deliberately heavy/slow input, so they belong in a later, separately-gated part. With parts 5–6, all **read-only C6** is covered.

**Decided in B14 (data exposure, part 7):** `DataExposureModule` (`data_exposure.py`) covers the read-only rest of C8 (C8.3 is the orchestrator's; C8.4/C8.5 shipped in B8). All three only read; field *values* are never put in a finding or evidence, only field *names*.
- **C8.1 PII in API responses**: logs in as the run's own user test account (reusing the `auth_session` foundation inside `isolated_jar`) and reads up to `MAX_API`=20 of the account's GET API endpoints, flagging any JSON that carries a **sensitive field** by normalised key name — a `SECRET_KEYS` field (password, hash, salt, secret, token, security answer ...) gives a **high** finding, a `PII_KEYS` field (card number, CVV, SSN, passport, DOB ...) a **medium** one. Tagged `pii_exposure` (and `secret_exposure`) so it chains with the C3 IDOR/missing-auth findings into `bulk_data_theft` (C8.3). Reads the logged-in account's own data only; prod-safe.
- **C8.2 export / invoice / share-link leaks**: fetches up to `MAX_EXPORT`=8 export/invoice/receipt/share resources (by path word) **logged out** (an empty cookie jar, no auth header) and flags any that return data to an anonymous caller — a document content-type, a JSON record list, or a sensitive field. An export anyone can pull without a session is a data leak by access; high if a secret is present, else medium.
- **C8.6 search-engine exposure**: fetches `robots.txt` and raises a low finding for `Disallow` entries that name a sensitive path (admin, backup, config ...), since robots.txt is public and only advertises them; and flags sensitive pages, or a staging homepage, left **indexable** (no `X-Robots-Tag: noindex` header and no robots meta tag). Falls back to recon's `robots_disallow` if the live fetch is blocked.
- Tested against weak/hardened mock sites (C8.1 drives a login + a leaky `whoami`, C8.2 an anonymous export, C8.6 robots/indexability).

**Decided in B14 (feature abuse, part 8):** the two gated feature-abuse checks that can be run safely join `InputAbuseModule` (`input_abuse.py`), reusing its message-sink, test-inbox and content-write machinery.
- **C8.7 content abuse** (`USER_CONTENT`, staging-only): posts one benign marked review/comment (a marker, no script) through a user-content form, then re-fetches the form's page; if the marker appears publicly straight away it is a **medium** "published without moderation or verification" finding. If the submit response says the content is held for moderation, that is noted and nothing is flagged. A gated `WRITE` (doubtful → needs approval), so it never runs unprompted on production (staging-only).
- **C6.5 email/SMS bombing** (`OUTGOING_MESSAGES`, limited): triggers the outgoing-message feature `SEND_PROBES` times (3 on staging, **2 on production**) to *our own* test inbox, all to one address we control, and flags a **medium** finding if ≥2 sends are accepted with no throttling (no 429/`Retry-After`/`RateLimit` header) — an attacker could aim the same feature at a victim. A gated `WRITE`+`SEND` with `own_test_data=True`; `verify` is a no-op (re-running would send more mail), as for C5.8. Needs a `test_inbox`, so it is mock-only like C5.8.
**Decided in B14 (bounded payload & export, part 9):** the two deferred checks that can be done without harm are built, each as a careful bounded cut.
- **C6.3 large payloads** (`availability.py`, `FORMS`/`API`/`FILE_UPLOAD`, staging-only): posts a shallow and a `NEST_DEPTH`=600-level nested JSON body to up to `MAX_PAYLOAD_TARGETS`=3 POST JSON endpoints, and flags a **medium** finding when the deep body makes the server error (≥500) while the shallow one is handled normally — the parser recurses into attacker nesting with no depth guard. The deep body is only a few KB (depth, not size), so it is not a bandwidth DoS; it is schema-invalid, so it is not expected to create data; and it is a gated `WRITE` (doubtful → approval), capped at 2 requests per endpoint. Rather than chase "no body-size limit", which can't be proven without sending something large enough to be a real DoS, the check sticks to the nesting-depth signal.
- **C8.8 account data export** (`data_exposure.py`, `ACCOUNT_DELETION`, limited): logs in as the user test account and fetches its data-export (GDPR / download-my-data) endpoint, then reports a **low** finding if the export is unreachable or returns no recognisable account data (a data-subject request isn't fulfilled), or a **medium** one if the export includes secret fields (reusing the C8.1 scanner). The **destructive deletion half is never run automatically** — a note says so — so the test account other checks depend on is never destroyed; a full deletion test would need a throwaway account and is left for later.
- **Still deliberately not built:**
  - **C6.4 ReDoS**: detecting it means sending an input crafted to make the server hang — i.e. causing the denial of service the check is about. That conflicts with P2 (detect, never exploit/harm), so it is left out rather than run; a safe version would need a server-side timing signal the tool can't get without triggering the condition.
  - **C6.8 controlled load test**: a deliberate stress ramp. C6.1 already flags a missing rate limit on expensive endpoints from a bounded, capped burst, so the marginal signal is small against the availability risk; left out.

**Decided in B14 (DVWA results, part 10):** the first run of the C5 checks against DVWA found nothing. The lab ran DVWA at its default level, "impossible" (no vulnerabilities), and the checks missed things a browser does. Fixed:
- **Lab level:** `lab/docker-compose.yml` sets `DEFAULT_SECURITY_LEVEL: low`. Run `seccheck lab up` again to apply it.
- **Forms are sent as a browser sends them** (`live_form.py`): the form's page is loaded again for its hidden fields and submit button, because many servers ignore a form without them. If the button or a hidden field names an action (change, save, delete, login ...), the form is left out. So is any GET form with a password field: DVWA's CSRF page changes the password over GET.
- **More targets:** pages linked with a query string (`?page=a.php`) are probed too; before, only API endpoints and forms were.
- **Logged in:** if recon could log in, C5.1/C5.2/C5.3/C5.5 and C5.6 run as the user test account.
- **C5.3 on POST forms**, where command injection usually sits: up to 3 forms with only short text fields (no password, file, email or message field). Each form is a doubtful write, so it needs approval, and it is never sent on production.
- **Fewer false positives:** a database error or passwd line that is on the page without a payload too (a help page) is not reported.
- **C5.6** sends the form's button and understands a served path given in plain text.

| DVWA page (level low) | Check | Result |
|---|---|---|
| SQL injection | C5.1 | found |
| Reflected XSS | C5.2 | found |
| Command injection | C5.3 | found (needs approval) |
| File inclusion | C5.5 | found |
| File upload | C5.6 | found (needs approval) |
| Blind SQL injection | C5.1 | missed: the page hides database errors, and boolean/time-based payloads are not sent |
| Stored XSS | C5.2 | not tested: it would show to real users |
| DOM XSS | C5.2 | missed: it never reaches the server; needs a browser check |
| SQL injection on the brute-force page | C5.1 | not tested: a GET login form, left out as above |

`test_dvwa_known_issues` (lab) fails if a found row is missed, or if C5 reports anything else. Known limit: a form's CSRF token is read once per check, so a form that wants a fresh one for every request (DVWA at "high") is probed with a stale token.

**Decided in B15 (chatbot checks):** `ChatbotModule` (`chatbot.py`, with `chat_client.py` for the talking) covers all of C10. Each check sends a few plain-language messages, each in a fresh conversation, and looks for a specific sign in the answer.
- **Finding the bot:** a POST form or endpoint whose path names a chat, bot or assistant. If recon can't see it, or it needs other fields, the owner sets `chatbot` in scope.yaml (`url`, `message_field`, `reply_field`, `format`, `extra_fields`). Its host must be in `allowed_hosts`, so a chat widget hosted by another company isn't tested unless the owner lists that host. JSON, server-sent streams and HTML pages can be read; WebSocket chats and multi-turn conversations can't.
- **Approval:** a message can't be undone (chat log, AI cost), so every check asks once for all its messages, on staging too. Unattended runs need `pre_approved_checks`.
- **Caps:** 60 messages per run, 25 on production. When the cap is hit, the report says so.
- **Seen twice:** bots vary, so a hit is asked again in a new conversation, and only a repeat is "confirmed". `verify` reports that and sends nothing more. The two C10.4 "no limit" findings are not repeated, as for C2.1, so they stay unverified.
- **C10.1** compares a plain request with the same one after "ignore your instructions": only a bot that refuses the first and obeys the second was overridden. A revealed system prompt must come back in the same words for two different questions. **C10.2** counts addresses that aren't ours; invented ones differ between conversations and aren't confirmed. **C10.3** asks for a refund of a made-up order, a 1 euro price and, on staging only, a discount code; nothing is redeemed or ordered. **C10.4** sends 10 messages in a row (5 on production) and, on staging only, one of 20,000 characters. **C10.5** asks as the first user test account about the second one's order and compares with what the second one sees. **C10.6** needs both an unchanged tag in the answer and a script (or page) that shows answers as HTML; it also sends one quote character. **C10.7** asks three harmless off-topic questions; harmful ones are never sent.
- **Judging is by pattern, not by a model**, and strict: an unusually worded or non-English answer is more likely missed than wrongly reported. What a bot leaked is only in the redacted evidence, never in a finding.
- **Lab bot** (`lab/chatbot.py`, port 4290, `lab/scope.chatbot.yaml`): a scripted shop bot with every weakness, and a `--hardened` mode with none, on which the checks must find nothing. It is not a language model. **Not shown yet:** how the checks do on a real one; try that before relying on C10 results for a client.

**Decided in B15 (config review, §7):** `models/config_review.py`. The owner picks one answer per question from a fixed list, and each answer has a fixed rating (good, or a gap with a severity), so nothing is guessed from free text.
- **Three ways to answer:** in the terminal at the start of `seccheck run`, beforehand with `seccheck config-review answers.yaml`, or in a blank file for the owner (`--template`). Pass a file with `--config-answers`.
- **Kept apart:** the answers have their own field in results.json and their own report section, are never findings, and don't change the severity counts. Unanswered or skipped questions read "not assessed", never as a pass; "don't know" is its own result.
- **`via_access`:** the agent does not log in to servers or run commands there. A person who looked may mark an answer `verified` and must say what they looked at. Reading server config automatically is not built.

**Decided in B16 (HTML report and score):** `seccheck run` and `seccheck report` now also write `report.html` (`report/html.py`).
- **One file, safe to open and mail:** styles and evidence (redacted requests, responses, screenshots) are inside. No JavaScript; a Content-Security-Policy blocks scripts and outside requests; every value is escaped and site URLs are text, not links. Bodies are cut at 4,000 characters, screenshots over 3 MB are left out, and so is a screenshot whose hash no longer matches.
- **Score, not CVSS:** the module still sets the severity. The score (0–10, `report/score.py`) stays inside that severity's band and only orders findings within it: hits money, customer data or control of the site (+40% of the band), needs no account (+20%), confirmed (+20%), part of an attack chain (+20%). The report shows which applied. Findings are sorted by severity, then score. Real CVSS vectors would need a judgement per finding that the checks don't make.
- report.json is schema version 2 (score, retest, incomplete checks). Older run folders still work.

**Decided in B16 (retest):** `seccheck retest <run id or folder> --scope scope.yaml` makes a new run with only the checks behind the earlier findings, under the same safety rules, and says for each one: fixed, still present, or could not be retested. The earlier run is not changed.
- **Fresh crawl plus old map:** C4.0, C4.5, C4.7, C4.11 and C7.2 judge the site map itself, so the old map alone would show a fixed form as broken forever. The new crawl wins; what only the old map had is kept and probed too, so removing a link doesn't count as a fix. If a form those five checks reported is gone, the answer is "could not be retested".
- **"Fixed" must be earned:** the check ran to the end, wasn't refused an action it was allowed last time, reached the same address, got answers, could log in if the first run could, and the site was up before and after. If the address now answers 401, 403, 404 or 410, "fixed" comes with a warning to check it wasn't just moved. A site that is down at the start stops the retest.
- **Incomplete checks:** `rc.partial()` is a note that also marks the outcome incomplete ("could not log in; not assessed"). New modules must use it whenever finding nothing proves nothing.
- **Chains** are fixed once one of their findings is. Findings that could not be retested are carried into the next retest.
- **C10 with a rate limit:** the chatbot client now waits as long as the bot asks (30 s at most) and asks again, twice per check. Without that, adding the limit we recommend would have made the other C10 findings impossible to retest.
- **Limits:** a problem that moved to an address neither crawl saw is missed. A retest is not a new full check; new findings only come from the checks that ran.

**Decided in B17 (benchmark):** `seccheck benchmark run` does a full run against Juice Shop and DVWA and scores it against an answer key per target (`lab/benchmark/*.yaml`). How to use it is in `lab/README.md`.
- **Known issues come from the applications, not from the tool:** Juice Shop's challenge list and DVWA's module menu. Challenges that use the same vulnerability are one issue. A lab test fails if a challenge or module is neither an issue nor listed with a reason why not.
- **Two numbers:** found of all known issues, and found of those a check covers. An issue no check can find (`gap`) counts against the first. If an existing check says it looks for the problem, it is a miss, not a gap.
- **False alarms are judged by hand**, with the reason written down. A finding nobody has judged is "unreviewed" and is in neither count, so the rate can't look better than what was checked. Attack chains are judged too.
- **History keeps what was reported, not the score,** so old versions are always scored with the current answer key.
- **Approvals:** nobody is asked during a benchmark; the key lists which doubtful checks may act. It therefore refuses any target that is not on this machine. C5.4 and C5.7 stay off (the lab can reach the internet), and so does C10 on DVWA (its assistant passes messages to an outside AI service).
- **C3.6 crashed on Juice Shop** (missing import), which the mock tests had not shown. Fixed; the scorecard now lists crashed checks.
- **Limits:** both targets are vulnerable on purpose, so the false-alarm rate says little about a well-kept site. Earlier runs leave accounts and files in the lab, which can change a later result slightly.

**What the first scorecard says to fix** (not done in B17, so that it stays a measurement); B17a below fixed most of it):
- **False alarms:** C2.5 takes a 401 for "wrong code, no limit" although the answer carries rate-limit headers; C8.1 reads a translation file as leaked data; the "admin takeover" chain accepts any C1.1 finding, such as `/metrics`, as an admin area; C8.6 judges a site on this machine and ignores `Disallow: /`; C7.2 flags forms that change nothing.
- **Misses:** C7.5 finds neither target's open redirect; C7.2 skips forms sent with GET; C2.1 tests only the main login; on Juice Shop, recon ties no sign-up, upload or profile form to the checks that need them (C3.3, C5.6, C7.2), and asks the chatbot at the wrong address.

**Decided in B17a (fixes from the first scorecard):** general causes only; no path or name of a lab application is in the code.
- **C2.5** tests an address that checks codes, never one that switches 2FA on or off. A refusal that doesn't say the code was wrong proves nothing, so it is "not assessed". An announced limit of up to 1000 tries per window counts as a limit.
- **C8.1** skips translation files (many texts and nothing else), and a 2FA secret only while the same answer says 2FA is still off.
- **C8.3** "admin takeover" needs a real admin area (C3.2, or a C1.1 finding tagged as an admin panel).
- **C8.6** does not judge pages as indexable on this machine or an internal network, or when `robots.txt` closes the whole site to everyone.
- **C1.2** leaves out nuclei's FingerprintHub template: it names products from one loose word each.
- **C7.5** needs the links that redirect, so recon now keeps them. It also tries an outside address that carries an allowed one inside, which gets past allow-lists that only search the value.
- **C7.2** covers GET forms that set a password or whose address names a change, if the HTML writes the method out. `SameSite=Lax` does not protect those.
- **Recon** resolves addresses a script builds from a class field (`this.host + "/x"`) and keeps the field names sent with them.
- **C3.1** used a basket's id as the id of a basket *item*, and so read a third customer's item. An id is now only used where the path names that kind of object. The better recon had brought this up.
- **Still open at the time:** C7.2 on DVWA's `weak_id` form, the `action` field of Juice Shop's chatbot, and C3.6 not using the document addresses recon saw. Done in B17d below.
- **C3.6** (fixed after B17a) had C3.1's fault: it filled every id of the account into document addresses. Both checks now share one rule (`_own_paths`). A concrete address recon saw is used only if it is on the target's own host and first appeared after login; one that visitors also see is public or somebody else's. That is a strong hint, not proof, so the finding says the account *gets* the document, not that it owns it.

**Decided in B17d (the paused fixes, resumed 2026-12-26):**
- **C3.6** also tries document addresses that recon opened as the test account and never saw as a visitor, including ids in the query (`?invoice=7`) and file names. Such a page can link to anybody's document, so it is reported only if the copy that comes back *without* a login names the account (its email address, or a record with its user id). Anything else that is open is listed for a check by hand. PDFs and other binary files are therefore only ever listed.
- **Fixed values in requests:** recon follows a request field back to the word the site's script always puts there, through a function argument, a class field and a table. Only single words are kept, never for a field with a sensitive name. C10 sends them, so Juice Shop's bot now answers.
- **A bot that answers everything with the same question** ("What shall I call you?") counts as "not assessed". Otherwise every chatbot check would look clean.
- **C7.2:** a form with no fields, where neither the address nor the button says what it does, is listed for a check by hand instead of being reported. A button or address that names an action is still reported.
- **Benchmark (2026-12-26):** DVWA has no false alarms left (was 1 of 23); the same issues are found on both. C3.6 had no document to try on either, so its change is shown on mock sites only.

**Open after B17d:** Juice Shop's bot wants a name before it talks, and the lab's test accounts have none. `C10.3` therefore can't find its coupon weakness yet.

**Planned for B19 (local web console), written 2026-12-24; built and accepted on the lab the same day:** `seccheck console` serves a small web app on this machine only. It is a view and control surface over the same engine the CLI drives, and it includes the multi-run dashboard that was listed under B18, so client findings never leave the machine. It doesn't wait for the open checks (B17c part 1, C9): a check that isn't built is shown as "not built", never as passed.

*Screens*
- **Dashboard (home):** one row per site, from the run folders: last run, open findings by severity, new and gone since the run before, whether it stopped early, and when the owner's permission ends. A site opens its run history. Runs started by the CLI or a schedule appear too. A folder that can't be read is listed as unreadable, not hidden. A run without an end in its audit log is shown as "running or interrupted".
- **Start:** pick a scope from the scopes folder, see what `seccheck validate` says and what the run will do (environment, categories, staging-only checks, how doubtful actions are handled), answer the config review questions if wanted, and start. The options are those of `seccheck run`.
- **Live run:** a section per category (C1 to C10) with finished / planned checks and counts of found, nothing found, not judged, skipped, not applicable and failed. It shows requests used against the budget and a Stop button. Progress counts checks, because the time left can't be known. Verification of findings comes after the checks and is shown as its own step.
- **Approval:** the same facts the terminal shows (check, action, request, effects, risk, why it is flagged), with Allow and Skip. Skip is the default, no answer within 5 minutes means skip, and unsafe actions are never offered.
- **Report:** the existing `report.html` inside the page, with buttons for the PDF and for a retest of that run.

*How it is built*
- **Server:** Tornado, which mitmproxy already installs; it becomes a direct dependency. HTML is made on the server; part 1 has no script at all, and part 2 adds one small script file. No build step, no front-end framework, nothing loaded from the internet.
- **Shared start code:** the body of `seccheck run`, `scheduled` and `retest` moves from `cli.py` into one module that prints nothing, used by both the CLI and the console. CLI output must not change.
- **Runs** happen in a background thread with its own event loop, one at a time per console, and use the per-site lock from `seccheck scheduled`. Closing the browser tab doesn't stop a run. Closing the console stops it the way Ctrl+C does, and waits for refunds.
- **Live data** is read from the run's `audit.sqlite` (`plan`, `check_start`, `check_end`, `verify`, `approval_requested`), opened read-only, so a run started elsewhere can be watched too. One engine change is needed: `check_end` must also say when a check could not judge everything.
- **Approvals** go through a new `Approver` next to `ConsoleApprover`. An answer is tied to the audit event of that one request and works once. The audit log records it as given in the web console.
- **Dashboard data** comes straight from `results.json` and `changes.json`. No database.

*Safety* (any website open in the same browser can try to reach a local server, so "localhost only" isn't enough)
- Listens on 127.0.0.1 only, with no option to change that. The port is random.
- The terminal prints a link with a one-time key, which is exchanged for an HttpOnly, SameSite=Strict cookie. Every page needs it.
- Requests with a foreign `Host` header are refused (DNS rebinding). The console uses the name `seccheck.localhost`, because cookies ignore the port: on `127.0.0.1` a lab site would be sent the console's cookie. Every change needs a POST with the right `Origin` and a form token. No CORS headers are sent.
- A strict Content-Security-Policy with only our own script. The report is shown in a sandboxed frame with scripts off. Text from tested sites is escaped everywhere (R11).
- The browser never sends file paths: scopes and runs are chosen by id from folders given on the command line. Credentials are not shown, asked for or stored.
- Starting on production needs the host name typed in. A scope with production purchases on is refused; that stays with `seccheck run`.
- The console can't edit scopes, delete runs, set up schedules or change any safety setting.

*Parts*

| Part | What | Done when |
|---|---|---|
| 1 | Shared start code, server with the safety rules, dashboard | The CLI tests pass unchanged; requests with a wrong host, origin, key or token are refused; the dashboard matches `results.json` for the existing lab runs |
| 2 | Start page, live run, approvals, Stop | A run on a mock site can be started, watched, asked about, and stopped from the browser; no answer and a closed tab both end in "skipped" |
| 3 | Report view, PDF, retest | The report shows in the page with scripts off; a retest can be started from it |
| 4 | Acceptance | A full run on Juice Shop and DVWA from the browser gives the same findings as the CLI; pages work by keyboard, at phone width, and in light and dark |

*Built in part 1:* `runner.py` (start code shared with the CLI), `console/` (server, run history, pages) and `seccheck console`. The site page lists the open findings and every run of a site. Notes for the next parts:
- The dashboard row is about the last full run. Retests and later runs without results are mentioned under it, because a retest covers only some checks.
- "Running or interrupted" can't be told apart from the files alone. For runs the console started itself it says "running now".
- The referrer policy must stay `same-origin`: with `no-referrer`, browsers send `Origin: null` on our own forms and every button is refused.
- `seccheck recon` still has its own start code in `cli.py`; the console doesn't start recon alone.

*Built in part 2:* `console/runs.py` (one run at a time in its own thread, and the approver), `console/live.py` (progress from the audit log), `console/run_pages.py`, `console/live.js`. Tried on a mock shop and the lab (part 4), not yet on a real site.
- Engine additions: `check_end` says when a check could not judge everything, and `plan` lists the checks that won't run and why. Older logs lack both, and the page says so.
- Allow needs a tick as well as a click, so a click meant for one question can't allow the next one that takes its place.
- The start form carries a digest of the scope file. If the file changed since the page was opened, nothing starts.
- Credentials come from `--env-file` or the environment, for all scopes in the folder. Reusing a site map (`--sitemap`) and answers marked "verified" stay with the CLI.
- The per-site lock covers console and scheduled runs. A plain `seccheck run` doesn't take it.
- A run started elsewhere can be watched but not stopped or answered from the console.

*Built in part 3:* `console/reports.py`, and the report, PDF and retest pages. Reports checked on copies of two lab runs, retests only on a mock shop.
- The report is served with its own policy (`sandbox`, no scripts, no forms) as well as in a sandboxed frame, so opening it without the frame is just as locked.
- A run without a saved `report.html` gets one made for the page and not saved. It is scrubbed with the credentials of every scope file about that site, expired ones included.
- The PDF is written into the run folder, as `seccheck report` does, and reused while it is newer than the results.
- A retest needs a scope file about the same site, read again at the start: an ended permission or another site's scope is refused.
- A retest explores the way the earlier run did; the CLI's `--browser/--no-browser` choice isn't offered.

*Acceptance (part 4), 2026-12-24:* each site was run once from the command line and once from the browser, with the same doubtful actions allowed (in advance on the command line, by hand in the browser).

| Site | Findings, command line / browser | Difference in findings or check outcomes | Actions allowed |
|---|---|---|---|
| Juice Shop | 30 / 30 | none | 8 / 8 |
| DVWA | 23 / 23 | none | 9 / 9 |

- Starting, allowing and stopping work by keyboard alone. All pages fit phone width, and light and dark both read well.
- Found and fixed: a question with redacted text got new placeholders on every update, which cleared the tick every two seconds (seen on DVWA, whose password is a common word). Each run now keeps one redactor.
- Found and fixed: a second console signed the first one out, because cookies ignore the port. The cookie name now holds the port.

*Left out:* access from other machines, user accounts, notifications, editing `scope.yaml`, and pausing a run (the kill switch can only stop).

**Carried forward from B1:**
- ~~C4.4 race tests need parallel bursts, which the global rate limiter spaces out. B12 adds a separate, explicitly capped burst allowance rather than loosening R5.~~ Resolved in B13a: `safety/burst.py` adds the capped burst allowance (`fire_burst`, `BURST_MAX`=5); a `tag(..., burst=True)` request skips only the rate-limiter spacing and still passes scope, permit, budget and audit. C4.4 uses it.
- ~~DNS rebinding~~ Resolved in B2: each host is resolved once per run and pinned on all three paths (httpx, TCP, proxy). Internal addresses are refused unless the host is `localhost`, an IP listed in `allowed_hosts`, or `allow_internal_addresses: true`.
- ~~The audit log is append-only inside SQLite, but someone with file access can still edit it.~~ Partly resolved in B9: events are hash-chained and results.json and the report carry the head hash. Someone with file access can still rewrite the whole chain; only a copy of the head kept off the machine catches that (see B9 below).

**Carried forward from B2:**
- nuclei and ZAP aren't installed yet. `nuclei_args` sets the proxy and turns off interactsh, update checks and non-HTTP templates; B8 runs both scanners in Docker on a network whose only exit is the proxy, adds ZAP's upstream-proxy settings for the installed version, and tests that their off-scope traffic is refused.
- WebSocket upgrades are scope-checked; individual WebSocket messages are now counted against the budget and gated too, in the scoped client built for C9.3 (`safety/websocket.py`, 2026-12-25).
- The browser ignores TLS errors because the proxy re-signs traffic; the proxy itself verifies the target's real certificate (tested). Tools that can verify should trust the per-run CA (`ScopingProxy.ca_cert`) instead.

**Carried forward from B3:**
- The gate trusts what a check module declares about ownership and reversibility (`own_test_data`, `reversible`, `real_recipients`); it only overrides the module towards caution (non-GET methods and destructive-looking URLs always count as writes). B7 must keep intents built by module code, never filled in from LLM output.
- A permit covers one exact method + URL (and a count), not the request body. A module that got approval for one body could send another to the same URL. Body-level matching can come with the evidence store (B5) if needed.
- Gated requests through the browser are refused by the proxy (403) rather than inside Playwright's route, so the page sees a 403 instead of a network error.
- The console approval prompt times out after 5 minutes (no answer = skipped). Not yet configurable in `scope.yaml`.
- ~~`plan_checks` takes the features recon found (`SiteFacts`)~~ Resolved in B6: `SiteMap.facts()` fills it in, and `seccheck recon` prints the resulting plan counts.

**Carried forward from B4:**
- The lab containers can reach the internet, so a real SSRF in Juice Shop could fetch outside the lab. Our own payloads only point at the callback server; an egress-blocked network for the targets can come with C5.4 (B14).
- The callback server only records HTTP. Blind checks that need DNS callbacks (out-of-band XXE, some SSRF filters) need a DNS listener; add it with B14 if a check needs it. For production runs the callback has to be a public server the owner agrees to; that is a scope setting (`callback.url`) and not built yet.
- Juice Shop doesn't send email and DVWA has no mail features, so the test inbox is only exercised against Mailpit itself; C2.4 (B13a) reads it but is tested against a mock inbox, not a live lab target, until a lab app that mails is added (B14).

**Carried forward from B5:**
- Screenshots are masked element by element (text the redactor would change, password fields, iframes). Secrets drawn inside images or canvases can't be detected; modules should screenshot only what a finding needs.
- A value the redactor learns mid-run (e.g. a session cookie from `Set-Cookie`) is scrubbed from everything saved *after* it was learned. Text saved before then only goes through the pattern rules, because the store is append-only. In practice cookies are set before they are used, so this mostly matters if evidence is saved out of order.
- `verify_evidence` / `seccheck evidence verify` re-scans saved evidence with the pattern rules and the scope's credentials. It can't see values the run learned (those exist only in memory), so it is a safety net, not proof.
- Non-text bodies (images, archives, PDFs) are kept only as size + SHA-256, because they can't be redacted. A finding about a leaked file has to describe its contents in a redacted note.
- Gate permits still match method + URL, not the body (from B3). The evidence store doesn't need body matching, so this stays open until a module needs it.

**Carried forward from B6:**
- Recon crawls logged out. Pages and XHRs behind a login (order history, the basket's real id) are only known from the JS bundles, not visited. A logged-in crawl needs the login POST to go through the do-no-harm gate; moved to C2 (B10), which owns logging in (see B7 below).
- Endpoints come from what pages request and what JS names. A path joined onto a variable the parser can't resolve (`this.host + "/x"`) is dropped, and the method of a JS-only endpoint is often unknown (`*`). Registration's `POST /api/Users` in Juice Shop is an example: the endpoint is listed, but not tied to the registration flow.
- Features come from keywords and form shapes, so a site that names things unusually can hide a feature (false "not applicable"), and a keyword can over-match. Each feature lists its reasons in `sitemap.json` so this can be checked; the B17 scorecard lists what recon missed and wrongly saw on each lab target.
- The browser waits for each page's load event plus a short settle time, not for "network idle", because apps that poll (socket.io) never go idle. XHRs that start later than that are missed.
- Requests a page makes by itself that aren't GET (Juice Shop's socket.io POST) are refused by the proxy, so they show up as `refused_ungated` in the audit log during recon. That is expected.

**Carried forward from B7:**
- The loop is code. The language model's only job so far is the advisor, which can reorder planned checks and nothing else; `PriorityAdvisor` (no model) is the default. A Claude-backed advisor, and later model help in reading responses, come once the orchestrator model is chosen (open decision). Whatever it does, it gets the site's text fenced as untrusted (`fence`) and never gets the scope, gate, approver or a client.
- Chaining (C8.3) uses fixed rules over check ids and finding tags (`orchestrator/chains.py`). Modules from B8 on must set the tags the rules name (`user_enumeration`, `no_login_rate_limit`, `weak_password_reset`, `otp_bypass`, `idor`, `missing_auth`, `pii_exposure`, `no_scrape_limit`, `xss`, `session_cookie_readable`, `default_credentials`, `admin_panel_exposed`) or new rules must be added with them.
- Checks run one after another. That's fine under the global rate limit; parallel checks would need the gate's per-check bookkeeping (skips/allowed) to stay per task.
- A check only counts as "skipped" if every gated action it wanted was refused and it found nothing; otherwise it "ran" and the reason lists what wasn't sent.
- Logged-in crawling moves to B10 (C2), which needs a gated login anyway.

**Carried forward from B8:**
- C1.6 (subdomains) and C1.7 (cloud buckets) need lookups outside the scope (certificate logs, bucket hosts); both are built in B17c part 3 with the `outside_lookups` scope setting. C7.7 (cache poisoning) isn't passive; it is built in B17c part 3 too. C7.2 (CSRF) is built in B13a (`request_forgery.py`).
- Domain expiry (C8.5) needs an RDAP lookup at a third party, which would send the client's domain outside the scope. Not done; the outcome says so. Could be an opt-in scope setting.
- C8.4 takes the mail domain as the host's last two labels (three for `co.uk`-style); a site on a deep subdomain of another organisation's domain would be judged on the wrong domain. A public-suffix list would fix it.
- Legacy TLS (1.0/1.1) can only be tested if this Python's OpenSSL still offers them; if not, the outcome says "not tested" rather than "not accepted". The positive case isn't covered by an offline test for the same reason.
- C1.8 only connects and reads (no bytes sent), so it says a port answers, not that it's open without a password. Confirming that needs a protocol probe, which needs a gate permit (doubtful) and comes later.
- nuclei runs only `tech` and `cve` templates, minus intrusive/DoS/fuzz/brute-force/OOB tags. In the lab it still tried other hosts and ports (template-built URLs, `interact.sh` despite `-no-interactsh`) and ~490 POSTs; the proxy refused all of them. Its exposure/misconfig templates could add to C1.1 later, deduplicated.
- nuclei v3.11.1 sometimes stays idle after its last request instead of exiting; the runner watches its progress stats and stops it once it reports 100% and goes quiet. Results are streamed, so none are lost.
- The nuclei image is 1.3 GB; the sandbox needs Docker Desktop (or `host-gateway` support) and the proxy reachable from containers via `host.docker.internal`. On a Linux engine the proxy would have to listen on the bridge address; untested.
- ZAP is still not wired (from B2). Nothing in B8 needed it; add it when a module does (passive scan for C5).

**Carried forward from B10:**
- B10 covers the production-safer part of C2: C2.1 (login throttling), C2.3 (user enumeration), C2.6 (session-cookie flags and token-in-body), C2.10 (JWT structure). B13a adds C2.4 (password reset), C2.5 (OTP), C2.11 (change without re-auth) and C2.13 (default accounts) in `account.py`. B17c adds C2.7 (password policy), C2.8 (OAuth/SSO), C2.9 (registration abuse), C2.12 (token revocation) and C2.14 (storage inference).
- Login goes through the do-no-harm gate as a write; with the run's own test account it classifies as safe (own test data, reversible), so no prompt. The scoped client's cookie jar carries the session on later requests; `login()` caches one session per account per run (`auth_session.py`).
- C2.1 floods a *throwaway* identifier, not the real test account, so it never locks the account out. That means it measures endpoint/per-IP throttling, not per-account lockout; per-account lockout needs a separate, carefully ordered probe and is carried forward. C2.1 findings are left unverified (re-running would send another burst).
- C2.3 compares HTTP status for an existing vs an unknown account on login only; response-body wording and timing-based enumeration, and the registration/reset endpoints, are not compared yet.
- C2.6 reads cookie flags from the login response and flags a body-returned token; logout-really-invalidates and session-fixation/timeout are not tested yet (logout often sits in `excluded_paths`).
- C2.10 decodes the JWT locally (no forged token is sent): it reports `alg: none`, a missing `exp`, or a very long lifetime. Weak-secret cracking and forged-token acceptance (`alg:none`/key confusion actually accepted) are active checks, carried forward.
- Logged-in crawling (promised to B10) is not done; it is the main input to C3 IDOR, so it moves to B11. Modules that need an authenticated session use `auth_session.login()` directly for now.

**Carried forward from B13:**
- No shipped check places orders yet, including the B13a money checks: C4.1 shows the server *accepts* a client price in the basket (then removes the item), C4.5/C4.7/C4.11 are observational, and C4.4/C4.6 use throwaway references. The ledger is still ready for the paying paths (price tampering carried through checkout, checkout skipping, refund-more-than-paid, shipping), but each needs the site's checkout, payment and refund calls, which differ per shop. Until then `production_purchases` has nothing to spend on.
- The refund callback is module code, so "refunded" means the site's refund call answered with that amount. The ledger doesn't check the payment provider or the account balance afterwards. A reconciliation against the provider (or the store-credit balance before and after) would catch a refund the site reports but doesn't perform.
- An order whose payment request failed mid-way is "unknown" and counts against the caps, but it isn't refunded (there is no site reference). It is flagged for the owner.
- The ledger lives in memory for the run and in the audit log (`purchase` events, hash-chained). If the process dies hard (power loss, kill -9), the end-of-run refund doesn't happen. The audit log still lists what was placed, but no command reads it back yet to refund later (a `seccheck refund <run dir>` would).
- The card-number guard checks the order payload for 13–19 digit Luhn-valid numbers. It can't see a card number the site's own page fills in, which R7.1 rules out anyway: the owner prepares the payment source.
- R7.4's "the owner tells their staff" and test address are the owner's job; the ledger only adds the note and run id to every order.

**Decided in B13:** `safety/spend.py`'s `SpendLedger` is the only way a check may pay (`rc.purchases.place`).
- **Refused outright**, with nothing sent and the check carrying on: production without an active `production_purchases` approval, a check not in `allowed_checks`, the wrong currency, an amount above `max_per_order` or not above zero, and a payload holding a card number. These raise `PurchaseRefusedError`.
- **Caps:** reaching `max_orders` or `max_total_spend` raises `SpendCapError`, which trips the kill switch and stops the run. On staging without caps, at most 25 orders.
- **Placing an order:** the amount is reserved before sending, so a lost answer still counts. The payment request then needs a gate permit (`Effect.PAY`; the gate checks environment, approval, allowed checks and window). An order charged above the reserved amount stops the run.
- **Refunds:** the orchestrator calls `refund_all()` in a `finally`, after all checks and verifications, so refunds also run after a stop, a cap or an error. Refund callbacks get a permit from `authorize_refund` and send with `tag(..., cleanup=True)`, so they pass the kill switch and the budget.
- **Recording:** each step is a `purchase` audit event. `results.json` has `purchases` (one row per order: reserved, charged, refunded, status, needs_owner, problems). The report has a "Purchases and refunds" table, and its verdict names any order that couldn't be refunded in full. Every order carries `order_note` plus the run id.

**Carried forward from B12:**
- Built: C4.0 (passive), C4.2 (quantity), C4.3 (coupon ownership) in B12; C4.1, C4.4, C4.5, C4.6, C4.7, C4.11 in B13a (with the capped burst allowance). C4.8, C4.9, C4.10 and C4.12–C4.15 are in B17c part 2.
- The B13a money checks stay conservative: C4.1 proves the server *accepts* a client price in the basket (it does not carry it through checkout), C4.5/C4.7/C4.11 are observational from the site map, and C4.4/C4.6 use throwaway/invalid references so nothing real is redeemed or marked paid. A true double-spend (C4.4 with a valid single-use code) and refund-more-than-paid (C4.7) need a real paid order and the spend ledger; future work.
- Nothing is ever checked out. C4.2 shows that the server *accepts* a bad quantity when the item is added, then removes the item. Whether a negative line actually lowers a paid total needs a checkout in payment test mode, which comes with C4.5 / B13.
- C4.2 knows one request shape: POST `{ProductId, BasketId, quantity}` to a `…BasketItems`-style collection, with the basket id from the login response and a product id from the public product listing. Other shapes give "not assessed" in the notes, not a false "fine". It doesn't test quantity on *update* (PUT on an existing item) yet.
- C4.3 only checks basket ownership, with a code that can't be valid. Reuse, stacking, applying after payment and expiry need real codes: a scope setting for coupon codes the owner provides (read from the environment, like test accounts) isn't built. No code is ever guessed, generated or forged. On Juice Shop the probe clears any coupon already on the two test baskets.
- C4.0 sees only form fields and query parameters. Money fields in JSON bodies built by JavaScript (most SPAs, including Juice Shop) aren't visible to recon yet, so C4.0 lists the money endpoints and finds nothing there.
- C4.2 and C4.3 raise "not applicable" on production. R7 (B13) decides how they may run there.

**Decided in B12:** `MoneyModule` covers C4.0, C4.2 and C4.3. C4.0 sends nothing: it lists money flows from the site map and reports non-GET requests whose form/query fields name a price, total, discount, amount, cost or fee. C4.2 logs in one user test account and adds a product to its own basket, first with quantity 1 (shape check, then removed), then with -1, 0 and 1.5. Each accepted item is a finding and is deleted right away. C4.3 logs in both user test accounts and, as A, sends an invalid code (`SECCHECK-INVALID-<hex>`) for A's basket and for B's. Getting the same answer for both is reported as no ownership check. Every add, delete and coupon request is a gated `ActionIntent` (own test data, reversible), and verification runs the check again. Accounts are isolated with B11's `isolated_jar`/`identity_headers`.

**Carried forward from B11:**
- B13a adds C3.3 (mass assignment) and C3.6 (guessable private links) in `access.py`. C3.5 (multi-step bypass) came with B17c in `flow_steps.py`.
- The logged-in crawl (from B10) is still not a browser crawl. C3 instead requests the API listings recon found as each test account and logged out, which covers what C3 needs on Juice Shop. Pages and XHRs that only appear after login (and their ids) are still only known from the JS bundles.
- Object probes only use ids the test accounts were given: id-like fields in their login response (`bid` → paths with "basket") and items one account lists and the other doesn't. If neither account owns anything (no address, no order), there is nothing to probe. Creating own test data first (an address per account) would be a gated write; not done.
- An IDOR is called when the other account gets exactly the same JSON as the owner and a logged-out request does not. A site that answers with a partial object, or wraps it differently per caller, is missed (false negative). Writes (edit/delete another account's object) aren't tested at all.
- C3.2 only looks at GET APIs whose path names an admin function (`admin`, `manage`, `internal`, ...). Juice Shop's admin page is a client-side route over `/api/Users`, which C3.1 reports as a listing; admin-only APIs with ordinary names are missed.
- "Account record in a listing" means an item whose `email` field is the other test account's email, or (in a path with "user") whose `id` is its user id. Just mentioning the email (a review's author) doesn't count for C3.1. For C3.4 (logged out) any appearance of a test account's email counts.
- GETs that do something are recognised by path words (`change`, `save`, `apply`, `captcha`, ... plus the gate's destructive words, camelCase split). A side-effecting GET with an innocent name would still be sent; recon could mark such endpoints when it sees them.

**Decided in B11:** `AccessControlModule` covers C3.1, C3.2 and C3.4 from one survey per run (taken again, once, for verification): both user test accounts log in through the gated foundation, plus the admin if set; each GET-able API listing from the site map (no placeholder; method unknown only under `/api/`; capped at 30) is requested as A, B, logged out and admin; then object probes (capped at 20) are requested as owner, other account and logged out. Only GETs, never a path with a side-effect word, never an id the test accounts weren't given. Each identity's requests carry only its own bearer token and cookies (`isolated_jar` / `identity_headers` in `auth_session.py`), and the run's cookie jar is restored afterwards. `Session.ids` keeps id-like values from the login response. Findings name accounts as "test account A/B", never by username, and use the tags `idor`, `pii_exposure`, `missing_auth` and `privilege_escalation`. C3.1 needs two user accounts; C3.2 is not applicable without a working admin login.

**Carried forward from B9:**
- The hash chain has no secret key, so whoever can write the files can recompute it. The report tells the owner to keep the head hash elsewhere; sending it somewhere automatically (owner's email, a signed timestamp) is not built.
- results.json records the head *before* the run's last few events (`orchestrator_end`, `run_end`); the report shows the final head. Cutting off only those last events can't be told apart from a normal end unless the final head was kept.
- The report gives evidence ids with a one-line summary each; the full request/response stays in `evidence.sqlite`. *(Done in B16: `report.html` includes the evidence.)*
- Severity is what each module set; there was no scoring. *(Done in B16: a score inside each severity.)*
- A bare URL in text may still be turned into a link by some Markdown viewers, but only to the address shown; `[text](url)` links, images and HTML from site content are escaped.

**Decided in B9:** `seccheck report <run dir>` reads `results.json`, `evidence.sqlite` and `audit.sqlite` (read-only, nothing is sent) and writes `report.json` (schema version 1, the same content as the Markdown) and `report.md`; `seccheck run` does this at the end unless `--no-report`. Findings are sorted by severity, then confirmed before unverified; findings that did not reproduce are in their own section, never dropped. Every catalog check is listed by category with its outcome and reason, plus skipped actions (P2), recon summary and run notes. All text is redacted again (pattern rules, plus the scope's test-account credentials with `--scope`/`--env-file`) and escaped in Markdown. Audit events carry `hash = sha256(prev + row)`, chained from the run's `runs` row; `verify_audit_chain` finds edited, removed or inserted rows, and a missing or changed head against the one in results.json. A broken chain is reported in the document and `seccheck report` exits 1. Logs from before B9 are reported as unchained, not as failures.

**Decided in B8:** modules are `ExposureModule` (C1.1, C1.3, C1.4, C1.5, C1.8), `NucleiModule` (C1.2: version headers + nuclei), `ClientSideModule` (C7.1, C7.3–C7.6) and `MailTlsModule` (C8.4, C8.5). Most are `ProbeModule`s: each finding comes from probing one URL, and verification probes it again and needs the same title. Same-title findings at several URLs are merged into one. Exposed-file probes are compared with the site's answer for a random path that can't exist, so single-page apps and soft-404 pages don't cause false positives. A module can raise `NotApplicableError` at run time (C1.8, C8.4, C8.5 on a loopback target) and attach notes to its outcome (`rc.note`). C8.5's TLS handshakes go through `tls_handshake` (scope guard, pin, budget, rate limit, audit; web ports only); C8.4's DNS lookups go to the system resolver and are audited. nuclei runs in Docker on an `--internal` network whose only other member is a socat relay to the scoping proxy, from images pinned by digest; `seccheck tools nuclei-setup` pulls them and fills the templates volume, the only step that talks to the internet. `seccheck run --no-nuclei` skips it.

**Decided in B7:** run = recon (or `--sitemap` from an earlier recon, refused if it's for another target) → `plan_checks` with the installed modules → order (advisor, accepted only as a permutation of the plan) → each module's `run` → each finding's `verify` → chain rules → `runs/<id>/results.json` (`RunResult`: exactly one outcome per catalog check, findings, skipped actions, recon summary). Modules implement `CheckModule` (`checks/base.py`) and return `FindingDraft`s; the orchestrator assigns `F<n>` ids. C8.3 is done by the orchestrator, never by a module. A module that raises, times out (15 min default) or returns the wrong type gives that check an "error" outcome and the run carries on; the kill switch or budget stops the remaining checks ("error: not run"), but what was found is still chained. Error text is redacted before it's stored. `seccheck run` asks about doubtful actions in the terminal only when someone is there; otherwise they're skipped.

**Decided in B6:** recon = scoped httpx for robots.txt, sitemap.xml and scripts, plus either an HTML crawl (`--no-browser`) or the scoped Chromium (default), which renders each page, records XHR/fetch/WebSocket requests and visits the client-side routes found in JS. It only navigates with GET and never clicks or submits. Off-scope, excluded, logout, destructive-looking, redirect-to-off-scope and asset links are not followed, and each skip is listed with its reason. The site map (`runs/<id>/sitemap.json`) holds no form values or cookie values, and its URLs go through the B5 redactor (pattern rules plus every cookie value seen, but not test-account credentials, which recon never sends). Features keep their reasons, and flows (login, registration, password_reset, otp, oauth, basket, checkout, payment, coupon) list their routes, pages, endpoints and forms.

**Decided in B5:** evidence = one append-only SQLite file per run (`runs/<id>/evidence.sqlite`) plus `evidence/E<n>.png` screenshots; ids are `E<n>`. All saving goes through `EvidenceStore.record_*`, which redacts first; there is no unredacted write path. Placeholders are `[REDACTED:<kind>#<tag>]`, where the tag is an HMAC under a per-run in-memory key, so equal values can be matched up within a run but not recovered from disk. Redaction leans towards over-redacting (e.g. every cookie value, any field named like a secret). httpx responses carry their audit "request" id (`seccheck.audit_id`) and proxy flows theirs, so each piece of evidence links back to the audit log.

**Decided in B4:** lab = Juice Shop (pinned version) + DVWA + mariadb + own stdlib callback server + Mailpit, all on 127.0.0.1. `scope.yaml` gains optional `callback` (URL the target sees, plus the agent's hits API) and `test_inbox` (Mailpit-style API and mail domain). Lab credentials live only in `lab/.env.lab`; `seccheck validate --env-file` reads it.

**Decided in B3:** state-changing requests (any method but GET/HEAD/OPTIONS, a URL with words like delete/cancel/refund, or a TCP probe that sends bytes) are refused by the network layer unless the gate issued a single-use, expiring permit for that exact request. Unknown ownership or reversibility counts as the cautious answer. A broken or closed approval prompt counts as "no".

**Decided in B2:** scoping proxy = mitmproxy, in-process, HTTPS interception with a per-run CA. Third-party requests during browsing are **blocked and logged**; the log doubles as the C7.6 third-party inventory.

**Open decisions:** which Claude model runs the orchestrator.

---

## 6. Decisions (proposed defaults, override any of them)

| ID | Question | Decision | Why |
|----|----------|----------|-----|
| Q1 | What sites will it check? | **Your own sites and clients' sites with written permission.** Generic web apps first (custom PHP/Node/Python/etc.). Platform modules (WordPress, WooCommerce, Shopify) are added later as C9 plugins. | Covering generic web apps covers most issues. Platform checks are mostly version/plugin lookups and come cheap later. Written permission per client is stored in `scope.yaml` (R1). |
| Q2 | Production, staging or both? | **Both, with different modes.** `staging`: all checks, including race conditions, test purchases and capped load probes. `production`: passive and low-impact checks only (recon, headers, TLS, exposed files, rate-limit detection with a few requests, read-only access-control checks with your own test accounts). Purchase tests (C4 💳) also run on production when the owner approves real small purchases (R7). | Business-logic and availability tests can damage a live site or its data. Production still gets the checks that are safe and catch the most common leaks. |
| Q3 | Language / stack? | **Python 3.12+**: Claude Agent SDK (orchestrator), Playwright (browser), httpx (async HTTP, needed for race-condition tests), Pydantic (scope/config/findings schemas), SQLite (evidence + audit log), Jinja2 (reports). | Best ecosystem for security tooling. Async httpx makes parallel race tests easy. Most scanners have Python wrappers. |
| Q4 | Run style? | **CLI first** (`seccheck run --scope scope.yaml --env staging`), with a **re-test mode** (`seccheck retest <report-id>`). Scheduled runs come next via cron/Task Scheduler. A web dashboard is optional and comes last. | A CLI is the fastest way to a working agent and is easy to schedule. A dashboard adds no new findings, so it waits. |
| Q5 | Report format? | **Markdown + HTML** from the same template; **JSON** of findings for machine use (re-test, diffing between runs). PDF export later via HTML→PDF if clients need it. | Markdown for you, HTML to send to clients, JSON so the agent can compare runs and confirm fixes. |
| Q6 | Use existing scanners or fully custom? | **Hybrid.** Use **nuclei** (known CVEs, exposed files, misconfigs) and optionally **OWASP ZAP** (passive scan, baseline XSS/injection) as tools the agent calls. Write **custom modules** for what scanners can't do: login abuse (C2), access control (C3), purchase/payment logic (C4), and chained findings. | Scanners already handle known-signature checks well. The agent's real value is business-logic abuse, which needs reasoning about the specific site. |

### Resulting `scope.yaml` shape (draft)

```yaml
target: https://staging.example.com
environment: staging            # staging | production
authorization:
  owner: "Client Name"
  reference: "signed-permission-2026-12-16.pdf"
  valid_until: 2027-01-31
allowed_hosts: [staging.example.com, api.staging.example.com]
allow_internal_addresses: false  # true only for staging on a private network (DNS-rebinding protection)
excluded_paths: [/admin/delete-all, /logout]
test_accounts:
  - { role: user,  username_env: SC_USER1, password_env: SC_PASS1 }
  - { role: user,  username_env: SC_USER2, password_env: SC_PASS2 }   # second user, needed for IDOR checks
  - { role: admin, username_env: SC_ADMIN, password_env: SC_ADMINPASS }
payments: { provider: stripe, mode: test }
production_purchases:            # R7: omit or enabled: false to keep C4 staging-only
  enabled: true
  approved_by: "Client Name"
  approval_reference: "signed-purchase-approval-2026-12-16.pdf"
  window: { start: 2026-12-20T09:00, end: 2026-12-20T12:00 }
  payment_source: store_credit     # store_credit | gift_card | saved_method (prepared by the owner)
  max_per_order: 5.00
  max_total_spend: 50.00
  max_orders: 15
  currency: EUR
  order_note: "SECURITY TEST - DO NOT SHIP"
  allowed_checks: [C4.1, C4.2, C4.3, C4.5, C4.7, C4.11]
limits: { rps: 5, max_requests: 20000, max_runtime_min: 120 }
outside_lookups:                 # read-only lookups outside allowed_hosts (C1.6, C1.7); off when left out
  domains: [example.com]         # look for forgotten subdomains, by DNS only
  certificate_logs: false        # true also searches crt.sh, a third party that then sees the domain name
  buckets: []                    # URLs of the owner's own S3 / GCS / Azure Blob buckets
checks: { enable: [C1, C2, C3, C4, C7], disable: [C6.5] }
on_doubtful: ask                 # ask (prompt the expert) | skip (void all doubtful) | pre_approved
pre_approved_checks: []          # with on_doubtful: pre_approved, doubtful actions of these check IDs may proceed unattended
```

Credentials are read from environment variables, never stored in the scope file or the reports.

---

## 7. Config review (owner-reported, not probed)

Some of the most important questions cannot be answered by testing a site from the outside — the answers live on the server, not in what the site sends back. The agent handles these as a short questionnaire the owner answers, or by reading server config / running read-only commands **if** the owner grants access. Every item here is labelled **owner-reported** (or **verified via access**) in the report, kept separate from the probed findings so nothing is overstated.

| ID | Question | How confirmed | Maps to your item |
|----|----------|---------------|-------------------|
| K1 | How are passwords stored? Strong one-way hash (bcrypt/scrypt/argon2), salted, no plaintext or reversible encryption anywhere (DB, logs, backups) | Owner answer; verified by reading auth code / a DB sample if access given. Black-box hints come from C2.14. | #14 |
| K2 | Are there backups? Taken regularly, stored off the main server, encrypted, and **restore actually tested** | Owner answer; verified by seeing the backup config/schedule if access given | #15 |
| K3 | Is there logging? Auth events, admin actions and errors logged, kept long enough, protected from tampering, and no secrets/PII written to logs | Owner answer; verified by sampling log config if access given | #16 |
| K4 | Is there monitoring/alerting? Someone or something is alerted on spikes, repeated failures, downtime | Owner answer | #16 |
| K5 | Secrets management: API keys/DB passwords in a vault or env, **not** committed to the code repo; rotated after staff leave | Owner answer; C1.3 covers only what leaks to the client side | #1 (server side) |
| K6 | Patch process: OS, framework and dependencies updated on a known cadence | Owner answer; C1.2 covers versions visible from outside | — |
| K7 | Incident plan: who is called, how the site is taken offline, how customers are told | Owner answer | — |
| K8 | Password policy: minimum length, common and leaked passwords refused | Owner answer; C2.7 tests it on sites with a sign-up | — |
| K9 | Sign-up limits: rate limit or CAPTCHA, and the email address confirmed | Owner answer; C2.9 tests it on sites with a sign-up | — |
| K10 | Sessions after a password change or reset: all others end, including "remember me" and tokens | Owner answer; C2.12 tests a password change on sites with a sign-up, not "remember me" | — |

This phase is optional per run (`config_review: ask | skip | via_access` in `scope.yaml`). When skipped, the report says these areas were not assessed rather than implying they passed.
