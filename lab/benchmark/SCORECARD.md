# Benchmark scorecard

Written by `seccheck benchmark`; don't edit by hand. How to read and update it: [README](../README.md#benchmark).

- **Found**: of all issues on the application's own list, including those no check exists for.
- **Of covered**: the same, without the known gaps.
- **False alarms**: of the reported findings that somebody has judged. Unreviewed ones are not in it.

All rows are scored with the current answer key.

## DVWA (security level low)

Issues from: DVWA's module list; every module in its menu is either an issue or listed under not_issues

| Date | Version | Found | Of covered | Missed | Not run | Gaps | False alarms | Unreviewed | Requests | Minutes |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-23 | 0.0.1 `8dee8f9` B17 | 6/18 (33%) | 60% | 4 | 0 | 8 | 2/23 (9%) | 0 | 3045 | 6.1 |
| 2026-12-23 | 0.0.1 `c0ac4ad` B17a | 8/18 (44%) | 80% | 2 | 0 | 8 | 1/23 (4%) | 0 | 3080 | 5.9 |

Since the run before: 
- better: now found: Open redirect
- better: now found: Password change without CSRF protection (a GET form)
- better: false alarm gone: C8.6 Staging site is indexable by search engines (/)

### Latest run, issue by issue

| Issue | Check | Result | Why |
|---|---|---|---|
| SQL injection | C5.1 | found |  |
| Reflected XSS | C5.2 | found |  |
| Command injection | C5.3 | found |  |
| File inclusion | C5.5 | found |  |
| Unrestricted file upload | C5.6 | found |  |
| Old API version returns password hashes | C1.4, C8.1 | found |  |
| Open redirect | C7.5 | found |  |
| Password change without CSRF protection (a GET form) | C7.2 | found |  |
| Login form in the brute-force module has no throttling | C2.1 | missed |  |
| Normal users can open the admin's user list and its data | C3.2 | missed |  |
| Blind SQL injection | C5.1 | gap | the page hides database errors; boolean and time-based payloads are not sent on purpose |
| Stored XSS | C5.2 | gap | not tested on purpose, it would show to real users |
| DOM XSS | C5.2 | gap | it never reaches the server; needs a browser check |
| CAPTCHA step can be skipped | C3.5 | gap | C3.5 needs numbered steps in the address; DVWA keeps the step in a form field of one page |
| Predictable session ids | none | gap | C2.6 checks cookie flags, not whether an id can be guessed |
| Content-Security-Policy allows public script hosts | none | gap | C7.1 looks at the home page's policy only, and does not judge which hosts it allows |
| Token made up by the browser's own JavaScript | none | gap | no check; needs somebody to read the script's logic |
| Weak home-made encryption | none | gap | no check |

### False alarms (1)

- C7.2 State-changing form has no CSRF protection (POST /vulnerabilities/weak\_id/) (`/vulnerabilities/weak_id/`): the button only gives the visitor a new demo cookie, so there is nothing to gain by forging it

### Recon

- Features missed: CHATBOT
- Features wrongly seen: REGISTRATION

## OWASP Juice Shop v17.3.0

Issues from: Juice Shop's own challenge list; challenges that use the same vulnerability are one issue, and all others are under not_issues

| Date | Version | Found | Of covered | Missed | Not run | Gaps | False alarms | Unreviewed | Requests | Minutes |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-23 | 0.0.1 `8dee8f9` B17 | 9/46 (20%) | 45% | 7 | 4 | 26 | 6/35 (17%) | 0 | 3468 | 10.1 |
| 2026-12-23 | 0.0.1 `c0ac4ad` B17a | 10/46 (22%) | 50% | 6 | 4 | 26 | 0/30 (0%) | 0 | 3445 | 10.4 |

Since the run before: 
- better: now found: Redirect allow-list can be bypassed and still lists old addresses
- better: false alarm gone: C1.2 Technologies detected (/)
- better: false alarm gone: C2.5 One-time codes can be guessed without limit (/rest/2fa/disable)
- better: false alarm gone: C8.1 Sensitive fields in an API response: GET /assets/i18n/en.json (/assets/i18n/en.json)
- better: false alarm gone: C8.1 Sensitive fields in an API response: GET /rest/2fa/status (/rest/2fa/status)
- better: false alarm gone: C8.3 Admin takeover: default credentials and a reachable admin area (/)
- better: false alarm gone: C8.6 Staging site is indexable by search engines (/)

### Latest run, issue by issue

| Issue | Check | Result | Why |
|---|---|---|---|
| SQL injection in the product search | C5.1 | found |  |
| SQL injection in the login | C5.1 | gap | C5.1 only probes GET parameters |
| NoSQL injection in product reviews | C5.1 | gap | C5.1 sends no NoSQL payloads |
| NoSQL injection in order tracking | C5.1 | gap | C5.1 sends no NoSQL payloads and does not probe values inside the path |
| Template injection in the profile's username | C5.3 | missed |  |
| Code execution through the B2B order API | C5.3 | gap | C5.3 probes GET parameters and HTML forms, not JSON bodies |
| DOM XSS in the search and order tracking pages | C5.2 | gap | it never reaches the server as HTML; needs a browser check |
| Stored XSS (product, user email, feedback, username, login IP, promotion video) | none | gap | not tested on purpose, it would show to real users |
| Username or product image can load images from other sites | none | gap | no check |
| XXE and XML/YAML bombs in the old complaint upload | C5.7 | gap | C5.7 is off in the benchmark, the lab containers can reach the internet |
| SSRF through the profile image URL | C5.4 | gap | C5.4 is off in the benchmark, the lab containers can reach the internet |
| Local file read through the data erasure page | C5.5 | gap | C5.5 only probes GET parameters |
| Upload checks for file type and size are only in the browser | C5.6 | not run | C5.6: recon found no file-upload form to test |
| Uploaded ZIP can overwrite files on the server | none | gap | no check; trying it would overwrite a file |
| Another user's basket can be read | C3.1 | found |  |
| Items can be put into another user's basket | none | gap | C3.1 only reads; it does not try to change another account's data |
| Feedback and reviews can be posted or changed in another user's name | none | gap | C3.1 only reads; it does not try to change another account's data |
| Products can be changed without being an administrator | none | gap | C3.4 only sends GET requests |
| Administration page is guarded in the browser only; its user list opens for any account | C3.1, C3.2 | found |  |
| Registration accepts an admin role | C3.3 | not run | C3.3: recon found no registration endpoint to send extra fields to |
| Data export mixes up accounts with similar email addresses | none | gap | no check |
| Profile can be changed by another site (CSRF) | C7.2 | not run | C7.2: recon found no state-changing form to assess for CSRF protection |
| The admin account has a guessable password | C2.13 | missed |  |
| Password can be changed without the current one | C2.11 | found |  |
| Password reset rests on guessable security questions, and its rate limit can be dodged | none | gap | C2.4 judges reset links sent by email, not security questions |
| Accounts made through Google sign-in get a password anybody can work out | none | gap | C2.8 looks at the sign-in request; it can't sign in at Google, so it never sees the password the account gets |
| Unsigned and wrongly signed JWTs are accepted | C2.10 | missed |  |
| Input rules are only in the browser (empty registration, repeated password, zero stars) | none | gap | no check |
| CAPTCHA can be reused for many posts | none | gap | no check tries a CAPTCHA answer twice |
| One user can like a review several times (race) | C4.4 | gap | C4.4 only tries claim and redeem requests |
| Basket takes negative quantities | C4.2 | found |  |
| Deluxe membership without paying | C4.5 | missed |  |
| Expired coupons work if the browser's clock is changed | C4.3 | gap | C4.3 does not try expired codes |
| Coupon codes can be worked out, they are only encoded | none | gap | no check |
| Support chatbot gives out coupon codes when asked often enough | C10.3 | not run | C10.3: no answer could be read from /rest/chatbot/respond: it did not answer (the site's script also sends: action); set chatbot in scope.yaml if it needs other fields |
| Support chatbot can be crashed by a crafted username | none | gap | no check; trying it would break the feature |
| Folder with confidential files is open (/ftp) | C1.1 | found |  |
| File type filter on /ftp can be passed with a null byte | none | gap | no check |
| Server access logs are open (/support/logs) | C1.1 | found |  |
| Metrics are open (/metrics) | C1.1 | found |  |
| Error pages show stack traces | C1.5 | found |  |
| Unlinked pages are left in the live site (score board, web3 sandbox, token sale) | C1.4 | missed |  |
| Test account's login is in the JavaScript | C1.3 | missed |  |
| Redirect allow-list can be bypassed and still lists old addresses | C7.5 | found |  |
| Logged-in user's email can be read by other sites (JSONP callback) | none | gap | no check looks for JSONP callbacks |
| Vulnerable and look-alike libraries | C1.2 | gap | they show only in the server's package list, not in anything it answers |

### False alarms (0)

None.

### Recon

- Features missed: OAUTH, URL_FETCH, XML_INPUT
- Features wrongly seen: OUTGOING_MESSAGES
