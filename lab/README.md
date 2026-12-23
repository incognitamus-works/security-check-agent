# Test lab (build step B4)

Deliberately vulnerable targets to build and test the checks against, plus the
helpers blind and email checks need. Everything runs in Docker and is published
on **127.0.0.1 only**.

| Service | URL | Used for |
|---------|-----|----------|
| OWASP Juice Shop | http://127.0.0.1:3000 | Main target: login, basket, coupons, API, access control |
| DVWA | http://127.0.0.1:4280 | Classic injection / upload / CSRF target (C5, C6) |
| Callback server | http://127.0.0.1:8099 (targets use `http://callback:8000`) | Blind checks, e.g. SSRF (C5.4) |
| Lab chatbot | http://127.0.0.1:4290 | Scripted support bot with every C10 weakness (no real AI model) |
| Mailpit | http://127.0.0.1:8025 (SMTP `mailpit:1025`) | Test inbox: password reset (C2.4), email bombing (C6.5) |

```powershell
.venv\Scripts\seccheck lab up        # start, wait, create test accounts
.venv\Scripts\seccheck lab status
.venv\Scripts\seccheck validate lab\scope.juiceshop.yaml --env-file lab\.env.lab
.venv\Scripts\seccheck lab down      # add --volumes to also wipe DVWA's database
```

`lab up` writes the test accounts (2 users + 1 admin per target) to
`lab/.env.lab`, which is git-ignored. Juice Shop users are registered with random
passwords; DVWA's are its built-in accounts (gordonb, pablo, admin). DVWA runs at security level "low"; the image's own
default, "impossible", has nothing to find. Re-running
reuses the existing passwords.

Scope files: [`scope.juiceshop.yaml`](scope.juiceshop.yaml), [`scope.dvwa.yaml`](scope.dvwa.yaml), [`scope.chatbot.yaml`](scope.chatbot.yaml).
Tests marked `lab` run against the live lab and are skipped when it's down.

**Don't expose these.** They are vulnerable on purpose. Keep the `127.0.0.1:`
port bindings in `docker-compose.yml` (a test checks this).
