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

## Benchmark

`seccheck benchmark` (build step B17) runs the tool against Juice Shop and DVWA and compares the result with an
answer key: what was found, what was missed, and which findings are wrong. Results are in
[`benchmark/SCORECARD.md`](benchmark/SCORECARD.md).

```powershell
.venv\Scripts\seccheck benchmark run dvwa                 # one target, only shows the score
.venv\Scripts\seccheck benchmark run --record --label B18 # both targets, adds a row to the scorecard
.venv\Scripts\seccheck benchmark score runs\<id> --target dvwa   # score a finished run again; sends nothing
.venv\Scripts\seccheck benchmark scorecard                # after editing an answer key: write the scorecard again
```

`run` ends with exit code 1 if the result is worse than the last recorded one. It takes several minutes per target,
mostly nuclei; the two targets can run at the same time in two terminals. Record from a committed state: a `+` after the
commit means there were local changes.

**It approves doubtful actions by itself** (the `pre_approved` list in the answer key), so it refuses any target that is
not on this machine. It leaves things behind in the lab, such as throwaway accounts and uploaded marker files.

**Answer keys** (`benchmark/<target>.yaml`) are written by hand:

- `issues` come from the application's own list, never from what the tool finds. If nothing can find one yet, `gap` says
  why. It still counts as not found.
- After a run, check every **unreviewed** finding by hand against the live target. Then put it in `also_true` or
  `false_alarms`, with the reason. Don't guess: the false-alarm rate is only as good as this step.
- A finding is matched by `check`, and if given `path`, `title` and `detail` (part of its description). Use `detail` when the
  title doesn't say enough, as for the list of technologies.
- `features` is what recon should see on the site.

`benchmark/history.json` stores what each run reported, not its score. A changed answer key therefore applies to the old
runs too, and all rows can be compared.
