"""Benchmark (B17): answer keys, scoring, comparing versions, the scorecard and the CLI.

No test here runs a benchmark. The ``lab`` tests only check that the answer keys still
cover everything the lab applications list themselves.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from typer.testing import CliRunner

from seccheck import cli
from seccheck.checks.base import ModuleRegistry, installed_modules
from seccheck.lab.benchmark import (
    AnswerKey,
    BenchmarkError,
    History,
    IssueStatus,
    RecordedRun,
    benchmark_scope,
    compare,
    load_key,
    load_keys,
    record,
    render_scorecard,
    score,
    unusable,
)
from seccheck.lab.setup import DVWA_URL, JUICE_URL, LabError
from seccheck.models.checks import CATALOG
from seccheck.models.findings import CheckOutcome, Finding, OutcomeStatus, Severity, VerificationStatus
from seccheck.models.run import ReconSummary, RunResult
from seccheck.models.scope import load_scope

NOW = datetime(2026, 12, 23, 12, tzinfo=UTC)
KEYS = cli.LAB_DIR / "benchmark"


def make_key(**kw) -> AnswerKey:
    return AnswerKey.model_validate({
        "name": "shop", "app": "Test shop 1.0", "source": "made up", "scope": "scope.shop.yaml", "pre_approved": ["C5.3"],
        "issues": [
            {"id": "sqli", "title": "SQL injection in search", "refs": ["a"], "found_by": [{"check": "C5.1", "path": "/search"}]},
            {"id": "cors", "title": "Open CORS", "refs": ["b"], "found_by": [{"check": "C7.4"}]},
            {"id": "blind", "title": "Blind SQL injection", "refs": ["c"], "found_by": [{"check": "C5.1", "path": "/blind"}],
             "gap": "not sent on purpose"},
            {"id": "puzzle", "title": "Weak cipher", "refs": ["d"], "gap": "no check"},
        ],
        "also_true": [{"check": "C7.1", "title": "Content-Security-Policy", "why": "the header is not there"}],
        "false_alarms": [{"check": "C7.5", "path": "/away", "why": "the redirect stays on the site"}],
        "features": {"present": ["LOGIN", "SEARCH"], "absent": ["OAUTH"]},
        **kw,
    })  # fmt: skip


def finding(check: str, title: str = "x", path: str = "/", status: str = "confirmed", n: int = 1, **kw) -> Finding:
    return Finding(id=f"F{n}", check_id=check, title=title, severity=Severity.HIGH, status=VerificationStatus(status),
                   url=f"http://127.0.0.1:3000{path}", description="d", business_impact="i", recommendation="r", found_at=NOW, **kw)  # fmt: skip


def make_result(*findings: Finding, not_run: dict[str, str] | None = None, features=("LOGIN", "SEARCH"), logged_in=True, mode="browser",
                stopped=None, run_id="run-1", target="http://127.0.0.1:3000") -> RunResult:  # fmt: skip
    not_run = not_run or {}
    return RunResult(
        run_id=run_id, target=target, environment="staging", authorization="lab", started_at=NOW,
        finished_at=NOW + timedelta(minutes=3), stopped=stopped, order=[], requests_sent=100,
        recon=ReconSummary(mode=mode, pages=1, endpoints=1, api_endpoints=1, features=list(features), flows=[], tech=[],
                           logged_in=logged_in),
        outcomes=[CheckOutcome(check_id=c, status=OutcomeStatus.NOT_APPLICABLE if c in not_run else OutcomeStatus.RAN,
                               reason=not_run.get(c)) for c in CATALOG],
        findings=list(findings),
    )  # fmt: skip


def make_run(*findings: Finding, **kw) -> RecordedRun:
    return record("shop", make_result(*findings, **kw), commit="abc1234")


def statuses(s) -> dict[str, str]:  # noqa: ANN001
    return {i.issue.id: i.status.value for i in s.issues}


# -- scoring -----------------------------------------------------------------------------------------


def test_found_missed_and_gaps():
    s = score(make_run(finding("C5.1", path="/search?q=1")), make_key())
    assert statuses(s) == {"sqli": "found", "cors": "missed", "blind": "gap", "puzzle": "gap"}
    assert s.found_share == 0.25  # gaps count against the total
    assert s.covered_share == 0.5


def test_a_finding_elsewhere_does_not_count():
    s = score(make_run(finding("C5.1", path="/search/other")), make_key())
    assert statuses(s)["sqli"] == "missed"
    assert [f.path for f in s.unreviewed] == ["/search/other"]


def test_a_gap_that_is_found_counts_as_found():
    assert statuses(score(make_run(finding("C5.1", path="/blind")), make_key()))["blind"] == "found"


def test_check_that_did_not_run_is_told_apart_from_a_miss():
    s = score(make_run(not_run={"C7.4": "needs an API; recon found none"}), make_key())
    row = next(i for i in s.issues if i.issue.id == "cors")
    assert row.status is IssueStatus.NOT_RUN and "needs an API" in row.note
    assert s.covered_share == 0  # still a failure to find it


def test_false_alarms_unreviewed_and_true_findings():
    s = score(make_run(
        finding("C5.1", path="/search"), finding("C7.1", "Missing Content-Security-Policy header", n=2),
        finding("C7.5", path="/away", n=3), finding("C1.1", "Backup file", path="/x.bak", n=4)), make_key())  # fmt: skip
    assert len(s.true) == 2 and [w for _, w in s.false] == ["the redirect stays on the site"]
    assert [f.check for f in s.unreviewed] == ["C1.1"]
    assert s.false_share == pytest.approx(1 / 3)  # the unreviewed one is not in it


def test_not_reproduced_counts_as_neither_found_nor_false():
    s = score(make_run(finding("C5.1", path="/search", status="not_reproduced"),
                       finding("C7.5", path="/away", status="not_reproduced", n=2)), make_key())  # fmt: skip
    assert statuses(s)["sqli"] == "missed" and not s.false and s.not_reproduced == 2
    assert "did not reproduce" in s.issues[0].note


def test_no_findings_gives_no_false_alarm_rate():
    assert score(make_run(), make_key()).false_share is None


def test_chains_are_judged_too():
    run = make_run(finding("C5.1", path="/search"), finding("C8.3", "Admin takeover", n=2, chained_from=["F1"]))
    assert [f.check for f in score(run, make_key()).unreviewed] == ["C8.3"]


def test_crashed_checks_are_shown():
    result = make_result()
    i = next(i for i, o in enumerate(result.outcomes) if o.check_id == "C7.4")
    result.outcomes[i] = CheckOutcome(check_id="C7.4", status=OutcomeStatus.ERROR, reason="module failed: NameError")
    run = record("shop", result)
    s, fine = score(run, make_key()), score(make_run(), make_key())
    assert s.crashed == {"C7.4": "module failed: NameError"} and statuses(s)["cors"] == "not run"
    assert "now crashes: C7.4 (module failed: NameError)" in compare(fine, s).worse
    assert "no longer crashes: C7.4" in compare(s, fine).better
    assert "Checks that crashed (1)" in render_scorecard({"shop": make_key()}, History(runs=[run]))


def test_a_key_that_contradicts_itself_is_refused():
    key = make_key(also_true=[{"check": "C7.5", "why": "really"}])
    with pytest.raises(BenchmarkError, match="both right and wrong"):
        score(make_run(finding("C7.5", path="/away")), key)


def test_single_page_app_routes_are_kept():
    run = make_run(finding("C1.4", path="/#/score-board"), finding("C1.4", path="/page?x=1#top", n=2))
    assert [f.path for f in run.findings] == ["/#/score-board", "/page"]


def test_recon_features():
    s = score(make_run(features=["LOGIN", "OAUTH", "CHECKOUT"]), make_key())
    assert s.features_missed == ["SEARCH"] and s.features_wrong == ["OAUTH"]


def test_compare():
    key = make_key()
    a = score(make_run(finding("C5.1", path="/search")), key)
    b = score(make_run(finding("C7.4"), finding("C7.5", "Open redirect", path="/away", n=2), features=["LOGIN"]), key)
    c = compare(a, b)
    assert c.better == ["now found: Open CORS"]
    assert c.worse == ["no longer found: SQL injection in search", "new false alarm: C7.5 Open redirect (/away)", "recon misses: SEARCH"]
    assert compare(a, a).better == compare(a, a).worse == []


@pytest.mark.parametrize(("kw", "why"), [({"stopped": "budget"}, "stopped early"), ({"logged_in": False}, "could not log in"),
                                         ({"mode": "http"}, "did not use the browser")])
def test_broken_runs_are_not_scored(kw, why):
    assert why in unusable(make_result(**kw))
    assert unusable(make_result()) is None


# -- answer key ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(("kw", "message"), [
    ({"issues": [{"id": "a", "title": "t", "refs": ["r"]}]}, "needs found_by"),
    ({"issues": [{"id": "a", "title": "t", "refs": ["r"], "found_by": [{"check": "C99.1"}]}]}, "unknown check"),
    ({"issues": [{"id": "a", "title": "t", "refs": ["r"], "found_by": [{"check": "C5.1", "path": "("}]}]}, "regular expression"),
    ({"issues": [{"id": "a", "title": "t", "refs": [r], "gap": "g"} for r in "xy"]}, "used twice"),
    ({"not_issues": {"a": "why"}}, "both as an issue"),
    ({"disabled": {"C5": "why"}}, "both disabled and pre-approved"),
    ({"features": {"present": ["TELEPATHY"]}}, "unknown feature"),
])  # fmt: skip
def test_bad_keys_are_refused(kw, message):
    with pytest.raises(ValueError, match=message):
        make_key(**kw)


def test_missing_or_broken_key_file(tmp_path):
    with pytest.raises(BenchmarkError, match="no answer key"):
        load_key(tmp_path / "nope.yaml")
    (tmp_path / "bad.yaml").write_text("name: x\n", encoding="utf-8")
    with pytest.raises(BenchmarkError):
        load_key(tmp_path / "bad.yaml")


def test_shipped_keys():
    keys = load_keys(KEYS)
    assert set(keys) == {"dvwa", "juiceshop"}
    built = ModuleRegistry(installed_modules()).available()
    for key in keys.values():
        scope = benchmark_scope(load_scope(cli.LAB_DIR / key.scope), key)
        assert scope.on_doubtful == "pre_approved"
        assert not key.disabled_checks & scope.checks.selected()
        for i in key.issues:
            for m in i.found_by:
                assert m.check in built or i.gap, f"{key.name}/{i.id}: {m.check} is not built, so it needs a gap"
                assert m.check not in key.disabled_checks or i.gap, f"{key.name}/{i.id}: {m.check} is disabled, so it needs a gap"


def test_approvals_only_for_this_machine():
    data = load_scope(cli.LAB_DIR / "scope.dvwa.yaml").model_dump()
    data |= {"target": "http://staging.example.com", "allowed_hosts": ["staging.example.com"]}
    with pytest.raises(LabError):
        benchmark_scope(type(load_scope(cli.LAB_DIR / "scope.dvwa.yaml")).model_validate(data), make_key())


# -- history and scorecard ------------------------------------------------------------------------------


def test_history_round_trip(tmp_path):
    h = History()
    h.add(make_run(finding("C5.1", path="/search")))
    h.add(make_run(run_id="run-2"))
    h.add(make_run(finding("C7.4"), run_id="run-2"))  # recorded again: replaced
    h.save(tmp_path / "history.json")
    again = History.load(tmp_path / "history.json")
    assert again == h and [r.run_id for r in again.runs] == ["run-1", "run-2"]
    assert again.last("shop").findings[0].check == "C7.4" and again.last("other") is None
    assert History.load(tmp_path / "none.json").runs == []
    (tmp_path / "bad.json").write_text('{"runs": 1}', encoding="utf-8")
    with pytest.raises(BenchmarkError):
        History.load(tmp_path / "bad.json")


def test_scorecard():
    h = History()
    h.add(make_run(finding("C5.1", path="/search"), finding("C1.1", "<img src=x> [a](http://evil) | b", n=2)))
    h.add(make_run(finding("C7.4"), finding("C7.5", path="/away", n=2), run_id="run-2"))
    text = render_scorecard({"shop": make_key()}, h)
    assert "| 2026-12-23 | 0.0.1 `abc1234` | 1/4 (25%) | 50% | 1 | 0 | 2 | 0/1 (0%) | 1 | 100 | 3 |" in text
    assert "- worse: no longer found: SQL injection in search" in text and "- better: now found: Open CORS" in text
    assert "| Blind SQL injection | C5.1 | gap | not sent on purpose |" in text and "stays on the site" in text
    only_first = render_scorecard({"shop": make_key()}, History(runs=h.runs[:1]))
    assert r"\<img src=x\> \[a\](http://evil) \| b" in only_first  # site text can't become markup
    assert "No run recorded yet" in render_scorecard({"shop": make_key()}, History())


def test_old_runs_are_scored_with_the_current_key():
    run = make_run(finding("C1.1", "Backup file", path="/x.bak"))
    assert len(score(run, make_key()).unreviewed) == 1
    later = make_key(false_alarms=[{"check": "C1.1", "path": "/x\\.bak", "why": "an empty page"}])
    assert len(score(run, later).false) == 1


# -- CLI ------------------------------------------------------------------------------------------------


def test_cli_score(tmp_path):
    run_dir = tmp_path / "r"
    run_dir.mkdir()
    make_result(target=DVWA_URL).save(run_dir / "results.json")
    res = CliRunner().invoke(cli.app, ["benchmark", "score", str(run_dir), "--target", "dvwa"])
    assert "found:        0 of" in res.output and "false alarms: 0 of 0" in res.output
    wrong = CliRunner().invoke(cli.app, ["benchmark", "score", str(run_dir), "--target", "juiceshop"])
    assert wrong.exit_code == 1 and "not of juiceshop" in wrong.output
    unknown = CliRunner().invoke(cli.app, ["benchmark", "score", str(run_dir), "--target", "nope"])
    assert unknown.exit_code == 2 and "no answer key" in unknown.output


def test_cli_run_crawls_like_a_normal_run(tmp_path, monkeypatch):
    """The first recorded benchmark used the plain HTTP crawler by mistake and saw one page of Juice Shop."""
    seen = {}

    async def fake(ctx, **kw):
        seen.update(kw)
        return make_result(target=DVWA_URL, stopped="test")

    monkeypatch.setattr("seccheck.orchestrator.run_orchestrator", fake)
    env = tmp_path / "env"
    env.write_text("", encoding="utf-8")
    res = CliRunner().invoke(cli.app, ["benchmark", "run", "dvwa", "--env-file", str(env), "--runs-dir", str(tmp_path / "runs")])
    assert res.exit_code == 1 and "not scored, the run stopped early" in res.output
    assert seen["browser"] is True and seen["login"] is True


def test_shipped_scorecard_is_current():
    """Editing an answer key changes the scores: `seccheck benchmark scorecard` writes them again."""
    text = render_scorecard(load_keys(KEYS), History.load(KEYS / "history.json"))
    assert (KEYS / "SCORECARD.md").read_text(encoding="utf-8") == text


# -- the lab's own lists ------------------------------------------------------------------------------------


def _get(url: str) -> httpx.Response:
    try:
        return httpx.get(url, timeout=5, trust_env=False)
    except httpx.TransportError:
        pytest.skip("lab not running (seccheck lab up)")


@pytest.mark.lab
def test_juice_shop_key_covers_every_challenge():
    listed = {c["key"] for c in _get(JUICE_URL + "/api/Challenges").json()["data"]}
    key = load_key(KEYS / "juiceshop.yaml")
    named = {r for i in key.issues for r in i.refs} | set(key.not_issues)
    assert named == listed


@pytest.mark.lab
def test_dvwa_key_covers_every_module():
    _get(DVWA_URL + "/login.php")
    with httpx.Client(base_url=DVWA_URL, trust_env=False, timeout=10, follow_redirects=True) as c:
        token = re.search(r"name='user_token' value='([0-9a-f]+)'", c.get("/login.php").text).group(1)
        page = c.post("/login.php", data={"username": "gordonb", "password": "abc123", "Login": "Login", "user_token": token})
        listed = set(re.findall(r"href=\"(?:\.\./)*vulnerabilities/(\w+)/", page.text))
    key = load_key(KEYS / "dvwa.yaml")
    named = {r for i in key.issues for r in i.refs} | set(key.not_issues)
    assert listed and listed <= named, listed - named


def test_a_finding_can_be_judged_by_its_description():
    key = make_key(
        also_true=[{"check": "C1.2", "title": "^Technologies", "detail": "^(?!.*wrong-one)", "why": "it is all there"}],
        false_alarms=[{"check": "C1.2", "title": "^Technologies", "detail": "wrong-one", "why": "not there"}],
    )
    good, bad = finding("C1.2", "Technologies detected"), finding("C1.2", "Technologies detected")
    good.description, bad.description = "recognised: PHP.", "recognised: PHP; wrong-one."
    assert [len(x) for x in (score(record("shop", make_result(good)), key).true, score(record("shop", make_result(good)), key).false)] == [1, 0]
    assert [len(x) for x in (score(record("shop", make_result(bad)), key).true, score(record("shop", make_result(bad)), key).false)] == [0, 1]
