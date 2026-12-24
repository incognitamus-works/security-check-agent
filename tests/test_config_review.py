"""Config review (B15, PLAN.md section 7): rating, answers file, terminal questions, and its own report section."""

from __future__ import annotations

from datetime import date

import pytest
import yaml
from typer.testing import CliRunner

from seccheck.cli import app
from seccheck.models.config_review import (
    DONT_KNOW,
    QUESTIONS,
    ConfigAnswers,
    ConfigAnswersError,
    Rating,
    build_review,
    load_answers,
    template,
)
from seccheck.models.findings import FindingSource
from seccheck.models.run import RunResult
from seccheck.report import build_report, render_markdown
from tests.conftest import make_scope
from tests.test_orchestrator import orch, run, site_map

SECRET = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


def answers(**given) -> ConfigAnswers:
    return ConfigAnswers.model_validate({"answered_by": "Ana, owner", "answered_on": "2026-12-20", "answers": given})


def report_for(ctx_factory, review, **scope_kw) -> tuple[str, object, RunResult]:
    ctx = ctx_factory(make_scope(**scope_kw))
    run(orch(ctx, config_review=review).run(site_map()))
    ctx.close()
    rep = build_report(ctx.run_dir)
    return render_markdown(rep), rep, RunResult.load(ctx.run_dir / "results.json")


def test_ten_questions_each_with_good_and_bad_answers():
    assert list(QUESTIONS) == [f"K{n}" for n in range(1, 11)]
    for q in QUESTIONS.values():
        assert any(o.severity is None for o in q.options.values()) and any(o.severity for o in q.options.values())


def test_ratings():
    r = build_review("ask", answers(K1={"answer": "readable"}, K2={"answer": "tested"}, K3={"answer": DONT_KNOW}, K4=None))
    got = {i.id: (i.rating, i.severity and i.severity.value) for i in r.items}
    assert got["K1"] == (Rating.GAP, "critical") and got["K2"] == (Rating.GOOD, None)
    assert got["K3"] == (Rating.UNKNOWN, None) and got["K4"] == got["K7"] == (Rating.NOT_ASSESSED, None)
    assert all(i.source is FindingSource.OWNER_REPORTED for i in r.items)
    assert all(bool(i.recommendation) == (i.rating in (Rating.GAP, Rating.UNKNOWN)) for i in r.items)


@pytest.mark.parametrize("qid, answer, rating, severity", [
    ("K8", "strong", Rating.GOOD, None), ("K8", "length_only", Rating.GAP, "low"), ("K8", "weak", Rating.GAP, "medium"),
    ("K9", "closed", Rating.GOOD, None), ("K9", "partial", Rating.GAP, "low"), ("K9", "none", Rating.GAP, "medium"),
    ("K10", "all_ended", Rating.GOOD, None), ("K10", "all_remain", Rating.GAP, "medium"),
])  # fmt: skip
def test_account_questions(qid, answer, rating, severity):
    item = next(i for i in build_review("ask", answers(**{qid: {"answer": answer}})).items if i.id == qid)
    assert (item.rating, item.severity and item.severity.value) == (rating, severity)
    assert item.source is FindingSource.OWNER_REPORTED


def test_an_answers_file_with_only_the_first_seven_still_loads():
    r = build_review("ask", answers(**{f"K{n}": {"answer": DONT_KNOW} for n in range(1, 8)}))
    assert [i.rating for i in r.items] == [Rating.UNKNOWN] * 7 + [Rating.NOT_ASSESSED] * 3


def test_skip_ignores_answers():
    assert {i.rating for i in build_review("skip", answers(K2={"answer": "tested"})).items} == {Rating.NOT_ASSESSED}


def test_verified_needs_via_access_and_what_was_looked_at():
    a = answers(K2={"answer": "tested", "verified": True, "looked_at": "backup job settings"})
    with pytest.raises(ConfigAnswersError, match="via_access"):
        build_review("ask", a)
    assert build_review("via_access", a).items[1].source is FindingSource.VERIFIED_VIA_ACCESS
    with pytest.raises(ValueError, match="looked at"):
        answers(K2={"answer": "tested", "verified": True})


@pytest.mark.parametrize("text, message", [
    ("answers: [", "not valid YAML"), ("- a", "mapping"), ("answered_by: a\nanswered_on: 2026-12-20\nanswers: {K9: {answer: x}}", "K9"),
    ("answered_by: a\nanswered_on: 2026-12-20\nanswers: {K1: {answer: x}}", "strong_hash"), ("answers: {}", "answered_by"),
])  # fmt: skip
def test_bad_answers_files_are_explained(tmp_path, text, message):
    p = tmp_path / "a.yaml"
    p.write_text(text)
    with pytest.raises(ConfigAnswersError, match=message):
        load_answers(p)


def test_blank_template_loads_as_not_assessed():
    a = ConfigAnswers.model_validate(yaml.safe_load(template(date(2026, 12, 20))))
    assert {i.rating for i in build_review("ask", a).items} == {Rating.NOT_ASSESSED}


# -- report ------------------------------------------------------------------------------------


def test_report_keeps_owner_answers_apart_from_findings(ctx_factory):
    review = build_review("ask", answers(K1={"answer": "weak_hash", "note": f"token {SECRET} <img src=x>"}, K2={"answer": "tested"}))
    md, rep, res = report_for(ctx_factory, review)
    assert res.findings == [] and rep.findings == [] and rep.summary.highest is None
    section = md.split("## Config review (owner-reported)")[1].split("\n## ")[0]
    assert "**gap** (high)" in section and "| K2 | Backups | good |" in section and "| K7 | Incident plan | not assessed |" in section
    assert "the agent did not check them" in section and "Ana, owner" in section
    assert "owner's own answers show 1 gap" in rep.summary.verdict
    assert SECRET not in md and md.count("<img") == md.count("\\<img") == 1  # shown as text, not as an image


@pytest.mark.parametrize("mode, why", [("skip", "turned off for this run"), ("ask", "Nobody answered")])
def test_unanswered_review_is_not_a_pass(ctx_factory, mode, why):
    md, rep, _ = report_for(ctx_factory, None, config_review=mode)
    section = md.split("## Config review (owner-reported)")[1].split("\n## ")[0]
    assert "**Not assessed.**" in section and why in section and "good or bad" in section


def test_results_from_before_b15_still_make_a_report(ctx_factory):
    _, rep, res = report_for(ctx_factory, None)
    old = res.model_copy(update={"config_review": None})
    assert RunResult.model_validate_json(old.model_dump_json(exclude={"config_review"})).config_review is None
    assert "**Not assessed.**" in render_markdown(rep.model_copy(update={"config_review": None}))


# -- command line --------------------------------------------------------------------------------


def test_cli_asks_and_writes_an_answers_file(tmp_path):
    out = tmp_path / "answers.yaml"
    # K1: a wrong number first, then 3 with a note; K2: 1; K3-K10: Enter; then who answered.
    typed = "9\n3\nold shop\n1\n\n" + "\n" * 8 + "Ana, owner\n"
    r = CliRunner().invoke(app, ["config-review", str(out)], input=typed)
    assert r.exit_code == 0, r.output
    a = load_answers(out)
    assert a.answered_by == "Ana, owner" and {k: v.answer for k, v in a.answers.items()} == {"K1": "weak_hash", "K2": "tested"}
    assert a.answers["K1"].note == "old shop"
    assert CliRunner().invoke(app, ["config-review", str(out)]).exit_code == 1  # never overwrites


def test_cli_template_and_no_answers(tmp_path):
    assert CliRunner().invoke(app, ["config-review", str(tmp_path / "t.yaml"), "--template"]).exit_code == 0
    assert load_answers(tmp_path / "t.yaml").answered_by
    r = CliRunner().invoke(app, ["config-review", str(tmp_path / "n.yaml")], input="\n" * len(QUESTIONS))
    assert r.exit_code == 0 and not (tmp_path / "n.yaml").exists()
