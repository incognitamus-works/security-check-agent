"""Applicability planner (B3, R9): every check gets exactly one status, with a reason."""

from __future__ import annotations

from seccheck.checks import DEFAULT_PRECONDITIONS, Feature, Precondition, SiteFacts, plan_checks
from seccheck.models.checks import CATALOG
from seccheck.models.findings import OutcomeStatus
from tests.conftest import make_scope

F = Feature
ACCOUNTS = [
    {"role": "user", "username_env": "U1", "password_env": "P1"},
    {"role": "user", "username_env": "U2", "password_env": "P2"},
    {"role": "admin", "username_env": "A1", "password_env": "AP1"},
]
ENV_ALL = {k: "x" for k in ("U1", "P1", "U2", "P2", "A1", "AP1")}

SHOP = SiteFacts(features=frozenset({F.FORMS, F.API, F.LOGIN, F.REGISTRATION, F.CHECKOUT, F.COUPONS, F.SEARCH}))


def test_every_check_is_accounted_for_exactly_once():
    plan = plan_checks(make_scope(test_accounts=ACCOUNTS), SHOP, env=ENV_ALL)
    assert set(plan.to_run) | set(plan.outcomes) == set(CATALOG)
    assert not set(plan.to_run) & set(plan.outcomes)
    assert all(o.reason for o in plan.outcomes.values())
    assert set(DEFAULT_PRECONDITIONS) == set(CATALOG)


def test_brochure_site_runs_only_what_applies():
    plan = plan_checks(make_scope(), SiteFacts())
    assert "C1.1" in plan.to_run and "C7.1" in plan.to_run and "C8.4" in plan.to_run
    na = {o.check_id: o.reason for o in plan.by_status(OutcomeStatus.NOT_APPLICABLE)}
    assert na["C4.1"] == "needs a checkout flow; recon found none"
    assert "a login" in na["C2.1"]
    assert "an AI chatbot" in na["C10.1"]
    assert "or" in na["C2.3"]
    assert "no supported platform" in na["C9.1"]


def test_shop_with_accounts():
    plan = plan_checks(make_scope(test_accounts=ACCOUNTS), SHOP, env=ENV_ALL)
    for cid in ("C2.1", "C3.1", "C3.2", "C4.1", "C4.3", "C5.1", "C6.2"):
        assert cid in plan.to_run, cid
    assert "C4.12" in plan.outcomes  # no gift cards


def test_accounts_without_credentials_set_do_not_count():
    plan = plan_checks(make_scope(test_accounts=ACCOUNTS), SHOP, env={"U1": "x", "P1": "x"})
    assert "C2.1" in plan.to_run
    assert "2 user test account" in plan.outcomes["C3.1"].reason
    assert "admin" in plan.outcomes["C3.2"].reason


def test_disabled_and_tier_come_before_applicability():
    scope = make_scope(environment="production", checks={"enable": ["C1", "C4", "C5"], "disable": ["C1.6"]})
    plan = plan_checks(scope, SHOP)
    assert plan.outcomes["C1.6"].status is OutcomeStatus.DISABLED
    assert plan.outcomes["C2.1"].status is OutcomeStatus.DISABLED
    assert plan.outcomes["C4.6"].status is OutcomeStatus.BLOCKED_BY_TIER  # staging only
    assert plan.outcomes["C4.1"].status is OutcomeStatus.BLOCKED_BY_TIER  # no R7 approval
    assert "R7" in plan.outcomes["C4.1"].reason
    assert "C4.0" in plan.to_run  # passive money-flow review always runs on production


def test_purchase_check_runs_on_production_only_when_approved():
    pp = {
        "enabled": True, "approved_by": "Owner", "approval_reference": "p.pdf",
        "window": {"start": "2026-12-20T09:00", "end": "2026-12-20T12:00"}, "payment_source": "store_credit",
        "max_per_order": "5", "max_total_spend": "50", "max_orders": 3, "currency": "EUR",
        "order_note": "SECURITY TEST - DO NOT SHIP", "allowed_checks": ["C4.1"],
    }  # fmt: skip
    plan = plan_checks(make_scope(environment="production", production_purchases=pp), SHOP)
    assert "C4.1" in plan.to_run
    assert "allowed_checks" in plan.outcomes["C4.2"].reason


def test_no_modules_installed_gives_a_full_not_applicable_list():
    plan = plan_checks(make_scope(), SHOP, available=[])
    assert plan.to_run == []
    assert "no check module installed" in plan.outcomes["C1.1"].reason


def test_module_can_override_preconditions():
    plan = plan_checks(make_scope(), SiteFacts(), preconditions={"C7.1": Precondition(requires=frozenset({F.API}))})
    assert "C7.1" in plan.outcomes
