from __future__ import annotations

import copy
from datetime import date
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from seccheck.cli import app
from seccheck.models import CATALOG, Scope, expand_check_ids, scope_problems
from seccheck.models.scope import ScopeError, load_scope

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
TODAY = date(2026, 12, 17)
ALL_ENV = {n: "x" for n in ["SC_USER1", "SC_PASS1", "SC_USER2", "SC_PASS2", "SC_ADMIN", "SC_ADMINPASS"]}


def staging() -> dict:
    return yaml.safe_load((EXAMPLES / "scope.staging.example.yaml").read_text(encoding="utf-8"))


def production() -> dict:
    return yaml.safe_load((EXAMPLES / "scope.production.example.yaml").read_text(encoding="utf-8"))


def errors_of(data: dict) -> str:
    with pytest.raises(ValidationError) as e:
        Scope.model_validate(data)
    return str(e.value)


# --- catalog ---------------------------------------------------------------


def test_catalog_matches_plan_totals():
    assert len(CATALOG) == 86
    pri = [c.priority.value for c in CATALOG.values()]
    assert (pri.count("H"), pri.count("M"), pri.count("L")) == (45, 32, 9)
    assert "C2.2" not in CATALOG  # merged into C2.1


def test_expand_categories():
    assert expand_check_ids(["C3"]) == {"C3.1", "C3.2", "C3.3", "C3.4", "C3.5", "C3.6"}
    assert "C1.1" not in expand_check_ids(["C10"])  # C1 prefix must not match C10
    with pytest.raises(ValueError):
        expand_check_ids(["C99"])


# --- examples are valid ------------------------------------------------------


@pytest.mark.parametrize("name", ["scope.staging.example.yaml", "scope.production.example.yaml"])
def test_examples_load_cleanly(name):
    scope = load_scope(EXAMPLES / name)
    p = scope_problems(scope, today=TODAY, env=ALL_ENV)
    assert p.errors == []
    assert p.warnings == []


def test_selected_respects_disable():
    scope = Scope.model_validate(staging())
    sel = scope.checks.selected()
    assert "C4.1" in sel and "C5.1" not in sel and "C6.5" not in sel


# --- R1: scope and authorization ------------------------------------------------


def test_target_must_be_in_allowed_hosts():
    d = staging()
    d["target"] = "https://evil.example.org"
    assert "not in allowed_hosts" in errors_of(d)


@pytest.mark.parametrize("host", ["*.example.com", "https://example.com", "example.com:8443", "example.com/path"])
def test_allowed_hosts_must_be_bare_names(host):
    d = staging()
    d["allowed_hosts"] = [host]
    errors_of(d)


def test_hosts_normalized_case_insensitive():
    d = staging()
    d["allowed_hosts"] = ["Staging.Example.COM."]
    assert Scope.model_validate(d).allowed_hosts == ["staging.example.com"]


def test_authorization_required():
    d = staging()
    del d["authorization"]
    assert "authorization" in errors_of(d)


def test_expired_authorization_refuses_to_run():
    scope = Scope.model_validate(staging())
    p = scope_problems(scope, today=date(2027, 2, 1), env=ALL_ENV)
    assert any("expired" in e for e in p.errors)


def test_unknown_fields_rejected():
    d = staging()
    d["targets"] = ["x"]
    assert "unknown field" in str(pytest.raises(ScopeError, _load_dict, d).value)


def test_inline_password_rejected():
    d = staging()
    d["test_accounts"][0]["password"] = "hunter2"
    msg = str(pytest.raises(ScopeError, _load_dict, d).value)
    assert "environment variables" in msg
    assert "hunter2" not in msg  # never echo the secret back


def test_env_var_names_validated():
    d = staging()
    d["test_accounts"][0]["password_env"] = "my password"
    assert "environment variable name" in errors_of(d)


def test_missing_env_vars_warn():
    scope = Scope.model_validate(staging())
    p = scope_problems(scope, today=TODAY, env={})
    assert p.errors == []
    assert any("SC_PASS1" in w for w in p.warnings)


# --- R2 / R7: environments and purchases ------------------------------------------


def test_live_payments_not_allowed_on_staging():
    d = staging()
    d["payments"]["mode"] = "live"
    assert "not allowed on staging" in errors_of(d)


def test_live_payments_need_purchase_approval():
    d = production()
    d["production_purchases"]["enabled"] = False
    d["payments"] = {"provider": "stripe", "mode": "live"}
    assert "requires production_purchases.enabled" in errors_of(d)


@pytest.mark.parametrize("cid", ["C4.6", "C4.10", "C4.12"])
def test_r7_3_forbidden_checks(cid):
    d = production()
    d["production_purchases"]["allowed_checks"].append(cid)
    assert "never runs on production" in errors_of(d)


def test_only_purchase_checks_may_place_orders():
    d = production()
    d["production_purchases"]["allowed_checks"] = ["C3.1"]
    assert "not a purchase check" in errors_of(d)


@pytest.mark.parametrize("field", ["max_total_spend", "approval_reference", "order_note", "window"])
def test_enabled_purchases_need_every_field(field):
    d = production()
    del d["production_purchases"][field]
    assert field in errors_of(d)


def test_per_order_cap_not_above_total():
    d = production()
    d["production_purchases"]["max_per_order"] = 100
    assert "max_per_order" in errors_of(d)


def test_spend_caps_must_be_positive():
    d = production()
    d["production_purchases"]["max_total_spend"] = 0
    errors_of(d)


def test_purchase_window_order_and_authorization():
    d = production()
    d["production_purchases"]["window"] = {"start": "2027-01-10T12:00", "end": "2027-01-10T09:00"}
    assert "after window.start" in errors_of(d)
    d = production()
    d["production_purchases"]["window"] = {"start": "2027-03-01T09:00", "end": "2027-03-01T12:00"}
    assert "after the authorization expires" in errors_of(d)


def test_disabled_purchases_need_nothing_else():
    d = production()
    d["production_purchases"] = {"enabled": False}
    scope = Scope.model_validate(d)
    assert not scope.purchases_active
    p = scope_problems(scope, today=TODAY, env=ALL_ENV)
    assert any("only C4.0 runs" in w for w in p.warnings)


def test_purchases_on_staging_are_ignored_with_warning():
    d = staging()
    d["production_purchases"] = production()["production_purchases"]
    scope = Scope.model_validate(d)
    assert not scope.purchases_active
    assert any("ignored" in w for w in scope_problems(scope, today=TODAY, env=ALL_ENV).warnings)


def test_staging_only_checks_on_production_warn():
    d = production()
    d["checks"] = {"enable": ["C1", "C6.8"]}
    p = scope_problems(Scope.model_validate(d), today=TODAY, env=ALL_ENV)
    assert any("C6.8" in w for w in p.warnings)


# --- R5 / R8 -------------------------------------------------------------------------


def test_rate_limit_bounds():
    d = staging()
    d["limits"]["rps"] = 0
    errors_of(d)
    d["limits"]["rps"] = 500
    errors_of(d)


def test_pre_approved_consistency():
    d = staging()
    d["on_doubtful"] = "pre_approved"
    assert "pre_approved_checks" in errors_of(d)
    d = staging()
    d["pre_approved_checks"] = ["C3.1"]
    assert "only takes effect" in errors_of(d)
    d["on_doubtful"] = "pre_approved"
    d["pre_approved_checks"] = ["C3"]  # categories are not accepted here
    assert "check ids" in errors_of(d)


def test_enable_and_disable_overlap():
    d = staging()
    d["checks"] = {"enable": ["C1"], "disable": ["C1"]}
    assert "both enable and disable" in errors_of(d)


def test_unknown_check_ref():
    d = staging()
    d["checks"] = {"enable": ["C1", "C2.2"]}
    assert "unknown check" in errors_of(d)


# --- CLI -----------------------------------------------------------------------------


def _load_dict(d: dict, tmp: Path | None = None) -> Scope:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "scope.yaml"
        f.write_text(yaml.safe_dump(copy.deepcopy(d), sort_keys=False), encoding="utf-8")
        return load_scope(f)


def test_cli_validate_ok(monkeypatch):
    for k, v in ALL_ENV.items():
        monkeypatch.setenv(k, v)
    r = CliRunner().invoke(app, ["validate", str(EXAMPLES / "scope.staging.example.yaml")])
    assert r.exit_code == 0, r.output
    assert "OK" in r.output


def test_cli_validate_rejects(tmp_path):
    d = staging()
    d["target"] = "https://elsewhere.example.net"
    f = tmp_path / "scope.yaml"
    f.write_text(yaml.safe_dump(d), encoding="utf-8")
    r = CliRunner().invoke(app, ["validate", str(f)])
    assert r.exit_code == 1
    assert "not in allowed_hosts" in r.output


def test_cli_missing_file(tmp_path):
    r = CliRunner().invoke(app, ["validate", str(tmp_path / "nope.yaml")])
    assert r.exit_code == 1
    assert "file not found" in r.output


def test_cli_checks_lists_catalog():
    r = CliRunner().invoke(app, ["checks", "C4"])
    assert r.exit_code == 0
    assert "C4.6" in r.output and "C3.1" not in r.output
