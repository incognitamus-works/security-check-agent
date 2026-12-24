"""Config review (PLAN.md section 7): questions only the owner can answer.

Password storage, backups, logging and so on can't be seen from outside. The
owner picks one answer per question; each answer has a fixed rating, so nothing
is guessed from free text. The result is kept apart from probed findings and
says where each answer came from. A question nobody answered is "not assessed",
never a pass.

The agent itself reads no server and runs no command. With ``config_review:
via_access`` a person who looked at the server may mark an answer ``verified``
and say what they looked at.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from seccheck.models.findings import FindingSource, Severity

Mode = Literal["ask", "skip", "via_access"]


class Rating(StrEnum):
    GOOD = "good"
    GAP = "gap"
    UNKNOWN = "unknown"  # the owner doesn't know: worth finding out
    NOT_ASSESSED = "not_assessed"


@dataclass(frozen=True)
class Option:
    label: str
    severity: Severity | None = None  # set: this answer is a gap


@dataclass(frozen=True)
class Question:
    id: str
    title: str
    ask: str
    options: Mapping[str, Option]
    recommendation: str


DONT_KNOW = "dont_know"
_H, _M, _L = Severity.HIGH, Severity.MEDIUM, Severity.LOW

QUESTIONS: dict[str, Question] = {q.id: q for q in (
    Question("K1", "Password storage", "How are customer passwords stored (database, logs and backups)?", {
        "strong_hash": Option("Salted bcrypt, scrypt or argon2 hash everywhere"),
        "external": Option("Not stored here: a login provider handles them"),
        "weak_hash": Option("A fast or unsalted hash (MD5, SHA-1, SHA-256 ...)", _H),
        "readable": Option("Readable somewhere: plain text or reversible encryption", Severity.CRITICAL),
    }, "Store only salted bcrypt, scrypt or argon2 hashes, rehash old ones at the next login, and remove passwords "
       "from logs and old backups."),
    Question("K2", "Backups", "Are there backups, and has a restore been tested?", {
        "tested": Option("Regular, encrypted, stored elsewhere, and a restore was tested"),
        "untested": Option("Regular and stored elsewhere, but unencrypted or never restored as a test", _M),
        "same_server": Option("Only on the same server", _H),
        "none": Option("No regular backups", _H),
    }, "Back up on a schedule to a separate, encrypted location, and test a restore at least twice a year."),
    Question("K3", "Logging", "Are logins, admin actions and errors logged?", {
        "full": Option("Yes, kept for months, protected from changes, without passwords or personal data"),
        "partial": Option("Partly, or kept only briefly", _M),
        "secrets_in_logs": Option("Yes, but passwords, tokens or personal data end up in the logs", _H),
        "none": Option("No", _H),
    }, "Log logins, admin actions and errors for at least 90 days where the web server can't change them, and mask "
       "secrets and personal data."),
    Question("K4", "Monitoring and alerts", "Is anyone alerted about downtime, error spikes or repeated failed logins?", {
        "alerts": Option("Yes, someone is alerted for all of these"),
        "downtime_only": Option("Only when the site is down", _M),
        "none": Option("No", _M),
    }, "Set alerts for downtime, error spikes and repeated failed logins, and name who receives them."),
    Question("K5", "Secrets management", "Where are API keys and database passwords kept?", {
        "managed": Option("In a vault or environment settings, never in the code, and changed when staff leave"),
        "not_rotated": Option("Outside the code, but not changed when staff leave", _M),
        "in_code": Option("In the code repository", _H),
    }, "Move secrets out of the code, replace every one that was ever committed, and change them when staff leave."),
    Question("K6", "Updates", "How are the server, framework and dependencies updated?", {
        "scheduled": Option("On a schedule, with urgent security fixes within days"),
        "ad_hoc": Option("Now and then", _M),
        "never": Option("Rarely or never", _H),
    }, "Update monthly, apply urgent security fixes within days, and turn on automatic dependency alerts."),
    Question("K7", "Incident plan", "Is it written down what to do after a break-in?", {
        "written": Option("Yes: who to call, how to take the site offline, how customers are told"),
        "informal": Option("Known, but not written down", _L),
        "none": Option("No", _M),
    }, "Write one page: who to call, how to take the site offline, who tells customers and authorities, and by when."),
    Question("K8", "Password policy", "Which passwords can customers choose?", {
        "strong": Option("At least 8 characters, and common or leaked passwords are refused"),
        "external": Option("Not chosen here: a login provider handles them, or there are no customer accounts"),
        "length_only": Option("At least 8 characters, but common passwords such as 'password1' are accepted", _L),
        "weak": Option("Fewer than 8 characters are accepted, or there is no rule", _M),
    }, "Ask for at least 8 characters, refuse common and leaked passwords, and check this on the server, not only in "
       "the browser."),
    Question("K9", "Sign-up limits", "What stops someone from creating many fake accounts?", {
        "limited": Option("Sign-ups are limited or need a CAPTCHA, and the email address must be confirmed"),
        "closed": Option("Customers can't sign up themselves"),
        "partial": Option("Only one of these: a limit or CAPTCHA, or a confirmed email address", _L),
        "none": Option("Nothing", _M),
    }, "Limit sign-ups per address and per hour, add a CAPTCHA when they spike, and keep an account inactive until its "
       "email address is confirmed."),
    Question("K10", "Sessions after a password change", "When a customer changes or resets their password, are they logged out everywhere else?", {
        "all_ended": Option("Yes, all other sessions and 'remember me' logins end"),
        "external": Option("A login provider handles this, or there are no customer accounts"),
        "some_remain": Option("Partly: some stay valid, such as 'remember me' logins or app tokens", _M),
        "all_remain": Option("No, other devices stay logged in", _M),
    }, "End all other sessions, 'remember me' logins and tokens when a password is changed or reset, so that a thief is "
       "logged out too."),
)}  # fmt: skip


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Answer(_Strict):
    answer: str
    note: str = Field(default="", max_length=500)
    verified: bool = False  # someone with access looked, rather than recalling
    looked_at: str = Field(default="", max_length=300)  # what they looked at

    @model_validator(mode="after")
    def _say_what(self) -> Answer:
        if self.verified and not self.looked_at.strip():
            raise ValueError("a verified answer must say what was looked at (looked_at)")
        return self


class ConfigAnswers(_Strict):
    """The owner's answers file."""

    answered_by: str = Field(min_length=1)
    answered_on: date
    answers: dict[str, Answer | None] = Field(default_factory=dict)  # None: left blank

    @field_validator("answers")
    @classmethod
    def _known(cls, v: dict[str, Answer | None]) -> dict[str, Answer | None]:
        for qid, a in v.items():
            if qid not in QUESTIONS:
                raise ValueError(f"unknown question {qid!r}")
            if a is not None and a.answer != DONT_KNOW and a.answer not in QUESTIONS[qid].options:
                raise ValueError(f"{qid}: {a.answer!r} is not one of {', '.join([*QUESTIONS[qid].options, DONT_KNOW])}")
        return v


class ConfigReviewItem(_Strict):
    id: str
    title: str
    rating: Rating
    severity: Severity | None = None
    answer: str = ""
    note: str = ""
    looked_at: str = ""
    recommendation: str = ""  # only for a gap or an unknown
    source: FindingSource = FindingSource.OWNER_REPORTED


class ConfigReview(_Strict):
    mode: Mode
    answered_by: str = ""
    answered_on: date | None = None
    items: list[ConfigReviewItem]

    def by_rating(self, rating: Rating) -> list[ConfigReviewItem]:
        return [i for i in self.items if i.rating is rating]


class ConfigAnswersError(Exception):
    """The answers file can't be used. The message holds one line per problem."""


def build_review(mode: Mode, answers: ConfigAnswers | None = None) -> ConfigReview:
    """Rate the answers. Every question is listed; unanswered ones (all, if skipped) are "not assessed"."""
    if mode == "skip":
        answers = None
    items = []
    for q in QUESTIONS.values():
        a = answers.answers.get(q.id) if answers else None
        if a is None:
            items.append(ConfigReviewItem(id=q.id, title=q.title, rating=Rating.NOT_ASSESSED))
            continue
        if a.verified and mode != "via_access":
            raise ConfigAnswersError(f"{q.id}: verified answers need config_review: via_access in scope.yaml")
        opt = q.options.get(a.answer)  # None: don't know
        rating = Rating.UNKNOWN if opt is None else Rating.GAP if opt.severity else Rating.GOOD
        items.append(ConfigReviewItem(
            id=q.id, title=q.title, rating=rating, severity=opt.severity if opt else None,
            answer=opt.label if opt else "Don't know", note=a.note, looked_at=a.looked_at if a.verified else "",
            recommendation="" if rating is Rating.GOOD else q.recommendation,
            source=FindingSource.VERIFIED_VIA_ACCESS if a.verified else FindingSource.OWNER_REPORTED,
        ))  # fmt: skip
    return ConfigReview(mode=mode, answered_by=answers.answered_by if answers else "",
                        answered_on=answers.answered_on if answers else None, items=items)  # fmt: skip


def load_answers(path: str | Path) -> ConfigAnswers:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigAnswersError(f"cannot read {path}: {e}") from None
    except yaml.YAMLError as e:
        raise ConfigAnswersError(f"{path}: not valid YAML: {e}") from None
    if not isinstance(data, dict):
        raise ConfigAnswersError(f"{path}: expected a mapping at the top level")
    try:
        return ConfigAnswers.model_validate(data)
    except ValidationError as e:
        raise ConfigAnswersError("\n".join(
            f"{'.'.join(str(x) for x in err['loc'])}: {err['msg'].removeprefix('Value error, ')}" for err in e.errors()
        )) from None  # fmt: skip


def save_answers(path: str | Path, answers: ConfigAnswers) -> None:
    text = yaml.safe_dump(answers.model_dump(mode="json", exclude_defaults=True), sort_keys=False, allow_unicode=True)
    Path(path).write_text("# Owner-reported config review. Don't put passwords or keys in here.\n" + text, encoding="utf-8")


def template(today: date) -> str:
    """A blank answers file, every option explained, to send to the owner."""
    out = ["# Config review. Pick one answer per question; leave it empty to skip the question.",
           "# Don't put passwords or keys in here.", 'answered_by: "Name, role"', f"answered_on: {today}", "answers:"]  # fmt: skip
    for q in QUESTIONS.values():
        out.append(f"  # {q.title}: {q.ask}")
        out += [f"  #   {key}: {o.label}" for key, o in q.options.items()]
        out += [f"  #   {DONT_KNOW}: Don't know", f"  {q.id}:   # {{ answer: ..., note: \"\" }}"]
    return "\n".join(out) + "\n"
