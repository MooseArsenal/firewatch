"""Run a rule against fixtures and say what the result means.

Each fixture a rule fires on (or should have fired on) gets an outcome:

  hit     fired on a true positive for one of the rule's techniques
  other   fired on a true positive for a different technique
  benign  fired on a benign true positive (real behaviour, authorised)
  noise   fired on a false positive: the rule needs tuning
  miss    stayed quiet on a true positive for one of the rule's techniques

A rule's health is the worst thing that is true of it:

  failing   a pinned expectation is not met
  noisy     it fires on at least one false positive
  unproven  it fires on no sample of its techniques' behaviour (a true
            positive, or a benign true positive, where the behaviour is real)
  verified  none of the above
"""
from __future__ import annotations

import time
from typing import Iterable

from .sigma import Rule, SigmaError, evaluate_sequence

HEALTH_ORDER = ("verified", "noisy", "failing", "unproven")
RUN_BUDGET_SECONDS = 5.0


def events_of(fx: dict) -> list[tuple[float, dict]]:
    """A sample as a list of (seconds, fields). Most samples are one event."""
    if fx.get("events"):
        return [(e["t"], e["fields"]) for e in fx["events"]]
    return [(0.0, fx["fields"])]


def run_rule(rule: Rule, fixtures: Iterable[dict], pins: dict[str, str] | None = None,
             budget_seconds: float = RUN_BUDGET_SECONDS) -> dict:
    pins = pins or {}
    wanted = set(rule.techniques)
    deadline = time.monotonic() + budget_seconds
    rows: list[dict] = []
    counts = {"hit": 0, "other": 0, "benign": 0, "noise": 0, "miss": 0}
    pin_failures: list[dict] = []
    tested = 0
    seen: set[str] = set()
    proven = False

    for fx in fixtures:
        if time.monotonic() > deadline:
            raise SigmaError("the rule took too long to test; simplify its regular "
                             "expressions or value lists")
        tested += 1
        seen.add(fx["id"])
        fired, matched = evaluate_sequence(rule, events_of(fx))
        fx_techniques = {fx["technique"], *fx.get("also_techniques", [])} - {""}
        relevant = bool(wanted & fx_techniques)
        outcome = None
        if fired:
            if fx["verdict"] == "false_positive":
                outcome = "noise"
            elif fx["verdict"] == "benign_true_positive":
                outcome = "benign"
                proven = proven or relevant
            else:
                outcome = "hit" if relevant else "other"
                proven = proven or relevant
        elif relevant and fx["verdict"] == "true_positive":
            outcome = "miss"

        pin = pins.get(fx["id"])
        pin_ok = None
        if pin:
            pin_ok = fired if pin == "fire" else not fired
            if not pin_ok:
                pin_failures.append({"fixture_id": fx["id"], "title": fx["title"], "expect": pin})
        if outcome or pin:
            if outcome:
                counts[outcome] += 1
            rows.append({
                "fixture_id": fx["id"], "title": fx["title"], "verdict": fx["verdict"],
                "technique": fx["technique"], "fired": fired, "outcome": outcome,
                "matched": matched, "pin": pin, "pin_ok": pin_ok,
            })

    # A pin on a sample event that no longer exists cannot be checked.
    stale = sorted(set(pins) - seen)

    if pin_failures:
        health = "failing"
    elif counts["noise"]:
        health = "noisy"
    elif not proven:
        health = "unproven"
    else:
        health = "verified"

    order = {"miss": 0, "noise": 1, "hit": 2, "benign": 3, "other": 4, None: 5}
    rows.sort(key=lambda r: (r["pin_ok"] is not False, order[r["outcome"]], r["fixture_id"]))
    return {
        "health": health, "counts": counts, "tested": tested, "results": rows,
        "pin_failures": pin_failures, "stale_pins": stale,
        "has_technique": bool(wanted),
    }


def summarize(run: dict) -> dict:
    """The part of a run worth storing on the rule."""
    return {"health": run["health"], "counts": run["counts"], "tested": run["tested"],
            "pin_failures": len(run["pin_failures"])}
