"""Short rounds of random touches. In the hybrid mode the Agent asks for one only when it is stuck;
explore() is the Monkey-only control group and uses the very same round.

Monkey presses without reading labels: the Agent's filter for risky buttons does not apply inside a round."""
import time

EVENTS = 25            # Monkey counts press and release apart: about 12 touches
THROTTLE_MS = 400
MAX_ROUNDS = 3         # hybrid mode, per session
MAX_IDLE = 2           # rounds in a row that led to nothing new
ROUND_S = 12           # limit of one round; a round does not start with less time left
FOCUS_WAIT_S = 10
EMPTY_UI = ("filtered_empty", "no_safe_target")     # the screen was read, and it offers nothing
NOT_STUCK = {"focus_timeout": "focus_lost", "focus_changed": "focus_lost", "external_stuck": "focus_lost",
             "external_limit": "focus_lost", "model_unavailable": "model_error", "model_rejected": "model_error",
             "execute_error": "adb_error", "crash_dialog": "app_error", "anr_dialog": "app_error"}


def scope(focus, package):
    """None while the app is in front or the focus is in transition, else why a round must end."""
    if focus["package"]:
        return None if focus["package"] == package else "other_app"
    if focus["kind"] == "popup":               # a menu of the app, or of somebody else?
        return None if " %s/" % package in focus["raw"].partition("mFocusedApp=")[2] else "other_app"
    if focus["kind"] in ("null", "starting", "missing"):
        return None
    return "system_window" if focus["kind"] == "other" else focus["kind"]


def run_round(driver, package, seed, number, clock, start, sleep):
    """One round with a foreground check before, during and after it. Returns (record, stop reason or None)."""
    began = clock()
    rec = {"round": number, "seed": seed * 100 + number, "t_s": round(began - start, 1), "requested": 0,
           "injected": 0, "stopped": None, "progress": None}

    def watch():
        try:
            return scope(driver.focus(), package)
        except Exception:
            return "focus_error"               # cannot see where the touches go

    try:
        while True:
            focus = driver.focus()
            rec["stopped"] = scope(focus, package)
            if rec["stopped"] or focus["package"] or focus["kind"] == "popup":
                break
            if clock() - began >= FOCUS_WAIT_S:
                rec["stopped"] = "focus_lost"
                break
            sleep(0.5)
        if not rec["stopped"]:
            rec.update(requested=EVENTS, injected=None)
            rec.update(driver.monkey(package, rec["seed"], EVENTS, THROTTLE_MS, ROUND_S, number, watch))
    except Exception as exc:
        rec.update(stopped="error", error=type(exc).__name__, code=getattr(exc, "code", None))
    rec["duration_s"] = round(clock() - began, 1)
    why = rec["stopped"]
    stop = ("monkey_app_crash" if rec.get("crashed") or rec.get("anr") or why in ("crash_dialog", "anr_dialog") else
            "monkey_left_app" if why in ("other_app", "system_window") else
            None if why in (None, "time_limit") else "monkey_error")
    return rec, stop


def totals(log):
    return {"monkey_rounds": sum(r["requested"] > 0 for r in log),
            "monkey_events_requested": sum(r["requested"] for r in log),
            "monkey_events_injected": sum(r["injected"] or 0 for r in log),
            "monkey_events_unknown_rounds": sum(r["injected"] is None for r in log), "monkey_log": log}


class Fallback:
    """Decides when a stuck Agent may ask for a round, and who found each screen."""

    def __init__(self, enabled):
        self.enabled, self.log, self.refused = enabled, [], None
        self.idle, self.fresh, self.looked = 0, False, False
        self.cause, self.found, self.states = "launch", {}, set()

    def see(self, rec):
        """A screen counts for an input only if it is the first new one after that input."""
        if rec["ui_state"] not in (*EMPTY_UI, "ready"):
            return
        self.looked = True
        state = (rec["screen"], rec["control_state"])
        if state not in self.states:
            self.states.add(state)
            self.fresh = True
        if rec["screen"] not in self.found:
            self.found[rec["screen"]] = self.cause
            self.cause = "unattributed"

    def close_round(self):
        if self.log and self.looked and self.log[-1]["progress"] is None:
            self.log[-1]["progress"] = self.fresh
            self.idle = 0 if self.fresh else self.idle + 1

    def refusal(self, trigger, rec, left, last_step):
        """(why no round may start, own stop reason) or (None, None)."""
        self.close_round()
        for no, why, stop in (
                (not self.enabled, "disabled", None),
                (trigger in ("ui_unreadable", "focus_lost"), trigger, None),
                (rec.get("refused_controls"), "refused_control_on_screen", None),
                (self.idle >= MAX_IDLE, "no_progress", "monkey_no_progress"),
                (len(self.log) >= MAX_ROUNDS, "round_limit", "monkey_round_limit"),
                (last_step, "no_step_left", None),
                (left is not None and left < ROUND_S, "not_enough_time", None)):
            if no:
                self.refused = why
                return why, stop
        return None, None

    def run(self, trigger, *args):
        rec, stop = run_round(*args)
        rec["trigger"] = trigger
        self.log.append(rec)
        self.fresh = self.looked = False
        self.cause = "monkey" if rec["injected"] else "unattributed"
        return rec, stop

    def summary(self, stop):
        self.close_round()
        who = list(self.found.values())
        return dict(totals(self.log), monkey_enabled=self.enabled,
                    monkey_trigger_reason=",".join(dict.fromkeys(r["trigger"] for r in self.log)) or None,
                    monkey_not_triggered_reason=self.refused or (None if self.log else "disabled" if not self.enabled
                                                                 else NOT_STUCK.get(stop, "agent_not_stuck")),
                    screens_at_launch=who.count("launch"), screens_discovered_by_agent=who.count("agent"),
                    screens_discovered_by_monkey=who.count("monkey"), screens_unattributed=who.count("unattributed"))


def explore(driver, package, seed, deadline_s, clock=time.monotonic, sleep=time.sleep):
    """Control group: rounds until the budget is used. No model, no UI reading, no return to the app."""
    start, log, stop = clock(), [], None
    while not stop:
        if deadline_s - (clock() - start) < ROUND_S:
            stop = "deadline"
            break
        rec, stop = run_round(driver, package, seed, len(log) + 1, clock, start, sleep)
        log.append(rec)
    elapsed = round(clock() - start, 1)
    spent = round(sum(r["duration_s"] for r in log), 1)
    return dict(totals(log), driver="monkey", steps=[], step_count=0, agent_steps=0, model_calls=0, model_steps=0,
                policy_steps=0, monkey_trigger_reason="control_group", agent_time=0, monkey_time=spent, adb_time=None,
                ui_dump_time=0, llm_time=0, total_elapsed_time=elapsed, elapsed_s=elapsed, deadline_s=deadline_s,
                over_budget_s=round(max(0, elapsed - deadline_s), 1), screens_at_launch=None,
                screens_discovered_by_agent=None, screens_discovered_by_monkey=None, screens_unattributed=None,
                stop_reason=stop)
