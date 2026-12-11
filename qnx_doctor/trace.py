"""Analyzer for QNX tracelogger CSV exports.

`tracelogger` records kernel events on a QNX target; `traceprinter` can
export them as CSV with (at least) a timestamp and an event/class column.
This module computes inter-event gaps -- the host-side proxy for scheduling
latency -- and flags gaps above a budget, which is exactly what you check
after a "the 1 ms control loop occasionally misses" report from the field.
"""
from __future__ import annotations

import csv
import io
import statistics
from collections import Counter
from dataclasses import dataclass, field

TIME_KEYS = ("time", "timestamp", "time_ns", "time_us", "time_ms", "cycle")
EVENT_KEYS = ("event", "name", "class", "type", "description")


@dataclass
class TraceReport:
    events: int = 0
    duration: float = 0.0
    by_event: Counter = field(default_factory=Counter)
    gap_mean: float = 0.0
    gap_p50: float = 0.0
    gap_p99: float = 0.0
    gap_max: float = 0.0
    over_budget: list = field(default_factory=list)
    budget: float = 0.0

    def to_dict(self) -> dict:
        return {
            "events": self.events, "duration": self.duration,
            "events_by_type": dict(self.by_event.most_common(20)),
            "gap_mean": self.gap_mean, "gap_p50": self.gap_p50,
            "gap_p99": self.gap_p99, "gap_max": self.gap_max,
            "budget": self.budget,
            "gaps_over_budget": self.over_budget[:50],
            "over_budget_count": len(self.over_budget),
        }


def _pick(row: dict, keys) -> str | None:
    lower = {k.strip().lower(): k for k in row if k}
    for want in keys:
        if want in lower:
            return row[lower[want]]
    return None


def analyze_trace_csv(text: str, budget: float = 0.0) -> TraceReport:
    reader = csv.DictReader(io.StringIO(text))
    times: list[float] = []
    rep = TraceReport(budget=budget)
    rows = []
    for row in reader:
        raw_t = _pick(row, TIME_KEYS)
        if raw_t is None:
            continue
        try:
            t = float(str(raw_t).strip())
        except ValueError:
            continue
        ev = _pick(row, EVENT_KEYS) or "?"
        times.append(t)
        rows.append((t, str(ev).strip()))
        rep.by_event[str(ev).strip()] += 1
    rep.events = len(times)
    if len(times) < 2:
        return rep
    times_sorted = sorted(times)
    rep.duration = times_sorted[-1] - times_sorted[0]
    gaps = [b - a for a, b in zip(times_sorted, times_sorted[1:])]
    rep.gap_mean = statistics.fmean(gaps)
    rep.gap_p50 = statistics.median(gaps)
    srt = sorted(gaps)
    rep.gap_p99 = srt[min(len(srt) - 1, int(0.99 * len(srt)))]
    rep.gap_max = srt[-1]
    if budget > 0:
        ordered = sorted(rows)
        for (t0, e0), (t1, e1) in zip(ordered, ordered[1:]):
            if t1 - t0 > budget:
                rep.over_budget.append({
                    "after_time": t0, "gap": t1 - t0,
                    "before_event": e0, "after_event": e1})
    return rep
