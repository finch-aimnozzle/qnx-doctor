"""Parser/analyzer for QNX slog2info output.

slog2 is the QNX system logger. `slog2info` dumps records like:

    Dec 11 08:14:02.123    kernel.1234             shutdown 0  procnto-smp-instr *1* ...
    Dec 11 08:14:03.456    myapp.5678              mybuffer 2  myapp  connection to io-pkt lost

Columns: timestamp, <process>.<pid>, buffer name, severity (0=shutdown ..
7=debug), then the message. This module turns a dump into counts, error
bursts and a timeline a CI job can gate on.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

SEVERITY_NAMES = {
    0: "shutdown", 1: "critical", 2: "error", 3: "warning",
    4: "notice", 5: "info", 6: "debug1", 7: "debug2",
}

_LINE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})(?:\.(?P<ms>\d{1,6}))?\s+"
    r"(?P<proc>\S+?)\.(?P<pid>\d+)\s+"
    r"(?P<buffer>\S+)\s+(?P<sev>[0-7])\s+(?P<msg>.*)$"
)


@dataclass
class SlogRecord:
    seconds: float          # seconds since midnight, for ordering/bursts
    timestamp: str
    process: str
    pid: int
    buffer: str
    severity: int
    message: str

    @property
    def severity_name(self) -> str:
        return SEVERITY_NAMES[self.severity]


@dataclass
class SlogReport:
    total: int = 0
    unparsed: int = 0
    by_severity: Counter = field(default_factory=Counter)
    by_process: Counter = field(default_factory=Counter)
    by_buffer: Counter = field(default_factory=Counter)
    worst: list = field(default_factory=list)       # severity <= 2 records
    bursts: list = field(default_factory=list)      # (start_ts, count, window_s)

    @property
    def error_count(self) -> int:
        return sum(c for sev, c in self.by_severity.items() if sev <= 2)

    def to_dict(self) -> dict:
        return {
            "total_records": self.total,
            "unparsed_lines": self.unparsed,
            "by_severity": {SEVERITY_NAMES[s]: self.by_severity.get(s, 0)
                            for s in range(8)},
            "by_process": dict(self.by_process.most_common()),
            "by_buffer": dict(self.by_buffer.most_common()),
            "error_count": self.error_count,
            "worst_records": [
                {"time": r.timestamp, "process": r.process, "pid": r.pid,
                 "buffer": r.buffer, "severity": r.severity_name,
                 "message": r.message} for r in self.worst[:50]],
            "error_bursts": [
                {"start": b[0], "errors": b[1], "window_seconds": b[2]}
                for b in self.bursts],
        }


def parse_slog(text: str) -> tuple[list[SlogRecord], int]:
    records, unparsed = [], 0
    for line in text.splitlines():
        line = line.rstrip()
        if not line.strip():
            continue
        m = _LINE.match(line)
        if not m:
            unparsed += 1
            continue
        ms = (m.group("ms") or "0").ljust(6, "0")
        seconds = (int(m.group("h")) * 3600 + int(m.group("m")) * 60
                   + int(m.group("s")) + int(ms) / 1_000_000)
        records.append(SlogRecord(
            seconds=seconds,
            timestamp=f"{m.group('month')} {m.group('day')} "
                      f"{m.group('h')}:{m.group('m')}:{m.group('s')}",
            process=m.group("proc"), pid=int(m.group("pid")),
            buffer=m.group("buffer"), severity=int(m.group("sev")),
            message=m.group("msg").strip()))
    return records, unparsed


def analyze_slog(text: str, burst_window: float = 10.0,
                 burst_threshold: int = 5) -> SlogReport:
    records, unparsed = parse_slog(text)
    rep = SlogReport(total=len(records), unparsed=unparsed)
    errors = []
    for r in records:
        rep.by_severity[r.severity] += 1
        rep.by_process[r.process] += 1
        rep.by_buffer[r.buffer] += 1
        if r.severity <= 2:
            rep.worst.append(r)
            errors.append(r)
    rep.worst.sort(key=lambda r: (r.severity, r.seconds))
    # sliding-window burst detection over error-severity records
    i = 0
    while i < len(errors):
        j = i
        while (j < len(errors)
               and errors[j].seconds - errors[i].seconds <= burst_window):
            j += 1
        if j - i >= burst_threshold:
            rep.bursts.append((errors[i].timestamp, j - i, burst_window))
            i = j
        else:
            i += 1
    return rep
