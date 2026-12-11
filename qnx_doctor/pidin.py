"""Analyzer for QNX `pidin` output.

`pidin` lists every thread on a QNX target. The interesting failure mode on
a microkernel is not "process died" but "thread blocked forever": a client
stuck in SEND/REPLY because a resource manager never replies, or a priority
inversion where a low-priority thread holds a mutex a high-priority thread
waits on. This module parses `pidin` / `pidin -F` style tables and flags:

* threads blocked in SEND/REPLY/CONDVAR/MUTEX/SEMAPHORE/NANOSLEEP states
* potential priority inversions (blocked thread outranks the thread it
  appears to wait on, by pid reference in the Blocked column)
* dead/unknown states and zombie-ish entries
* per-process thread counts and priority spread
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

BLOCKED_STATES = {
    "SEND", "REPLY", "RECEIVE", "CONDVAR", "MUTEX", "SEMAPHORE",
    "NANOSLEEP", "WAITPAGE", "SIGWAITINFO", "WAITTHREAD", "INTR",
    "STACK", "JOIN", "DEAD",
}
# RECEIVE is normal for an idle resource manager; the rest deserve a look
# when they persist. SEND/REPLY mean a synchronous MsgSend is outstanding.
SUSPECT_STATES = {"SEND", "REPLY", "MUTEX", "CONDVAR", "DEAD", "STACK"}

_ROW = re.compile(
    r"^\s*(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<name>\S+)\s+"
    r"(?P<state>[A-Z]+)(?:\s+(?P<blocked>\S+))?\s+"
    r"(?P<prio>\d+)(?:\s+(?P<rest>.*))?$"
)


@dataclass
class Thread:
    pid: int
    tid: int
    name: str
    state: str
    blocked_on: str | None
    priority: int


@dataclass
class PidinReport:
    total_threads: int = 0
    unparsed: int = 0
    by_state: Counter = field(default_factory=Counter)
    by_process: Counter = field(default_factory=Counter)
    suspect: list = field(default_factory=list)
    inversions: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "total_threads": self.total_threads,
            "unparsed_lines": self.unparsed,
            "by_state": dict(self.by_state.most_common()),
            "threads_per_process": dict(self.by_process.most_common()),
            "suspect_threads": [
                {"pid": t.pid, "tid": t.tid, "name": t.name,
                 "state": t.state, "blocked_on": t.blocked_on,
                 "priority": t.priority} for t in self.suspect],
            "priority_inversions": self.inversions,
        }


def parse_pidin(text: str) -> tuple[list[Thread], int]:
    threads, unparsed = [], 0
    for line in text.splitlines():
        if not line.strip() or line.strip().lower().startswith(("pid", "tid")):
            continue
        m = _ROW.match(line)
        if not m:
            unparsed += 1
            continue
        blocked = m.group("blocked")
        # In classic pidin output the Blocked column is absent for READY;
        # our regex may have swallowed the priority into `blocked` when the
        # row has no blocked column. Guard: a purely numeric blocked token
        # followed by another number is really "blocked=pid prio=n" only
        # when state is a blocked state; otherwise treat as no block.
        state = m.group("state")
        if blocked is not None and state not in BLOCKED_STATES:
            blocked = None
        threads.append(Thread(
            pid=int(m.group("pid")), tid=int(m.group("tid")),
            name=m.group("name"), state=state, blocked_on=blocked,
            priority=int(m.group("prio"))))
    return threads, unparsed


def analyze_pidin(text: str) -> PidinReport:
    threads, unparsed = parse_pidin(text)
    rep = PidinReport(total_threads=len(threads), unparsed=unparsed)
    max_prio_by_pid: dict[int, int] = defaultdict(int)
    name_by_pid: dict[int, str] = {}
    for t in threads:
        rep.by_state[t.state] += 1
        rep.by_process[t.name] += 1
        max_prio_by_pid[t.pid] = max(max_prio_by_pid[t.pid], t.priority)
        name_by_pid[t.pid] = t.name
        if t.state in SUSPECT_STATES:
            rep.suspect.append(t)
    for t in threads:
        if t.blocked_on and t.blocked_on.isdigit():
            other = int(t.blocked_on)
            if other in max_prio_by_pid and t.priority > max_prio_by_pid[other]:
                rep.inversions.append({
                    "thread": f"{t.name} pid={t.pid} tid={t.tid}",
                    "priority": t.priority,
                    "waiting_on": f"{name_by_pid.get(other, '?')} pid={other}",
                    "waiting_on_max_priority": max_prio_by_pid[other],
                    "state": t.state,
                })
    rep.suspect.sort(key=lambda t: -t.priority)
    return rep
