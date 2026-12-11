"""qnx-doctor command line: one host tool for QNX 8.0 target artifacts.

Subcommands
  slog   <file>            analyze a slog2info dump
  pidin  <file>            analyze pidin thread table
  ifs    <buildfile>       validate an mkifs buildfile before building
  elf    <binary>          is this binary really built for QNX? which CPU?
  trace  <file.csv>        tracelogger CSV gap/latency analysis
  report <dir>             run every check found in a directory, one verdict

Every subcommand accepts --json for CI. Exit code 0 = healthy,
1 = findings above threshold, 2 = usage/IO error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .elf import inspect_elf
from .ifs import validate_buildfile
from .pidin import analyze_pidin
from .slog import analyze_slog
from .trace import analyze_trace_csv


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _emit(data: dict, as_json: bool, human: str) -> None:
    print(json.dumps(data, indent=2) if as_json else human)


def cmd_slog(args) -> int:
    rep = analyze_slog(_read(args.file))
    d = rep.to_dict()
    human = "\n".join([
        f"slog2: {rep.total} records, {rep.unparsed} unparsed, "
        f"{rep.error_count} error/critical/shutdown",
        "  severity: " + ", ".join(
            f"{k}={v}" for k, v in d["by_severity"].items() if v),
        "  top processes: " + ", ".join(
            f"{k}={v}" for k, v in list(d["by_process"].items())[:5]),
        *[f"  BURST: {b['errors']} errors within {b['window_seconds']}s "
          f"starting {b['start']}" for b in d["error_bursts"]],
        *[f"  [{w['severity']}] {w['time']} {w['process']}.{w['pid']} "
          f"{w['message']}" for w in d["worst_records"][:10]],
    ])
    _emit(d, args.json, human)
    return 1 if rep.error_count > args.max_errors else 0


def cmd_pidin(args) -> int:
    rep = analyze_pidin(_read(args.file))
    d = rep.to_dict()
    human = "\n".join([
        f"pidin: {rep.total_threads} threads, "
        f"{len(rep.suspect)} suspect-blocked, "
        f"{len(rep.inversions)} priority-inversion candidates",
        "  states: " + ", ".join(f"{k}={v}" for k, v in d["by_state"].items()),
        *[f"  BLOCKED {s['name']} pid={s['pid']} tid={s['tid']} "
          f"state={s['state']} on={s['blocked_on']} prio={s['priority']}"
          for s in d["suspect_threads"][:15]],
        *[f"  INVERSION: {i['thread']} prio={i['priority']} waits on "
          f"{i['waiting_on']} max-prio={i['waiting_on_max_priority']}"
          for i in d["priority_inversions"]],
    ])
    _emit(d, args.json, human)
    return 1 if (rep.inversions or len(rep.suspect) > args.max_blocked) else 0


def cmd_ifs(args) -> int:
    rep = validate_buildfile(_read(args.file),
                             search_dirs=args.search or ["."],
                             check_host_files=not args.no_host_check)
    d = rep.to_dict()
    human = "\n".join([
        f"ifs buildfile: {len(rep.entries)} entries, "
        f"payload={rep.total_payload_bytes} bytes, "
        f"boot={'yes' if rep.has_boot_block else 'NO'}, "
        f"script={'yes' if rep.has_script else 'NO'}",
        *[f"  ERROR: {e}" for e in rep.errors],
        *[f"  warn: {w}" for w in rep.warnings],
        "  verdict: " + ("OK to run mkifs" if rep.ok else "FIX ERRORS FIRST"),
    ])
    _emit(d, args.json, human)
    return 0 if rep.ok else 1


def cmd_elf(args) -> int:
    with open(args.file, "rb") as fh:
        rep = inspect_elf(fh.read())
    d = rep.to_dict()
    if not rep.is_elf:
        _emit(d, args.json, f"{args.file}: not an ELF binary")
        return 1
    human = "\n".join([
        f"{args.file}: {rep.elf_class} {rep.endianness}-endian "
        f"{rep.machine} {rep.elf_type}",
        f"  interpreter: {rep.interpreter or '(none)'}",
        f"  needed: {', '.join(rep.needed) or '(none)'}",
        f"  QNX evidence: {'; '.join(rep.qnx_markers) or 'NONE FOUND'}",
        f"  verdict: " + ("built for QNX" if rep.looks_like_qnx else
                           "no QNX markers -- probably a host/Linux binary; "
                           f"rebuild with qcc -V{rep.suggested_qcc_variant}"),
    ])
    _emit(d, args.json, human)
    return 0 if rep.looks_like_qnx else 1


def cmd_trace(args) -> int:
    rep = analyze_trace_csv(_read(args.file), budget=args.budget)
    d = rep.to_dict()
    human = "\n".join([
        f"trace: {rep.events} events over {rep.duration:.6g} time units",
        f"  gaps mean={rep.gap_mean:.6g} p50={rep.gap_p50:.6g} "
        f"p99={rep.gap_p99:.6g} max={rep.gap_max:.6g}",
        f"  gaps over budget {args.budget:g}: {len(rep.over_budget)}",
        *[f"  GAP {g['gap']:.6g} after t={g['after_time']:.6g} "
          f"({g['before_event']} -> {g['after_event']})"
          for g in d["gaps_over_budget"][:10]],
    ])
    _emit(d, args.json, human)
    return 1 if rep.over_budget else 0


def cmd_report(args) -> int:
    """Sniff a directory of target artifacts and run every applicable check."""
    findings, sections = 0, {}
    for name in sorted(os.listdir(args.dir)):
        path = os.path.join(args.dir, name)
        if not os.path.isfile(path):
            continue
        low = name.lower()
        try:
            if "slog" in low:
                r = analyze_slog(_read(path))
                sections[name] = r.to_dict()
                findings += 1 if r.error_count else 0
            elif "pidin" in low:
                r = analyze_pidin(_read(path))
                sections[name] = r.to_dict()
                findings += 1 if (r.inversions or r.suspect) else 0
            elif low.endswith((".build", ".bld")) or "buildfile" in low:
                r = validate_buildfile(_read(path), search_dirs=[args.dir])
                sections[name] = r.to_dict()
                findings += 0 if r.ok else 1
            elif low.endswith(".csv"):
                r = analyze_trace_csv(_read(path), budget=args.budget)
                sections[name] = r.to_dict()
                findings += 1 if r.over_budget else 0
            else:
                with open(path, "rb") as fh:
                    head = fh.read(4)
                if head == b"\x7fELF":
                    with open(path, "rb") as fh:
                        r = inspect_elf(fh.read())
                    sections[name] = r.to_dict()
                    findings += 0 if r.looks_like_qnx else 1
        except OSError as exc:
            sections[name] = {"error": str(exc)}
            findings += 1
    verdict = "HEALTHY" if findings == 0 else f"{findings} section(s) need attention"
    _emit({"directory": args.dir, "verdict": verdict, "sections": sections},
          args.json,
          f"qnx-doctor report for {args.dir}\n"
          + "\n".join(f"  {k}: checked" for k in sections)
          + f"\n  verdict: {verdict}")
    return 0 if findings == 0 else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="qnx-doctor",
                                description="Host-side diagnostics for "
                                            "software targeting QNX 8.0")
    p.add_argument("--version", action="version",
                   version=f"qnx-doctor {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_text):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("--json", action="store_true")
        sp.set_defaults(fn=fn)
        return sp

    sp = add("slog", cmd_slog, "analyze a slog2info dump")
    sp.add_argument("file"); sp.add_argument("--max-errors", type=int, default=0)
    sp = add("pidin", cmd_pidin, "analyze pidin output")
    sp.add_argument("file"); sp.add_argument("--max-blocked", type=int, default=0)
    sp = add("ifs", cmd_ifs, "validate an mkifs buildfile")
    sp.add_argument("file")
    sp.add_argument("--search", action="append",
                    help="host directory to resolve payload files (repeatable)")
    sp.add_argument("--no-host-check", action="store_true")
    sp = add("elf", cmd_elf, "check whether a binary targets QNX")
    sp.add_argument("file")
    sp = add("trace", cmd_trace, "analyze a tracelogger CSV export")
    sp.add_argument("file"); sp.add_argument("--budget", type=float, default=0.0)
    sp = add("report", cmd_report, "run all checks over a directory")
    sp.add_argument("dir"); sp.add_argument("--budget", type=float, default=0.0)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except OSError as exc:
        print(f"qnx-doctor: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
