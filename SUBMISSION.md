# Devpost submission draft — QNX Global Hackathon

**Project name:** qnx-doctor — host-side diagnostics for QNX 8.0 targets
**Category:** Developer Tooling & Host Tools
**Also entering:** Best Codelab/Tutorial bonus (docs/codelab.md)
**Repo:** https://github.com/finch-aimnozzle/qnx-doctor
**Video:** (YouTube link — upload demo/qnx-doctor-demo.mp4, <3 min, public)

## Inspiration
QNX failures in the field are quiet: a priority-30 control thread blocked on
a mutex held by a priority-10 logger, a boot image whose startup script
never reopens a console, a binary built with the host compiler instead of
qcc. Each is normally discovered on hardware, at boot time, or not at all.

## What it does
qnx-doctor is a host tool (Linux/macOS/Windows, pure Python stdlib) that
analyzes artifacts captured from QNX 8.0 targets: slog2info dumps (severity
histogram + error-burst detection), pidin thread tables (suspect blocked
states + priority-inversion candidates), mkifs IFS buildfiles (missing
payload, duplicate paths, boot/script/console validation before mkifs
runs), target ELF binaries (architecture, /proc/boot interpreter, exact QNX
sonames, suggested qcc variant), and tracelogger CSV exports (gap
p50/p99/max vs a latency budget). One `report` command runs everything over
a directory with CI exit codes and --json.

## How we built it
New project created during the submission period (Dec 2026). Each analyzer
is a small stdlib-only module implementing the QNX-specific format it
checks: slog2 severity model, QNX thread states, mkifs buildfile grammar
([virtual=...] boot block, [+script], [type=link]), QNX loader path and
sonames, kernel-trace gaps. 10 unit tests. Evidence of QNX use: the tool's
entire output/functionality is specifically intended to analyze and test
software targeting QNX 8.0 (host-tool shape in the rules); see
qnx_doctor/*.py and examples/.

## Challenges
Distinguishing real QNX evidence from look-alikes — e.g. glibc's libc.so.6
must not count as QNX's libc.so.5 (caught by our own test suite). Parsing
mkifs buildfile blocks and pidin tables robustly without the SDP on the host.

## Accomplishments
A single dependency-free tool that turns five separate QNX artifacts into
one CI-gateable verdict, plus a 15-minute codelab that teaches the workflow
with no hardware required.

## What we learned
How much diagnostic signal QNX already emits (slog2, pidin, tracelogger) —
the gap is tooling that reads it on the host before hardware is involved.

## What's next
Live capture over qconn, .kev binary trace parsing, and a check pack for
common resource managers.

## Built with
Python 3 (stdlib only), QNX 8.0 artifact formats (slog2, pidin, mkifs,
tracelogger), GitHub.
