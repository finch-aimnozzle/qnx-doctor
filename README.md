# qnx-doctor

**Host-side diagnostics for software targeting QNX 8.0** — catch target
problems on your Linux/macOS/Windows host, in CI, before they cost you a
boot cycle on hardware.

Built for the QNX Global Hackathon (Developer Tooling & Host Tools category).
Pure Python 3.10+ standard library: no QNX SDP, no `readelf`, no dependencies
needed on the host to analyze artifacts captured from a QNX 8.0 target
(QEMU, Raspberry Pi 5, or any QNX-supported board).

## Why

On a microkernel RTOS the expensive failures are quiet ones:

- a control thread blocked forever in `MUTEX`/`SEND` state (priority
  inversion) while everything else looks alive;
- an IFS boot image that only fails when `mkifs` output reaches the target
  (missing payload file, duplicate path, startup script with no console);
- a binary that was accidentally built with the host compiler instead of
  `qcc`, discovered as "Exec format error" on target;
- `slog2` error bursts and kernel-trace latency spikes buried in megabytes
  of log text.

qnx-doctor turns the artifacts you already capture from the target —
`slog2info`, `pidin`, your mkifs buildfile, your binaries, `tracelogger`
CSV exports — into one verdict with CI-friendly exit codes and `--json`.

## Quick start

```bash
git clone https://github.com/finch-aimnozzle/qnx-doctor
cd qnx-doctor
python3 -m qnx_doctor --help

# Analyze the bundled examples (captured-style QNX 8.0 artifacts)
python3 -m qnx_doctor slog  examples/slog2info.txt
python3 -m qnx_doctor pidin examples/pidin.txt
python3 -m qnx_doctor ifs   examples/gateway.build --search examples/payload
python3 -m qnx_doctor elf   examples/sensorhub-qnx-aarch64.elf
python3 -m qnx_doctor trace examples/tracelogger.csv --budget 2000
python3 -m qnx_doctor report examples --budget 2000 --json
```

Exit codes: `0` healthy, `1` findings above threshold, `2` IO/usage error —
drop it straight into CI.

## What each check does (and where the QNX connection lives)

| Command | QNX artifact | What it finds |
|---|---|---|
| `slog` | `slog2info` dump | severity histogram (0=shutdown…7=debug), per-process/buffer counts, error bursts in a sliding window |
| `pidin` | `pidin` thread table | threads stuck in SEND/REPLY/MUTEX/CONDVAR, priority-inversion candidates (blocked thread outranks the pid it waits on) |
| `ifs` | mkifs buildfile | missing host payload files, duplicate target paths, missing boot block / startup script, script that never `reopen`s a console or starts a shell, payload size |
| `elf` | target binary | CPU architecture, interpreter, DT_NEEDED, QNX evidence (QNX note segment, `/proc/boot` loader, exact QNX sonames `libc.so.5`/`libm.so.3`/`libslog2.so.1` — glibc `libc.so.6` deliberately does **not** count), suggested `qcc -V...` variant |
| `trace` | `tracelogger`/`traceprinter` CSV | inter-event gap mean/p50/p99/max, gaps over a latency budget |
| `report` | a directory of artifacts | sniffs file types, runs every applicable check, one verdict |

QNX-specific implementation: `qnx_doctor/slog.py` (slog2 severity model),
`qnx_doctor/pidin.py` (QNX thread states), `qnx_doctor/ifs.py` (mkifs
buildfile grammar: `[virtual=...]` boot block, `[+script]`, `[type=link]`),
`qnx_doctor/elf.py` (QNX loader path + sonames + `qcc` target variants),
`qnx_doctor/trace.py` (kernel trace gaps).

## Capturing artifacts from a real QNX 8.0 target

With QNX Everywhere (free for non-commercial use) running under QEMU or on a
Raspberry Pi 5:

```sh
# on target
slog2info > slog2info.txt
pidin > pidin.txt
tracelogger -s 5 -f /tmp/trace.kev   # then export CSV with traceprinter
# on host, with QNX SDP 8.0
qcc -Vgcc_ntoaarch64le -o sensorhub sensorhub.c   # or gcc_ntox86_64 for QEMU x86_64
mkifs gateway.build gateway.ifs
python3 -m qnx_doctor ifs gateway.build --search "$QNX_TARGET/aarch64le/bin"
python3 -m qnx_doctor elf sensorhub
```

Toolchain: QNX SDP 8.0 (`qcc`), targets `gcc_ntoaarch64le` (Raspberry Pi 5)
and `gcc_ntox86_64` (QEMU). qnx-doctor itself runs on the host
(Linux/macOS/Windows, Python 3.10+) and analyzes QNX 8.0 target artifacts —
the "host-based tool that analyzes software targeting QNX 8.0" shape.

## Tests

```bash
python3 -m unittest discover -s tests -v   # 10 tests, stdlib only
```

## Codelab

Step-by-step tutorial: [docs/codelab.md](docs/codelab.md) — from a blank
host to diagnosing a priority inversion and a broken boot image in ~15
minutes, no hardware required.

## License

MIT — see [LICENSE](LICENSE).
