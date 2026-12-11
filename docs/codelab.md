# Codelab: Diagnose a QNX 8.0 target from your host with qnx-doctor

**Time:** ~15 minutes · **You need:** Python 3.10+ on any host OS. No QNX
hardware required for the tutorial; the last step shows how to capture the
same artifacts from a real QNX Everywhere target (QEMU or Raspberry Pi 5).

## What you'll learn

1. Read a `slog2info` dump and find an error burst automatically.
2. Spot a priority inversion in `pidin` output.
3. Validate an mkifs IFS buildfile *before* building the boot image.
4. Verify a binary was really built for QNX (and for which CPU).
5. Measure scheduling-latency gaps in a `tracelogger` CSV export.
6. Gate all of it in CI with exit codes and `--json`.

## Step 0 — Get the tool

```bash
git clone https://github.com/finch-aimnozzle/qnx-doctor
cd qnx-doctor
python3 -m qnx_doctor --version
```

qnx-doctor is pure standard-library Python. That is deliberate: the host
that runs your CI should not need the QNX SDP installed just to *analyze*
artifacts captured from a target.

## Step 1 — slog2: find the burst, not the haystack

`slog2` is QNX's system logger; severities run 0 (shutdown) to 7 (debug).
A field unit sent back `examples/slog2info.txt`:

```bash
python3 -m qnx_doctor slog examples/slog2info.txt
```

```
slog2: 49 records, 0 unparsed, 8 error/critical/shutdown
  severity: critical=1, error=7, warning=1, info=40
  BURST: 8 errors within 10.0s starting Dec 11 08:15:00
  [critical] Dec 11 08:15:09 sensorhub.6201 sensorhub  watchdog: control loop missed 3 deadlines
```

Seven I2C timeouts in seven seconds, then the watchdog fired. The exit code
is `1` because errors exceed `--max-errors 0` — CI can fail the build on a
dirty field log. Try `--max-errors 10` and watch it pass.

## Step 2 — pidin: the thread that never runs

```bash
python3 -m qnx_doctor pidin examples/pidin.txt
```

```
pidin: 8 threads, 3 suspect-blocked, 1 priority-inversion candidates
  BLOCKED sensorhub pid=6201 tid=2 state=MUTEX on=6300 prio=30
  INVERSION: sensorhub pid=6201 tid=2 prio=30 waits on logger pid=6300 max-prio=10
```

On QNX, `RECEIVE` is a healthy idle resource manager, but `SEND`/`REPLY`/
`MUTEX` that persist mean a synchronous message or lock is outstanding.
Here the priority-30 control thread waits on a mutex held by the
priority-10 logger: a textbook priority inversion, found without booting
anything.

## Step 3 — Validate the boot image buildfile before mkifs

```bash
python3 -m qnx_doctor ifs examples/gateway.build --search examples/payload
```

```
ifs buildfile: 9 entries, payload=161 bytes, boot=yes, script=yes
  verdict: OK to run mkifs
```

Now break it: rename `examples/payload/ksh`, or delete the
`reopen /dev/con1` line from the `[+script]` block, and re-run. Missing
payload files and duplicate target paths are errors; a script with no
console reopen or no shell is a warning — exactly the mistakes that
otherwise surface as a silent target at boot.

## Step 4 — Was this binary built for QNX at all?

```bash
python3 -m qnx_doctor elf examples/sensorhub-qnx-aarch64.elf
python3 -m qnx_doctor elf /usr/bin/python3   # your host binary, for contrast
```

The QNX binary shows AArch64, interpreter `/proc/boot/ldqnx-64.so.2`, and
DT_NEEDED entries `libc.so.5` / `libslog2.so.1`. The host binary links
glibc's `libc.so.6` — qnx-doctor deliberately does **not** count that as
QNX evidence, and tells you the fix: rebuild with
`qcc -Vgcc_ntoaarch64le` (Raspberry Pi 5) or `-Vgcc_ntox86_64` (QEMU).

## Step 5 — Kernel trace latency budget

```bash
python3 -m qnx_doctor trace examples/tracelogger.csv --budget 2000
```

```
trace: 200 events over 207500 time units
  gaps mean=1042.71 p50=1000 p99=1000 max=9500
  GAP 9500 after t=120000 (THREAD_RUN -> THREAD_RUN)
```

A 1 ms control loop with one 9.5 ms hole — the same incident as Steps 1–2,
seen from the kernel's side.

## Step 6 — One verdict for CI

```bash
python3 -m qnx_doctor report examples --budget 2000 --json
```

`report` sniffs a directory of captured artifacts, runs every applicable
check, and emits one JSON verdict. Exit code `1` fails the pipeline.

## Step 7 — Capture from a real QNX 8.0 target

Install QNX Everywhere (free for non-commercial use) and boot it under QEMU
or on a Raspberry Pi 5. On the target:

```sh
slog2info > slog2info.txt
pidin > pidin.txt
```

Copy the files to your host and run Steps 1–2 on real data. With the QNX
SDP 8.0 on the host, build your app with `qcc -Vgcc_ntoaarch64le`, verify
it with Step 4, validate your buildfile with Step 3, then `mkifs` it.

## Where to go next

- Add a check for your own resource manager's slog2 buffer.
- Feed `report --json` into your CI and archive it per build.
- Read the source: each analyzer is one small module
  (`qnx_doctor/slog.py`, `pidin.py`, `ifs.py`, `elf.py`, `trace.py`).
