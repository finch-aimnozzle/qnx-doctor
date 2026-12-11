"""Validator for QNX IFS (image filesystem) buildfiles consumed by mkifs.

A QNX boot image is described by a buildfile, e.g.:

    [virtual=x86_64,multiboot] boot = {
        startup-x86
        PATH=/proc/boot procnto-smp-instr
    }
    [type=link] /bin/sh=/proc/boot/ksh
    [+script] .script = {
        devc-con -e
        reopen /dev/con1
        [+session] sh
    }
    /sbin/io-pkt-v6-hc=io-pkt-v6-hc

Mistakes here (missing host file, duplicate target path, no startup script,
script that never reopens a console, non-executable payload) are only found
at boot time on the target -- the slowest possible feedback loop. qnx-doctor
checks the buildfile on the host, before mkifs even runs.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

_ATTR = re.compile(r"^\[(?P<attrs>[^\]]*)\]\s*(?P<rest>.*)$")
_ASSIGN = re.compile(r"^(?P<target>\S+?)\s*=\s*(?P<source>.+)$")


@dataclass
class IfsEntry:
    target: str
    source: str | None
    attrs: str
    line: int
    kind: str  # file | link | script | boot | dir


@dataclass
class IfsReport:
    entries: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    has_boot_block: bool = False
    has_script: bool = False
    script_reopens_console: bool = False
    total_payload_bytes: int = 0

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "entries": len(self.entries),
            "has_boot_block": self.has_boot_block,
            "has_startup_script": self.has_script,
            "script_reopens_console": self.script_reopens_console,
            "total_payload_bytes": self.total_payload_bytes,
            "errors": self.errors,
            "warnings": self.warnings,
            "files": [{"target": e.target, "source": e.source,
                       "kind": e.kind, "line": e.line}
                      for e in self.entries],
        }


def parse_buildfile(text: str) -> tuple[list[IfsEntry], list[str]]:
    entries: list[IfsEntry] = []
    script_lines: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i].strip()
        lineno = i + 1
        i += 1
        if not raw or raw.startswith("#"):
            continue
        attrs, rest = "", raw
        m = _ATTR.match(raw)
        if m:
            attrs, rest = m.group("attrs"), m.group("rest").strip()
        if rest.endswith("={") or rest.endswith("= {"):
            target = rest.split("=")[0].strip()
            kind = "script" if "script" in attrs else "boot"
            body = []
            depth = 1
            while i < len(lines) and depth:
                body_line = lines[i].strip()
                i += 1
                if body_line == "}":
                    depth -= 1
                    break
                if body_line and not body_line.startswith("#"):
                    body.append(body_line)
            entries.append(IfsEntry(target, None, attrs, lineno, kind))
            if kind == "script":
                script_lines.extend(body)
            else:
                for b in body:
                    # boot block lines: [env] binary  or plain binary
                    token = b.split()[-1]
                    entries.append(IfsEntry(token, token, attrs, lineno,
                                            "boot-file"))
            continue
        am = _ASSIGN.match(rest)
        if am:
            kind = "link" if "type=link" in attrs else "file"
            entries.append(IfsEntry(am.group("target").strip(),
                                    am.group("source").strip(),
                                    attrs, lineno, kind))
        elif rest:
            kind = "dir" if "type=dir" in attrs else "file"
            entries.append(IfsEntry(rest.split()[0], rest.split()[0],
                                    attrs, lineno, kind))
    return entries, script_lines


def validate_buildfile(text: str, search_dirs: list[str] | None = None,
                       check_host_files: bool = True) -> IfsReport:
    entries, script_lines = parse_buildfile(text)
    rep = IfsReport(entries=entries)
    search_dirs = search_dirs or ["."]
    seen: dict[str, int] = {}
    for e in entries:
        if e.kind == "boot":
            rep.has_boot_block = True
        if e.kind == "script":
            rep.has_script = True
        if e.kind in ("file", "link") and e.target.startswith("/"):
            if e.target in seen:
                rep.errors.append(
                    f"line {e.line}: duplicate target {e.target} "
                    f"(first defined on line {seen[e.target]})")
            seen[e.target] = e.line
        if (check_host_files and e.kind in ("file", "boot-file")
                and e.source and not e.source.startswith("/proc/")):
            found = None
            for d in search_dirs:
                cand = os.path.join(d, e.source)
                if os.path.isfile(cand):
                    found = cand
                    break
            if found is None and os.path.isfile(e.source):
                found = e.source
            if found is None:
                rep.errors.append(
                    f"line {e.line}: host file not found: {e.source} "
                    f"(searched {', '.join(search_dirs)})")
            else:
                rep.total_payload_bytes += os.path.getsize(found)
                if not os.access(found, os.X_OK) and e.kind == "boot-file":
                    rep.warnings.append(
                        f"line {e.line}: boot file not executable: {found}")
    if not rep.has_boot_block:
        rep.warnings.append(
            "no [virtual=...] boot block: mkifs will produce a plain IFS "
            "with no bootable startup image")
    if rep.has_script:
        joined = "\n".join(script_lines)
        rep.script_reopens_console = "reopen" in joined
        if not rep.script_reopens_console:
            rep.warnings.append(
                "startup script never does `reopen /dev/conN`: the shell "
                "will have no console on the target")
        if not re.search(r"\bsh\b|\bksh\b", joined):
            rep.warnings.append(
                "startup script starts no shell (sh/ksh): target may boot "
                "to a dead image with no way in")
    else:
        rep.warnings.append(
            "no [+script] startup script: nothing runs after procnto "
            "starts unless a boot script is supplied another way")
    targets = {e.target for e in entries}
    if rep.has_script and "/proc/boot/ksh" not in str(targets) \
            and not any("ksh" in t or t.endswith("/sh") for t in targets):
        rep.warnings.append(
            "no shell binary (ksh/sh) in the image but a startup script "
            "exists: script commands will fail on target")
    return rep
