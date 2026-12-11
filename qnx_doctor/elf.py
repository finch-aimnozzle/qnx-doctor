"""QNX target inspection of ELF binaries, from the host.

Answers the question every QNX newcomer asks after a confusing
"Exec format error" on the target: *was this actually built for QNX, and
for which CPU?*  Checks the ELF header, machine type, interpreter, DT_NEEDED
libraries (QNX binaries link libc.so.5 / libm.so.3 style sonames and use
/proc/boot as the loader path), and note segments carrying a QNX marker.
Pure stdlib -- no readelf, no QNX SDP required on the host.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MACHINES = {3: "x86", 62: "x86_64", 40: "ARM", 183: "AArch64",
            243: "RISC-V", 20: "PowerPC", 8: "MIPS"}
# QNX 8.0 SDP target triples used with qcc -V<variant>
QCC_VARIANTS = {
    "x86_64": "gcc_ntox86_64", "AArch64": "gcc_ntoaarch64le",
    "ARM": "gcc_ntoarmv7le", "x86": "gcc_ntox86",
}
# Exact QNX 8.0 sonames. Deliberately NOT prefixes: glibc's libc.so.6 /
# libm.so.6 must not count as QNX evidence (QNX ships libc.so.5, libm.so.3).
QNX_SONAMES = {"libc.so.5", "libm.so.3", "libsocket.so.3", "libcpp.so.1",
               "libslog2.so.1", "libpps.so.1", "liblog2.so.1"}


@dataclass
class ElfReport:
    is_elf: bool = False
    elf_class: str = ""
    endianness: str = ""
    machine: str = ""
    machine_id: int = 0
    elf_type: str = ""
    interpreter: str = ""
    needed: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    qnx_markers: list = field(default_factory=list)
    suggested_qcc_variant: str = ""

    @property
    def looks_like_qnx(self) -> bool:
        return bool(self.qnx_markers)

    def to_dict(self) -> dict:
        return {
            "is_elf": self.is_elf, "class": self.elf_class,
            "endianness": self.endianness, "machine": self.machine,
            "type": self.elf_type, "interpreter": self.interpreter,
            "needed_libraries": self.needed, "note_names": self.notes,
            "qnx_markers": self.qnx_markers,
            "looks_like_qnx_binary": self.looks_like_qnx,
            "suggested_qcc_variant": self.suggested_qcc_variant,
        }


def inspect_elf(data: bytes) -> ElfReport:
    rep = ElfReport()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return rep
    rep.is_elf = True
    ei_class, ei_data = data[4], data[5]
    rep.elf_class = {1: "ELF32", 2: "ELF64"}.get(ei_class, f"class{ei_class}")
    rep.endianness = {1: "little", 2: "big"}.get(ei_data, "?")
    en = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    e_type, e_machine = struct.unpack_from(en + "HH", data, 16)
    rep.machine_id = e_machine
    rep.machine = MACHINES.get(e_machine, f"machine-{e_machine}")
    rep.elf_type = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(
        e_type, str(e_type))
    rep.suggested_qcc_variant = QCC_VARIANTS.get(rep.machine, "")
    if is64:
        e_phoff = struct.unpack_from(en + "Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(en + "HH", data, 54)
    else:
        e_phoff = struct.unpack_from(en + "I", data, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(en + "HH", data, 42)
    dynamic = None
    for idx in range(min(e_phnum, 128)):
        off = e_phoff + idx * e_phentsize
        if off + e_phentsize > len(data):
            break
        p_type = struct.unpack_from(en + "I", data, off)[0]
        if is64:
            p_offset, p_vaddr = struct.unpack_from(en + "QQ", data, off + 8)
            p_filesz = struct.unpack_from(en + "Q", data, off + 32)[0]
        else:
            p_offset, p_vaddr = struct.unpack_from(en + "II", data, off + 4)
            p_filesz = struct.unpack_from(en + "I", data, off + 16)[0]
        seg = data[p_offset:p_offset + p_filesz]
        if p_type == 3:      # PT_INTERP
            rep.interpreter = seg.split(b"\0")[0].decode("utf-8", "replace")
        elif p_type == 4:    # PT_NOTE
            pos = 0
            while pos + 12 <= len(seg):
                namesz, descsz, _ntype = struct.unpack_from(
                    en + "III", seg, pos)
                name = seg[pos + 12:pos + 12 + namesz].rstrip(b"\0")
                if name:
                    rep.notes.append(name.decode("utf-8", "replace"))
                pos += 12 + ((namesz + 3) & ~3) + ((descsz + 3) & ~3)
                if namesz == 0 and descsz == 0:
                    break
        elif p_type == 2:    # PT_DYNAMIC
            dynamic = (p_offset, p_filesz, p_vaddr)
    if dynamic:
        _parse_dynamic(data, dynamic, en, is64, rep)
    # QNX evidence
    if any("qnx" in n.lower() for n in rep.notes):
        rep.qnx_markers.append("QNX note segment")
    if rep.interpreter.startswith("/proc/boot"):
        rep.qnx_markers.append(f"interpreter {rep.interpreter} (QNX loader)")
    for lib in rep.needed:
        if lib in QNX_SONAMES:
            rep.qnx_markers.append(f"links {lib}")
    if b"QNX" in data[:4096] and not rep.qnx_markers:
        rep.qnx_markers.append("QNX string in ELF header region")
    return rep


def _parse_dynamic(data, dynamic, en, is64, rep):
    p_offset, p_filesz, _p_vaddr = dynamic
    entsz = 16 if is64 else 8
    fmt = en + ("qQ" if is64 else "iI")
    entries, strtab_off, strsz = [], None, 0
    # First pass needs virtual->offset mapping; approximate with PT_LOAD scan
    loads = []
    if is64:
        e_phoff = struct.unpack_from(en + "Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(en + "HH", data, 54)
    else:
        e_phoff = struct.unpack_from(en + "I", data, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(en + "HH", data, 42)
    for idx in range(min(e_phnum, 128)):
        off = e_phoff + idx * e_phentsize
        if off + e_phentsize > len(data):
            break
        if struct.unpack_from(en + "I", data, off)[0] != 1:  # PT_LOAD
            continue
        if is64:
            po, pv = struct.unpack_from(en + "QQ", data, off + 8)
            pf = struct.unpack_from(en + "Q", data, off + 32)[0]
        else:
            po, pv = struct.unpack_from(en + "II", data, off + 4)
            pf = struct.unpack_from(en + "I", data, off + 16)[0]
        loads.append((pv, po, pf))

    def v2o(vaddr):
        for pv, po, pf in loads:
            if pv <= vaddr < pv + pf:
                return po + (vaddr - pv)
        return vaddr if vaddr < len(data) else None

    for pos in range(p_offset, p_offset + p_filesz - entsz + 1, entsz):
        tag, val = struct.unpack_from(fmt, data, pos)
        if tag == 0:
            break
        entries.append((tag, val))
        if tag == 5:
            strtab_off = v2o(val)
        elif tag == 10:
            strsz = val
    if strtab_off is None:
        return
    strtab = data[strtab_off:strtab_off + (strsz or 65536)]
    for tag, val in entries:
        if tag == 1 and val < len(strtab):  # DT_NEEDED
            rep.needed.append(
                strtab[val:].split(b"\0")[0].decode("utf-8", "replace"))
