#!/usr/bin/env python3
"""Differential test of the fd-m68k decoder against capstone.

usage: python3 scripts/m68k_oracle.py [--tails N] [--structured] [--seed S] [--first HEX]
                                      [--last HEX] [--show N] [--dump FILE]

Every operation word from --first to --last (default: all 65,536) is followed by N random tails
of extension bytes (default 3), and with --structured also by tails whose first word is one of
STRUCTURED (extension words random bytes rarely produce), and decoded at address 0x1000 by fast-decomp
(`fd-m68k/examples/m68k_dis`, built in release first; CARGO_TARGET_DIR is honoured) and by
capstone 5 in 68040 mode. Each case gets one kind:

  agree        both refuse the bytes, or both decode an instruction of the same length and the
               same mnemonic (sizes and condition aliases normalised)
  unchecked    the two differ where capstone's answer is not to be trusted: one of the cases in
               `capstone_unsound` (each checked against the M68000 Family Programmer's Reference
               Manual), or capstone lacks the instruction (68030/68040 MMU, caches, move16);
               fast-decomp's decoding of these is covered by the unit tests of fd-m68k
  length       both decode, with different lengths
  mnemonic     same length, different mnemonics
  fd-only      fast-decomp decodes, capstone refuses
  capstone-only

Prints the counts, the disagreements per instruction line (top four bits) and up to --show
examples of each kind; --dump writes every case that does not agree as one JSON object per line.
Exit status 1 when any case is `length`, `mnemonic`, `fd-only` or `capstone-only`.
Needs the Python module `capstone` (5.x). radare2's binutils plugin (`rasm2 -a m68k.gnu`) is not
used as a third opinion: it ignores the extension words of indexed modes (`40b0` prints as
`negxl %d0`).
"""

import argparse
import collections
import json
import os
import random
import re
import subprocess
import sys

from capstone import CS_ARCH_M68K, CS_MODE_BIG_ENDIAN, CS_MODE_M68K_040, Cs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PC = 0x1000

# Mnemonic spellings that differ between decoders and mean the same instruction.
ALIASES = {"dbf": "dbra", "bhs": "bcc", "blo": "bcs", "shs": "scc", "slo": "scs", "dbhs": "dbcc", "dblo": "dbcs"}

INDEXED = re.compile(r"\([^()]*[ad][0-7]\.[wl]")

# First extension words random tails rarely produce, each followed by random bytes (--structured):
# zero; movec control-register codes; brief and full index words; bit-field, mul/div, chk2/cas
# words; FPU command words of each class; 68030 MMU command words.
STRUCTURED = [
    0x0000, 0x0001, 0x0002, 0x0003, 0x0008, 0x0800, 0x0801, 0x0802, 0x0806, 0x0808, 0x8000, 0x9800,
    0x0110, 0x0120, 0x0130, 0x0151, 0x0162, 0x0173, 0x01A1, 0x01E0, 0x8170, 0x0910,
    0x1081, 0x0820, 0x2400, 0x2C01, 0x1C01, 0x0400, 0x0C00, 0x8800,
    0x0000 | 0x22, 0x0400 | 0x23, 0x4000, 0x4400 | 0x18, 0x5400, 0x5C00, 0x6000, 0x6C00 | 0x11, 0x7C00 | 0x10,
    0x8400, 0x8800, 0xA400, 0xB000, 0xBC00, 0xC0FF, 0xD0F0, 0xE00F, 0xF0FF, 0xE830,
    0x2000, 0x2200, 0x2400, 0x4000, 0x4200, 0x6000, 0x6200, 0x8200, 0x8000 | 0x210,
]

# FPU opmodes the PRM defines (68881/68882 and the 68040 rounding-precision forms).
FPU_OPMODES = set(range(0x00, 0x29)) - {0x05, 0x07, 0x0B, 0x13, 0x17, 0x1B} | set(range(0x30, 0x39)) | {0x3A}
FPU_OPMODES |= {0x40, 0x41, 0x44, 0x45, 0x58, 0x5A, 0x5C, 0x5E, 0x60, 0x62, 0x63, 0x64, 0x66, 0x67, 0x68, 0x6C}


def norm(mnemonic):
    base = mnemonic.split(".")[0].lower()
    return ALIASES.get(base, base)


def build():
    target = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target"))
    subprocess.run(["cargo", "build", "--release", "-q", "-p", "fd-m68k", "--example", "m68k_dis"], cwd=ROOT, check=True)
    return os.path.join(target, "release", "examples", "m68k_dis")


def ours(binary, cases):
    text = "".join(f"{PC:x} {data.hex()}\n" for data in cases)
    out = subprocess.run([binary], input=text, capture_output=True, text=True, check=True).stdout.splitlines()
    result = []
    for line in out:
        if line in ("invalid", "truncated"):
            result.append(None)
        else:
            length, _, insn = line.partition("\t")
            result.append((int(length), insn.split(" ")[0], insn))
    return result


def full_ext_reserved(ext):
    """Whether a 68020 full extension word has its reserved bit 3 set, a reserved base
    displacement size, or a reserved IS/I-IS combination."""
    if ext & 0x0100 == 0:
        return False
    if ext & 0x0008 or (ext >> 4) & 3 == 0:
        return True
    iis, suppressed = ext & 7, ext & 0x40
    return iis == 4 or (suppressed and iis > 3)


def fmovem_ok(word, cmd):
    """The PRM's rules for fmovem of FPU data registers (command classes 110 and 111)."""
    mode, reg = (word >> 3) & 7, word & 7
    if cmd & 0x0700:
        return False
    list_mode, to_mem = (cmd >> 11) & 3, cmd >> 13 == 7
    if list_mode & 1 and cmd & 0x8F:
        return False
    control = mode in (2, 5, 6) or (mode == 7 and reg in (0, 1, 2, 3))
    alterable_control = mode in (2, 5, 6) or (mode == 7 and reg in (0, 1))
    if to_mem:
        return mode == 4 if list_mode < 2 else alterable_control
    return list_mode >= 2 and (control or mode == 3)


def capstone_unsound(data, insn):
    """Why capstone 5's decoding of `data` is not used, or None. Each case was checked against
    the M68000 Family Programmer's Reference Manual (PRM)."""
    word = int.from_bytes(data[:2], "big")
    line, cpid = word >> 12, (word >> 9) & 7
    ops = insn.op_str.strip()
    if insn.mnemonic.startswith("dc.") or "invalid" in ops or ops.startswith(",") or ops.endswith(","):
        return "capstone prints bytes it does not decode as dc.w, an `invalid` or an empty operand"
    if word & 0xFFC0 == 0xF340 and word & 0x3F == 0x3C:
        return "PRM: frestore takes a control or postincrement mode, not an immediate"
    if line == 0xF and cpid != 1:
        return "capstone decodes line F without looking at the coprocessor id (only id 1 is the FPU)"
    if line == 0xF and (word >> 6) & 7 == 0 and len(data) >= 4:
        cmd = int.from_bytes(data[2:4], "big")
        cls = cmd >> 13
        if cls in (0, 2) and insn.mnemonic.startswith("fbf"):
            return "capstone prints an undefined FPU opmode as fbf"
        if cls == 1:
            return "PRM: FPU command class 001 is undefined; capstone decodes it"
        if cls in (0, 2) and (cmd >> 10) & 7 != 7 and cmd & 0x7F not in FPU_OPMODES:
            return "PRM: undefined FPU opmode; capstone decodes it"
        if cls in (2, 3) and (word & 0x38 == 0x08 or (word & 0x38 == 0 and (cmd >> 10) & 7 in (2, 3, 5, 7))):
            return "PRM: an FPU operand is never An, and Dn only in the L, S, W and B formats; capstone accepts them"
        if cls == 3 and word & 0x3F in (0x3A, 0x3B, 0x3C):
            return "PRM: the destination of fmove FPn,<ea> is alterable, not PC-relative or immediate"
        if cls in (0, 2) and cmd & 0x40 and (cmd >> 10) & 7 != 7 and not insn.mnemonic.startswith(("fs", "fd")):
            return "PRM: opmodes 0x40-0x6c are the 68040 fs*/fd* forms; capstone names some of them as 68881 operations"
        if cls in (0, 2) and cmd & 0x7F == 0x09 and insn.mnemonic.startswith("fatanh"):
            return "PRM: FPU opmode 0x09 is ftanh (fatanh is 0x0d); capstone names it fatanh"
        if cls == 3 and (cmd >> 10) & 7 not in (3, 7) and cmd & 0x7F:
            return "PRM: fmove FPn,<ea> has a zero k-factor field except for packed decimal; capstone reads another operation"
        if cls == 0 and word & 0x3F:
            return "PRM: a register-to-register FPU operation leaves the effective address field zero; capstone ignores it"
        if cls in (4, 5) and (cmd >> 10) & 7 in (2, 4) and word & 0x38 == 0x08:
            return "PRM: only FPIAR moves to or from an address register; capstone accepts FPCR and FPSR"
        if cls == 5 and word & 0x3F in (0x3A, 0x3B, 0x3C):
            return "PRM: the destination of fmove of a control register is alterable, not PC-relative or immediate"
        if cls in (4, 5) and bin((cmd >> 10) & 7).count("1") > 1 and "/" not in insn.op_str:
            return "capstone names one FPU control register of a list of several (bits 12-10 of the command word)"
        if cls in (4, 5) and cmd & 0x03FF:
            return "PRM: bits 9-0 of an FPU control-register command word are zero; capstone ignores them"
        if cls in (6, 7) and not fmovem_ok(word, cmd):
            return "PRM: fmovem list mode, register list and effective address do not go together; capstone accepts them"
    if line == 0xF and cpid == 1 and (word >> 6) & 7 == 1 and len(data) >= 4 and int.from_bytes(data[2:4], "big") & 0xFFE0:
        return "PRM: an FScc/FDBcc/FTRAPcc condition word holds a predicate of 0 to 31; capstone takes the rest"
    if line == 0xF and cpid == 1 and (word >> 7) & 3 == 1 and word & 0x20:
        return "PRM: FBcc predicates 32-63 are undefined; capstone decodes them"
    if line in (0x8, 0xC) and word & 0x01F8 == 0x0108 and insn.size == 4:
        return "capstone reads sbcd/abcd -(Ay),-(Ax) as pack/unpk"
    if line == 0x0 and word & 0x0F00 == 0x0800 and len(data) >= 4 and data[2]:
        return "PRM: the bit-number word of a static bit operation has a zero high byte; capstone ignores it"
    if line == 0x4 and word & 0xFFC0 == 0x4C40 and len(data) >= 4:
        ext = int.from_bytes(data[2:4], "big")
        if ext & 0x0400 == 0 and (ext >> 12) & 7 != ext & 7:
            return "capstone drops Dr of divsl.l/divul.l Dr:Dq"
    if line == 0x0 and word & 0x01FF == 0x013C:
        return "PRM: btst Dn,#<data> has a byte immediate (one word); capstone reads a long"
    if line == 0xE and word & 0xF8C0 == 0xE8C0 and len(data) >= 4:
        ext = int.from_bytes(data[2:4], "big")
        if (ext & 0x0800 and ext & 0x0600) or (ext & 0x0020 and ext & 0x0018):
            return "PRM: a bit field's register offset/width leaves bits 10-9 / 4-3 zero; capstone ignores them"
    if "([" in insn.op_str or INDEXED.search(insn.op_str):
        for at in range(2, insn.size, 2):
            if full_ext_reserved(int.from_bytes(data[at : at + 2], "big")):
                return "PRM: reserved fields of a 68020 full extension word; capstone ignores them"
    return None


def theirs(md, data):
    """capstone's decoding: (length, mnemonic, text) or None when it refuses the bytes; and,
    when that answer is not to be trusted, a string naming why (see `capstone_unsound`)."""
    word = int.from_bytes(data[:2], "big")
    for insn in md.disasm(data, PC, count=1):
        decoded = (insn.size, insn.mnemonic, f"{insn.mnemonic} {insn.op_str}".strip())
        return decoded, capstone_unsound(data, insn)
    if word >> 12 == 0xF and (word >> 9) & 7 in (0, 2, 3):
        return None, "capstone lacks the 68030/68040 MMU, cache and move16 instructions"
    return None, None


def same(a, b):
    """Both refuse, or both decode with the same length and mnemonic."""
    if a is None or b is None:
        return a is None and b is None
    if a[0] != b[0]:
        return False
    # capstone 5 names every FBcc `fbf`, every FDBcc `fdbf` and some FTRAPcc `halt`: only the
    # length is compared.
    for theirs_name, prefix in (("fbf", "fb"), ("fdbf", "fdb"), ("halt", "ftrap")):
        if norm(b[1]) == theirs_name and norm(a[1]).startswith(prefix):
            return True
    return norm(a[1]) == norm(b[1])


def classify(a, b, unsound):
    """The kind of a case (see the module text); a disagreement capstone is not trusted on is
    `unchecked`."""
    if same(a, b):
        return "agree"
    if unsound:
        return "unchecked"
    if a is None:
        return "capstone-only"
    if b is None:
        return "fd-only"
    return "length" if a[0] != b[0] else "mnemonic"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tails", type=int, default=3)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--first", default="0")
    p.add_argument("--last", default="ffff")
    p.add_argument("--show", type=int, default=8)
    p.add_argument("--structured", action="store_true", help="also try each word with the first extension words of STRUCTURED")
    p.add_argument("--dump", help="write every case that does not agree to this file, one JSON object per line")
    args = p.parse_args()
    rng = random.Random(args.seed)
    binary = build()
    md = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_040)
    cases = []
    for word in range(int(args.first, 16), int(args.last, 16) + 1):
        for _ in range(args.tails):
            cases.append(word.to_bytes(2, "big") + bytes(rng.getrandbits(8) for _ in range(22)))
        if args.structured:
            for first in STRUCTURED:
                tail = first.to_bytes(2, "big") + bytes(rng.getrandbits(8) for _ in range(20))
                cases.append(word.to_bytes(2, "big") + tail)
    mine = ours(binary, cases)
    kinds = collections.Counter()
    lines = collections.Counter()
    reasons = collections.Counter()
    examples = collections.defaultdict(list)
    dump = open(args.dump, "w") if args.dump else None
    for data, a in zip(cases, mine):
        b, unsound = theirs(md, data)
        kind = classify(a, b, unsound)
        kinds[kind] += 1
        if kind == "agree":
            continue
        if kind == "unchecked":
            reasons[unsound] += 1
        else:
            lines[(kind, data[0] >> 4)] += 1
            if len(examples[kind]) < args.show:
                examples[kind].append((data[:12].hex(), a, b))
        if dump:
            dump.write(json.dumps({"kind": kind, "bytes": data.hex(), "fd": a, "capstone": b, "why": unsound}) + "\n")
    print(f"{len(cases)} cases: " + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())))
    for reason, n in reasons.most_common():
        print(f"  unchecked {n}: {reason}")
    for kind in sorted(examples):
        per_line = ", ".join(f"{line:x}:{n}" for (k, line), n in sorted(lines.items()) if k == kind)
        print(f"\n{kind} by line: {per_line}")
        for data, a, b in examples[kind]:
            print(f"  {data}\n    fd:       {a}\n    capstone: {b}")
    bad = sum(kinds[k] for k in ("length", "mnemonic", "fd-only", "capstone-only"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
