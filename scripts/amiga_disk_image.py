#!/usr/bin/env python3
"""Rebuild the memory a trackloader leaves behind from a raw Amiga disk, as an Amiga Hunk file.

usage: python3 scripts/amiga_disk_image.py DISK OUT.hunk --entry ADDR --load DEST:SECTOR:COUNT
                                           [--load ...] [--bytes DEST:OFFSET:LENGTH] [--fd PATH]

A cracktro, a trackmo or a boot disk has no AmigaDOS file system and so no executable: its boot block
reads raw sectors to fixed addresses and jumps. fast-decomp reads Hunk files only, so the memory the
loader builds has to be written out as one. The loads are read off the loader's own code (the registers
at its read routine: destination, first sector, sector count; `fast-decomp disasm` on the boot block
shows them), and given here in the order the loader performs them:

  --load DEST:SECTOR:COUNT     COUNT sectors of 512 bytes from sector SECTOR of DISK to address DEST
  --bytes DEST:OFFSET:LENGTH   LENGTH bytes from byte OFFSET of DISK (boot code a loader copies)
  --entry ADDR                 where the loader jumps; becomes the Hunk file's entry point (a one-jump
                               first hunk, so the entry is the first thing discovery follows)

Numbers may be decimal or 0x hex. A later load overwrites an earlier one where they overlap, as in
memory; every maximal run of loaded addresses is one hunk (code, writable), so the file is the memory
at the moment of the jump. A loader that overlays its own stages needs one file per stage: run the
script once for each, with all the loads done so far.

Pointers. A Hunk file's addresses are chosen by the loader (`HUNK_RELOC32` adds the base), the disk's
are absolute, so every long that holds an address of a loaded run has to be marked for relocation.
There is no table of them: the script starts from every even-aligned long that points into a run, then
decodes the result with fast-decomp and keeps a mark only where the code needs it:

  - inside a decoded instruction the long is an operand (`jsr $60000.l`, `move.l #$60b8e,$80(a6)`,
    `lea $bf0.l,a0`) only if the instruction's text shows the relocated address; `btst #6,2(a6)` is
    `082e 0006 0002`, whose last two words look like the address $60002, and loses its mark;
  - overlapping no decoded instruction (data: pointer tables, structures) the mark stays; one that
    overlaps an instruction without being its operand (the padding word before a function and its
    first opcode, `0000 48e7`) goes too.

Dropping a mark changes what discovery finds, so this repeats until no mark falls. What stays wrong:
a data long that merely looks like an address (a bitmap word pair) is relocated, which is harmless to
the code; an immediate that is a real pointer in a form the decoder shows differently (a `.w`
absolute or `moveq` is not relocatable in a Hunk file) is not.

Needs a built fast-decomp: --fd PATH, else the FD environment variable, else target/release/fast-decomp
next to this script's repository.
"""
import argparse
import bisect
import os
import re
import struct
import subprocess
import sys

SECTOR = 512
HUNK_HEADER, HUNK_CODE, HUNK_RELOC32, HUNK_END = 0x3F3, 0x3E9, 0x3EC, 0x3F2
JMP_ABS_L = 0x4EF9
INSN = re.compile(r'^\s+0x([0-9a-f]+)\s+([0-9a-f]+)\s+(.*)$')


def number(text):
    return int(text, 0)


def memory_of(disk, loads, byte_loads):
    """Sparse memory: address -> byte, with the loads applied in order."""
    memory = {}
    for dest, start, length in loads + byte_loads:
        if start < 0 or start + length > len(disk):
            sys.exit(f'amiga_disk_image: a load reads outside the disk (offset {start:#x}, {length:#x} bytes, disk {len(disk):#x})')
        for i in range(length):
            memory[dest + i] = disk[start + i]
    return memory


def regions_of(memory):
    """Maximal runs of loaded addresses as (start, bytes)."""
    runs = []
    for address in sorted(memory):
        if runs and address == runs[-1][0] + len(runs[-1][1]):
            runs[-1][1].append(memory[address])
        else:
            runs.append([address, bytearray([memory[address]])])
    out = []
    for start, data in runs:
        data += b'\0' * (-len(data) % 4)
        out.append((start, bytes(data)))
    return out


def build(regions, entry_region, entry_offset, relocs):
    """Hunk file: hunk 0 is `jmp entry.l`, hunk i+1 is region i; relocs[i] = {offset: (target region, value)}."""
    datas = []
    for i, (_, data) in enumerate(regions):
        d = bytearray(data)
        for offset, (_, value) in relocs[i].items():
            d[offset:offset + 4] = struct.pack('>I', value)
        datas.append(bytes(d))
    sizes = [2] + [len(d) // 4 for d in datas]
    out = struct.pack('>IIIII', HUNK_HEADER, 0, len(sizes), 0, len(sizes) - 1)
    out += b''.join(struct.pack('>I', s) for s in sizes)
    out += struct.pack('>IIHI', HUNK_CODE, 2, JMP_ABS_L, entry_offset) + b'\0\0'
    out += struct.pack('>IIIII', HUNK_RELOC32, 1, entry_region + 1, 2, 0) + struct.pack('>I', HUNK_END)
    for i, d in enumerate(datas):
        out += struct.pack('>II', HUNK_CODE, len(d) // 4) + d
        targets = {}
        for offset, (target, _) in sorted(relocs[i].items()):
            targets.setdefault(target, []).append(offset)
        if targets:
            out += struct.pack('>I', HUNK_RELOC32)
            for target, offsets in sorted(targets.items()):
                out += struct.pack('>II', len(offsets), target + 1)
                out += b''.join(struct.pack('>I', o) for o in offsets)
            out += struct.pack('>I', 0)
        out += struct.pack('>I', HUNK_END)
    return out


def initial_relocs(regions):
    relocs = [dict() for _ in regions]
    for i, (_, data) in enumerate(regions):
        for offset in range(0, len(data) - 3, 2):
            value = struct.unpack('>I', data[offset:offset + 4])[0]
            for j, (start, other) in enumerate(regions):
                if start <= value < start + len(other):
                    relocs[i][offset] = (j, value - start)
                    break
    return relocs


def run(fd, *args):
    done = subprocess.run([fd, *args], capture_output=True, text=True)
    return done.stdout


def decoded_instructions(fd, path):
    """(address, length, text) of every instruction of every discovered function, by address."""
    instructions = {}
    for line in run(fd, 'functions', path).splitlines()[1:]:
        for text in run(fd, 'disasm', path, '--address', line.split('\t')[0]).splitlines():
            m = INSN.match(text)
            if m:
                instructions[int(m.group(1), 16)] = (len(m.group(2)) // 2, m.group(3))
    return sorted((a, n, t) for a, (n, t) in instructions.items())


def refine(fd, path, regions, entry_region, entry_offset, relocs):
    """Drop the marks the decoded code does not need, until none falls."""
    while True:
        with open(path, 'wb') as f:
            f.write(build(regions, entry_region, entry_offset, relocs))
        sections = re.findall(r'^\s+hunk\d+\s+0x([0-9a-f]+)', run(fd, 'info', path), re.M)
        bases = [int(b, 16) for b in sections][1:]
        if len(bases) != len(regions):
            sys.exit('amiga_disk_image: fast-decomp does not list the hunks it was given; is --fd the m68k build?')
        instructions = decoded_instructions(fd, path)
        starts = [a for a, _, _ in instructions]
        dropped = 0
        for i in range(len(regions)):
            for offset, (target, value) in list(relocs[i].items()):
                at = bases[i] + offset
                # The decoded instructions that overlap the four bytes: none, the long is data.
                k = max(bisect.bisect_right(starts, at) - 1, 0)
                touching = []
                while k < len(instructions) and instructions[k][0] < at + 4:
                    address, length, text = instructions[k]
                    if address + length > at:
                        touching.append((address, length, text))
                    k += 1
                if not touching:
                    continue
                # Else it is an operand: inside one instruction's extension words, shown relocated.
                if len(touching) == 1:
                    address, length, text = touching[0]
                    if at - address >= 2 and at + 4 <= address + length and re.search(r'\$%x\b' % (bases[target] + value), text):
                        continue
                del relocs[i][offset]
                dropped += 1
        print(f'amiga_disk_image: {sum(len(r) for r in relocs)} pointers, {dropped} dropped', file=sys.stderr)
        if not dropped:
            return


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('disk')
    ap.add_argument('out')
    ap.add_argument('--entry', type=number, required=True)
    ap.add_argument('--load', action='append', default=[], metavar='DEST:SECTOR:COUNT')
    ap.add_argument('--bytes', action='append', default=[], metavar='DEST:OFFSET:LENGTH')
    ap.add_argument('--fd', default=os.environ.get('FD'))
    args = ap.parse_args()
    fd = args.fd or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'target', 'release', 'fast-decomp')
    if not os.access(fd, os.X_OK):
        sys.exit(f'amiga_disk_image: no fast-decomp at {fd} (build it, or give --fd)')
    with open(args.disk, 'rb') as f:
        disk = f.read()
    loads = []
    for spec in args.load:
        dest, sector, count = (number(x) for x in spec.split(':'))
        loads.append((dest, sector * SECTOR, count * SECTOR))
    byte_loads = []
    for spec in args.bytes:
        dest, offset, length = (number(x) for x in spec.split(':'))
        byte_loads.append((dest, offset, length))
    if not loads and not byte_loads:
        sys.exit('amiga_disk_image: nothing to load (--load / --bytes)')
    regions = regions_of(memory_of(disk, loads, byte_loads))
    hits = [i for i, (start, data) in enumerate(regions) if start <= args.entry < start + len(data)]
    if not hits:
        sys.exit(f'amiga_disk_image: the entry {args.entry:#x} is in no loaded run')
    entry_region = hits[0]
    entry_offset = args.entry - regions[entry_region][0]
    relocs = initial_relocs(regions)
    refine(fd, args.out, regions, entry_region, entry_offset, relocs)
    print(f'amiga_disk_image: {args.out}: {len(regions)} hunks, entry {args.entry:#x}', file=sys.stderr)


if __name__ == '__main__':
    main()
