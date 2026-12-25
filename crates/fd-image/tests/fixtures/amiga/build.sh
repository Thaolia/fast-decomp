#!/bin/sh
# Rebuilds the Amiga Hunk fixtures from their sources with vasm and vlink
# (http://sun.hasenbraten.de/vasm/, http://sun.hasenbraten.de/vlink/).
set -e
cd "$(dirname "$0")"
for name in prog lib calc switch filler skip tail bits libjmp pair strcode shared junk goto tailshare condout jmp strfn index libcall pairs strbuf pairs2 wide word voids noret tailfn regtable codevar hwregs irq fragweb retcall regjump signedtab offtab patchself hwaccess patchstep hwflow oddtext indexjunk shiftentry zeropad zerodata stubtable roles callkeep indexed mainloop mainentry waitsite libwait loopshape loopcycle; do
    vasmm68k_mot -quiet -no-opt -Fhunk -o "$name.o" "$name.s"
done
# The 68020 form (d32,a4) of a small-data access needs the full extension word.
vasmm68k_mot -quiet -no-opt -m68020 -Fhunk -o smalldata.o smalldata.s
# A memory indirection with an index (indexed020.s).
vasmm68k_mot -quiet -no-opt -m68020 -Fhunk -o indexed020.o indexed020.s
# Words of the 68020 inside functions: the 68000 model reads them as the 68000 does (cpumodel.s).
vasmm68k_mot -quiet -no-opt -m68020 -m68881 -Fhunk -o cpumodel.o cpumodel.s
# Words of the 68010, and the 68020's it lacks (the 68010 model, cpu68010.s).
vasmm68k_mot -quiet -no-opt -m68020 -Fhunk -o cpu68010.o cpu68010.s
vlink -bamigahunk -o prog prog.o
vlink -bamigahunk -Rshort -o prog-short prog.o
vlink -bamigahunk -s -o lib lib.o
vlink -bamigahunk -o calc calc.o
vlink -bamigahunk -o switch switch.o
vlink -bamigahunk -o filler filler.o
vlink -bamigahunk -o skip skip.o
vlink -bamigahunk -o tail tail.o
vlink -bamigahunk -o bits bits.o
vlink -bamigahunk -o libjmp libjmp.o
vlink -bamigahunk -o pair pair.o
vlink -bamigahunk -o strcode strcode.o
vlink -bamigahunk -o shared shared.o
vlink -bamigahunk -o junk junk.o
vlink -bamigahunk -o goto goto.o
vlink -bamigahunk -o tailshare tailshare.o
vlink -bamigahunk -o condout condout.o
vlink -bamigahunk -o jmp jmp.o
vlink -bamigahunk -s -o strfn strfn.o
vlink -bamigahunk -o index index.o
vlink -bamigahunk -o libcall libcall.o
vlink -bamigahunk -s -o libcall-stripped libcall.o
vlink -bamigahunk -o pairs pairs.o
vlink -bamigahunk -o strbuf strbuf.o
vlink -bamigahunk -o smalldata smalldata.o
vlink -bamigahunk -s -o smalldata-stripped smalldata.o
vlink -bamigahunk -o pairs2 pairs2.o
vlink -bamigahunk -o wide wide.o
vlink -bamigahunk -o word word.o
vlink -bamigahunk -o voids voids.o
vlink -bamigahunk -o noret noret.o
vlink -bamigahunk -s -o tailfn tailfn.o
vlink -bamigahunk -s -o regtable regtable.o
vlink -bamigahunk -o codevar codevar.o
vlink -bamigahunk -o hwregs hwregs.o
vlink -bamigahunk -s -o irq irq.o
vlink -bamigahunk -s -o fragweb fragweb.o
vlink -bamigahunk -o retcall retcall.o
vlink -bamigahunk -o regjump regjump.o
vlink -bamigahunk -s -o signedtab signedtab.o
vlink -bamigahunk -s -o offtab offtab.o
vlink -bamigahunk -o patchself patchself.o
vlink -bamigahunk -o hwaccess hwaccess.o
vlink -bamigahunk -o patchstep patchstep.o
vlink -bamigahunk -o hwflow hwflow.o
vlink -bamigahunk -o callkeep callkeep.o
vlink -bamigahunk -o indexed indexed.o
vlink -bamigahunk -o indexed020 indexed020.o
vlink -bamigahunk -o mainloop mainloop.o
vlink -bamigahunk -o mainentry mainentry.o
vlink -bamigahunk -o waitsite waitsite.o
vlink -bamigahunk -o libwait libwait.o
vlink -bamigahunk -o loopshape loopshape.o
vlink -bamigahunk -o loopcycle loopcycle.o
# The code of a firmware image (romwait.s), without a header: the test pads it to a ROM.
vasmm68k_mot -quiet -no-opt -Fbin -o romwait.bin romwait.s
vlink -bamigahunk -o cpumodel cpumodel.o
vlink -bamigahunk -o cpu68010 cpu68010.o
vlink -bamigahunk -s -o oddtext oddtext.o
vlink -bamigahunk -s -o indexjunk indexjunk.o
vlink -bamigahunk -s -o shiftentry shiftentry.o
vlink -bamigahunk -s -o zeropad zeropad.o
vlink -bamigahunk -s -o zerodata zerodata.o
vlink -bamigahunk -s -o stubtable stubtable.o
vlink -bamigahunk -o roles roles.o
vlink -bamigahunk -s -o rolesbare roles.o
rm -f prog.o lib.o calc.o switch.o filler.o skip.o tail.o bits.o libjmp.o pair.o strcode.o shared.o junk.o goto.o tailshare.o condout.o jmp.o strfn.o index.o libcall.o pairs.o strbuf.o smalldata.o pairs2.o wide.o word.o voids.o noret.o tailfn.o regtable.o codevar.o hwregs.o irq.o fragweb.o retcall.o regjump.o signedtab.o offtab.o patchself.o hwaccess.o patchstep.o hwflow.o oddtext.o indexjunk.o shiftentry.o zeropad.o zerodata.o stubtable.o roles.o callkeep.o indexed.o mainloop.o mainentry.o waitsite.o libwait.o loopshape.o loopcycle.o indexed020.o cpumodel.o cpu68010.o
