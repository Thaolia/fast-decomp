; A table of jump stubs, `jmp abs.l` and a zero word each, in a program written for a 68000 (the CPU
; model, M68K.md "The 68000 model"). The targets are four functions behind the table that nothing
; else calls. The addresses are numbers, not labels: no word of the file is relocated, as in the
; memory a trackloader leaves behind (`scripts/amiga_disk_image.py`), so that nothing but the jumps
; says where the targets are. Linked stripped, so that the scan of the gaps finds everything.
; Written for tests.
;
; The zero word with the next word reads as an `ori`, and the table decodes as a straight run of them
; up to the `illegal` that follows it: the probe from the zero word before the first stub is rejected.
; The scan's retry two bytes behind it found the stub as a function (and so with each of the three that
; follow), and each stub took the function it jumps to as a block of its own: its probe followed the
; jump (and so did the scan after it: the target was never a candidate), and no pass splits the code
; that a function found by the scan of the gaps jumps to.
;
;   void stub_N(void)       { goto impl_N; }          four of them
;   long impl_N(long x)     { ... }                    four of them, called by nothing

        section code,code
        xdef _impl0
        xdef _impl1
        xdef _impl2
        xdef _impl3
_start:
        rts
_first:
        moveq   #1,d0
        rts
        dc.w    0
_stub0: jmp     $200034.l
        dc.w    0
_stub1: jmp     $20003e.l
        dc.w    0
_stub2: jmp     $200048.l
        dc.w    0
_stub3: jmp     $200052.l
        dc.w    0
        dc.w    $1234,$4afc
_impl0:
        move.l  4(sp),d0
        addq.l  #3,d0
        move.l  d0,d1
        rts
_impl1:
        move.l  4(sp),d0
        subq.l  #7,d0
        asl.l   #2,d0
        rts
_impl2:
        move.l  8(sp),d1
        add.l   d1,d1
        move.l  d1,d0
        rts
_impl3:
        move.l  4(sp),d2
        eor.l   d2,d0
        tst.l   d0
        rts
