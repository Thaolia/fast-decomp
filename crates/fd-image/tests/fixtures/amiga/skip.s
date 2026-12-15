; SAS/C's way of skipping the next instruction: `cmpi.w #imm,d0` whose immediate word is the
; instruction to skip. One path falls through it (and compares for nothing), another jumps to
; the immediate itself, which is `moveq #0,d0`: an instruction inside another one.
;
;   long check(long x) { return x ? 20 : 0; }   with a 4-byte frame

        section code,code

        xdef    _check
_check:
        subq.w  #4,sp
        tst.l   d0
        beq.s   .zero
        moveq   #20,d0
        dc.w    $0c40
.zero:  moveq   #0,d0
        addq.w  #4,sp
        rts
