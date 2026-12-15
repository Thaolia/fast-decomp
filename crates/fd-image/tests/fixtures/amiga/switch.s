; A switch the way Amiga C compilers lay it out: an unsigned guard against a constant, the
; selector doubled to a byte offset, a table of 16-bit offsets from its own address, and
; `jmp tbl(pc,d0.w)`.
;
;   long pick(long n) { switch (n) { case 0: return 10; case 1: return 20;
;                                     case 2: return 30; case 3: return 40; default: return -1; } }

        section code,code

        xdef    _pick
_pick:
        move.l  4(sp),d0
        moveq   #3,d1
        cmp.l   d0,d1
        bcs.s   .dflt
        add.l   d0,d0
        move.w  .tbl(pc,d0.l),d0
        jmp     .tbl(pc,d0.w)
.tbl:   dc.w    .c0-.tbl,.c1-.tbl,.c2-.tbl,.c3-.tbl
.c0:    moveq   #10,d0
        rts
.c1:    moveq   #20,d0
        rts
.c2:    moveq   #30,d0
        rts
.c3:    moveq   #40,d0
        rts
.dflt:  moveq   #-1,d0
        rts

; The same switch as GCC lays it out when the selector was widened into an address register:
; `movea.w d0,a0`, the guard on a0, and the doubling by `move.l a0,d0 ; add.l a0,d0`.
;
;   long pick2(short n) { switch (n) { case 0: return 11; case 1: return 22;
;                                      case 2: return 33; case 3: return 44; default: return -2; } }

        xdef    _pick2
_pick2:
        move.l  4(sp),d0
        movea.w d0,a0
        moveq   #3,d0
        cmp.l   a0,d0
        bcs.s   .dflt2
        move.l  a0,d0
        add.l   a0,d0
        move.w  .tbl2(pc,d0.l),d0
        jmp     .tbl2(pc,d0.w)
.tbl2:  dc.w    .d0-.tbl2,.d1-.tbl2,.d2-.tbl2,.d3-.tbl2
.d0:    moveq   #11,d0
        rts
.d1:    moveq   #22,d0
        rts
.d2:    moveq   #33,d0
        rts
.d3:    moveq   #44,d0
        rts
.dflt2: moveq   #-2,d0
        rts
