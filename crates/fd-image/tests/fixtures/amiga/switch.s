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

; libnix's vfprintf: the selector is a character, guarded as a byte (`cmpi.b`) and widened by
; `moveq #0,d0 ; move.b d1,d0`.
;
;   long pick3(char c) { switch (c) { case 'a': return 51; case 'b': return 52;
;                                      case 'c': return 53; case 'd': return 54; default: return -3; } }

        xdef    _pick3
_pick3:
        move.l  4(sp),d0
        move.b  d0,d1
        subi.b  #97,d1
        cmpi.b  #3,d1
        bhi.s   .dflt3
        moveq   #0,d0
        move.b  d1,d0
        add.l   d0,d0
        move.w  .tbl3(pc,d0.l),d0
        jmp     .tbl3(pc,d0.w)
.tbl3:  dc.w    .e0-.tbl3,.e1-.tbl3,.e2-.tbl3,.e3-.tbl3
.e0:    moveq   #51,d0
        rts
.e1:    moveq   #52,d0
        rts
.e2:    moveq   #53,d0
        rts
.e3:    moveq   #54,d0
        rts
.dflt3: moveq   #-3,d0
        rts

; The entry loaded into an address register: `movea.w tbl(pc,d0.l),a1 ; jmp tbl(pc,a1.w)`.
;
;   long pick4(long n)   as pick, with the values 61 to 64 and -4

        xdef    _pick4
_pick4:
        move.l  4(sp),d0
        moveq   #3,d1
        cmp.l   d0,d1
        bcs.s   .dflt4
        add.l   d0,d0
        movea.w .tbl4(pc,d0.l),a1
        jmp     .tbl4(pc,a1.w)
.tbl4:  dc.w    .f0-.tbl4,.f1-.tbl4,.f2-.tbl4,.f3-.tbl4
.f0:    moveq   #61,d0
        rts
.f1:    moveq   #62,d0
        rts
.f2:    moveq   #63,d0
        rts
.f3:    moveq   #64,d0
        rts
.dflt4: moveq   #-4,d0
        rts

; The guard is on a byte in memory (`cmpi.b #3,7(sp)`), which the selector is then loaded from:
;
;   long pick5(char n)   as pick, with the values 71 to 74 and -5

        xdef    _pick5
_pick5:
        cmpi.b  #3,7(sp)
        bhi.s   .dflt5
        moveq   #0,d0
        move.b  7(sp),d0
        add.l   d0,d0
        move.w  .tbl5(pc,d0.l),d0
        jmp     .tbl5(pc,d0.w)
.tbl5:  dc.w    .g0-.tbl5,.g1-.tbl5,.g2-.tbl5,.g3-.tbl5
.g0:    moveq   #71,d0
        rts
.g1:    moveq   #72,d0
        rts
.g2:    moveq   #73,d0
        rts
.g3:    moveq   #74,d0
        rts
.dflt5: moveq   #-5,d0
        rts

; The guard compares a constant register with a memory cell (`cmp.l 4(sp),d0`), which the selector
; is then loaded from:
;
;   long pick6(long n)   as pick, with the values 81 to 84 and -6

        xdef    _pick6
_pick6:
        moveq   #3,d0
        cmp.l   4(sp),d0
        bcs.s   .dflt6
        move.l  4(sp),d0
        add.l   d0,d0
        move.w  .tbl6(pc,d0.l),d0
        jmp     .tbl6(pc,d0.w)
.tbl6:  dc.w    .h0-.tbl6,.h1-.tbl6,.h2-.tbl6,.h3-.tbl6
.h0:    moveq   #81,d0
        rts
.h1:    moveq   #82,d0
        rts
.h2:    moveq   #83,d0
        rts
.h3:    moveq   #84,d0
        rts
.dflt6: moveq   #-6,d0
        rts

; The byte selector is zero-extended through the stack, as libnix's vfprintf does:
; `clr.l 4(sp) ; move.b d0,7(sp) ; move.l 4(sp),d0`.
;
;   long pick7(long n)   as pick, with the values 91 to 94 and -7

        xdef    _pick7
_pick7:
        move.l  4(sp),d0
        cmpi.b  #3,d0
        bhi.s   .dflt7
        clr.l   4(sp)
        move.b  d0,7(sp)
        move.l  4(sp),d0
        add.l   d0,d0
        move.w  .tbl7(pc,d0.l),d0
        jmp     .tbl7(pc,d0.w)
.tbl7:  dc.w    .i0-.tbl7,.i1-.tbl7,.i2-.tbl7,.i3-.tbl7
.i0:    moveq   #91,d0
        rts
.i1:    moveq   #92,d0
        rts
.i2:    moveq   #93,d0
        rts
.i3:    moveq   #94,d0
        rts
.dflt7: moveq   #-7,d0
        rts
