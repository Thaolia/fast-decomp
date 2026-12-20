; Words of the 68010, words of the 68020 it lacks, and the encodings it reads as a 68000 does, each
; inside a function with code before it and after it on several paths (the 68010 model, M68K.md
; "The 68010 model"). Assembled with -m68020. Written for tests: the first function of each group is
; the one the test calls.
;
;   long ten(long x)     { move from CCR; movec to and from sfc, dfc, vbr and usp; moves through the stack }
;   long ret(long x)     { return x + 3, popping its argument with rtd #4 }
;   long brk(long x)     { if (x == 0) return 9; x += 1; <bkpt #3>; x += 2; return x; }
;   long mid(long x)     { if (x == 0) return 1; x += 5; <unpk>; x += 7; return x; }
;   long head(long x)    { if (x < 0) <bfextu>; else x += 1; return x; }
;   long creg(long x)    { x += 1; <movec cacr,d1>; x += 2; return x; }   a control register of the 68020
;   long many(long x)    { paths that start with a word of the 68020: extb.l, mul.l, cas.l, tst.w a0, link.l }
;   long scaled(long *p, long i)  { return p[i] + p[i + 1]; }     the scale of the index is ignored
;   long wide(long x)    { beq with the displacement byte $FF }
;   long plain(long x)   { return x * 3; }          code of the 68000, in every model
;   long linea(long x)   { x += 2; <line A word>; return x + 1; }
;   long linef(long x)   { x += 3; <line F word>; return x + 1; }

        section code,code

        xdef    _ten
_ten:
        move.l  4(sp),d0
        move    ccr,d1
        movec   d0,sfc
        movec   sfc,d2
        add.l   d2,d0
        movec   d0,dfc
        movec   dfc,d2
        add.l   d2,d0
        movec   vbr,a1
        movec   a1,vbr
        movec   usp,a2
        movec   a2,usp
        moves.l d0,-(sp)
        moves.l (sp)+,d3
        move.l  d3,d0
        rts

        xdef    _ret
_ret:
        move.l  4(sp),d0
        addq.l  #3,d0
        rtd     #4

        xdef    _brk
_brk:
        move.l  4(sp),d0
        beq.s   .zero
        addq.l  #1,d0
        bkpt    #3
        addq.l  #2,d0
        rts
.zero:  moveq   #9,d0
        rts

        xdef    _mid
_mid:
        move.l  4(sp),d0
        beq.s   .zero
        addq.l  #5,d0
        unpk    d0,d1,#$3030
        addq.l  #7,d0
        rts
.zero:  moveq   #1,d0
        rts

        xdef    _head
_head:
        move.l  4(sp),d0
        bmi.s   .neg
        addq.l  #1,d0
        bra.s   .out
.neg:   bfextu  d0{4:8},d1
        move.l  d1,d0
.out:   rts

        xdef    _creg
_creg:
        move.l  4(sp),d0
        addq.l  #1,d0
        movec   cacr,d1
        addq.l  #2,d0
        rts

        xdef    _many
_many:
        move.l  4(sp),d0
        moveq   #1,d1
        cmp.l   d1,d0
        beq.s   .p1
        moveq   #2,d1
        cmp.l   d1,d0
        beq.s   .p2
        moveq   #3,d1
        cmp.l   d1,d0
        beq.s   .p3
        moveq   #4,d1
        cmp.l   d1,d0
        beq.s   .p4
        moveq   #5,d1
        cmp.l   d1,d0
        beq.s   .p5
        moveq   #99,d0
        rts
.p1:    extb.l  d0
        rts
.p2:    muls.l  d1,d0
        rts
.p3:    cas.l   d0,d1,(a0)
        rts
.p4:    tst.w   a0
        rts
.p5:    link.l  a5,#$12345
        rts

        xdef    _scaled
_scaled:
        movea.l 4(sp),a0
        move.l  8(sp),d1
        move.l  (a0,d1.l*4),d0
        move.l  4(a0,d1.l*4),d2
        add.l   d2,d0
        rts

        xdef    _wide
_wide:
        move.l  4(sp),d0
        dc.w    $67ff
        dc.l    $00000008
        addq.l  #1,d0
        rts

        xdef    _plain
_plain:
        move.l  4(sp),d0
        move.l  d0,d1
        add.l   d1,d1
        add.l   d1,d0
        rts

        xdef    _linea
_linea:
        move.l  4(sp),d0
        addq.l  #2,d0
        dc.w    $a123
        addq.l  #1,d0
        rts

        xdef    _linef
_linef:
        move.l  4(sp),d0
        addq.l  #3,d0
        dc.w    $ffff
        addq.l  #1,d0
        rts

        xdef    _start
_start:
        move.l  #5,-(sp)
        bsr     _ten
        addq.l  #4,sp
        move.l  #5,-(sp)
        bsr     _ret
        move.l  #1,-(sp)
        bsr     _brk
        addq.l  #4,sp
        move.l  #5,-(sp)
        bsr     _mid
        addq.l  #4,sp
        move.l  d0,-(sp)
        bsr     _head
        addq.l  #4,sp
        move.l  #1,-(sp)
        bsr     _creg
        addq.l  #4,sp
        move.l  #2,-(sp)
        bsr     _many
        addq.l  #4,sp
        move.l  #1,-(sp)
        clr.l   -(sp)
        bsr     _scaled
        addq.l  #8,sp
        move.l  #1,-(sp)
        bsr     _wide
        addq.l  #4,sp
        move.l  #1,-(sp)
        bsr     _plain
        addq.l  #4,sp
        move.l  #1,-(sp)
        bsr     _linea
        addq.l  #4,sp
        move.l  #1,-(sp)
        bsr     _linef
        addq.l  #4,sp
        rts
