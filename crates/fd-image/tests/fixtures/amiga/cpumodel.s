; Words a 68000 does not have, and encodings it reads differently from a 68020, each inside a
; function with code before it and after it on several paths (the CPU model, M68K.md "The 68000
; model"). Assembled with -m68020 -m68881. Written for tests: the first function of each group is the
; one the test calls.
;
;   long mid(long x)     { if (x == 0) return 1; x += 5; <unpk>; x += 7; return x; }
;   long head(long x)    { if (x < 0) <bfextu>; else x += 1; return x; }
;   long entry(void)     { <cas.l> }               a function that starts with such a word
;   long many(long x)    { eight paths, each of them starts with a word of the 68020 or later }
;   long scaled(long *p, long i)  { return p[i] + p[i + 1]; }     scaled index modes
;   long wide(long x)    { beq with the displacement byte $FF }
;   long plain(long x)   { return x * 3; }          code of the 68000, in every model

        section code,code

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

        xdef    _entry
_entry:
        cas.l   d0,d1,(a0)
        moveq   #3,d0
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
        moveq   #6,d1
        cmp.l   d1,d0
        beq.s   .p6
        moveq   #7,d1
        cmp.l   d1,d0
        beq.s   .p7
        moveq   #8,d1
        cmp.l   d1,d0
        beq.s   .p8
        moveq   #99,d0
        rts
.p1:    extb.l  d0
        rts
.p2:    muls.l  d1,d0
        rts
.p3:    divs.l  d1,d0
        rts
.p4:    bkpt    #3
        rts
.p5:    tst.w   a0
        rts
.p6:    cmpi.b  #1,.p6(pc)
        rts
.p7:    link.l  a5,#$12345
        rts
.p8:    fnop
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
.zero:  moveq   #0,d0
        rts

        xdef    _plain
_plain:
        move.l  4(sp),d0
        move.l  d0,d1
        add.l   d1,d1
        add.l   d1,d0
        rts

        xdef    _start
_start:
        move.l  #5,-(sp)
        bsr     _mid
        addq.l  #4,sp
        move.l  d0,-(sp)
        bsr     _head
        addq.l  #4,sp
        bsr     _entry
        move.l  #2,-(sp)
        move.l  #1,-(sp)
        bsr     _many
        addq.l  #8,sp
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
        rts
