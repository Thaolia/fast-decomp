; A word pushed on the stack takes two bytes, not a slot (hand-written code, or a compiler
; told to keep `short` arguments short): the argument after it starts two bytes later.
;
;   long callee(long *p, short w, long c);   /* p at 4(sp), w at 8(sp) (2 bytes), c at 10(sp) */
;   long caller(long *p, long w, long c) { return callee(p, (short)w, c); }
;   void wordonly(long *p, short w);          /* w at 8(sp): the high half of a slot, alone */
;   void callword(long *p, long w) { wordonly(p, (short)w); }
;   long midbyte(long x) { return (x >> 16) & 255; }   /* a field of a long, not a pushed byte */

        section code,code

        xdef    _callee
_callee:
        move.l  4(sp),a0
        move.w  8(sp),d0
        ext.l   d0
        add.l   10(sp),d0
        move.l  d0,(a0)
        rts

        xdef    _caller
_caller:
        move.l  4(sp),a0
        move.l  8(sp),d0
        move.l  12(sp),d1
        move.l  d1,-(sp)
        move.w  d0,-(sp)
        move.l  a0,-(sp)
        jsr     _callee
        lea     10(sp),sp
        rts

        xdef    _wordonly
_wordonly:
        move.l  4(sp),a0
        move.w  8(sp),(a0)
        rts

        xdef    _callword
_callword:
        move.l  4(sp),a0
        move.l  8(sp),d0
        move.w  d0,-(sp)
        move.l  a0,-(sp)
        jsr     _wordonly
        addq.l  #6,sp
        rts

        xdef    _midbyte
_midbyte:
        moveq   #0,d0
        move.b  5(sp),d0
        rts
