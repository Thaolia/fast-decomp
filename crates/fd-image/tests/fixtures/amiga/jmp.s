; setjmp and longjmp as libnix writes them, and a caller that catches what a callee throws.
;
;   long attempt(long n)  { if (setjmp(buf)) return 100 + value; throw(n); return 0; }
;   void throw(long n)    { if (n) longjmp(buf, n); }
;   long nest(long n)     { /* attempt, twice: the inner catch must not take the outer's */ }

        section code,code

        xdef    _setjmp
_setjmp:
        movea.l 4(a7),a0
        move.l  (a7),(a0)+
        movem.l d2-d7/a2-a7,(a0)
        moveq   #0,d0
        rts

        xdef    _longjmp
_longjmp:
        addq.l  #4,a7
        movea.l (a7)+,a0
        move.l  (a7)+,d0
        bne.s   .nonzero
        moveq   #1,d0
.nonzero:
        movea.l 48(a0),a7
        move.l  (a0)+,(a7)
        movem.l (a0),d2-d7/a2-a6
        rts

_throw: tst.l   4(a7)
        beq.s   .quiet
        move.l  4(a7),-(a7)
        pea     _buf
        jsr     _longjmp
.quiet: rts

        xdef    _attempt
_attempt:
        pea     _buf
        jsr     _setjmp
        addq.l  #4,a7
        tst.l   d0
        bne.s   .caught
        move.l  4(a7),-(a7)
        jsr     _throw
        addq.l  #4,a7
        moveq   #0,d0
        rts
.caught:
        add.l   #100,d0
        rts

        section data,data
_buf:   ds.l    16
