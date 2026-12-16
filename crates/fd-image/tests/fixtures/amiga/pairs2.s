; Two-register results the callers prove: the callee's own code shows no value made for the
; caller (the second register is a copy of a value the first one is computed from), a caller that
; reads the second register is the evidence.
;
;   struct pair { long a, d; } wide(long a);   /* d0 = a + a, d1 = a */
;   long sumw(long a) { struct pair p = wide(a); return p.a + p.d; }   /* reads d1 */
;   long incw(long a) { return wide(a).a + 1; }                        /* ignores d1 */
;
; wide2 and lik: the only read of d1 is a `likely` one (an indirect call may read it), no evidence.
; maybe and usem: one path leaves d1 as it came, a reader of the result does not make it a pair.
; tc1, tc2 and tcuse: a chain of tail calls to a function whose evidence is a reader at its end.
; viaptr and useptr: a call through a pointer, d0 and d1 both returned as the call left them.
; cptr and cptr2: a pair called through a register that holds its address, with and without a read of d1.
; fibp and fibsum: a recursive pair (d0 = fib(n), d1 = fib(n - 1)) that reads both halves of its call.

        section code,code

        xdef    _wide
_wide:  move.l  4(sp),d1
        move.l  d1,d0
        add.l   d0,d0
        rts

        xdef    _sumw
_sumw:  move.l  4(sp),-(sp)
        jsr     _wide
        addq.l  #4,sp
        add.l   d1,d0
        rts

        xdef    _incw
_incw:  move.l  4(sp),-(sp)
        jsr     _wide
        addq.l  #4,sp
        addq.l  #1,d0
        rts

        xdef    _wide2
_wide2: move.l  4(sp),d1
        move.l  d1,d0
        add.l   d0,d0
        rts

        xdef    _lik
_lik:   move.l  4(sp),-(sp)
        jsr     _wide2
        addq.l  #4,sp
        move.l  8(sp),a0
        jsr     (a0)
        rts

        xdef    _maybe
_maybe: tst.l   4(sp)
        beq.s   .zero
        move.l  4(sp),d1
        move.l  d1,d0
        add.l   d0,d0
        rts
.zero:  moveq   #0,d0
        rts

        xdef    _usem
_usem:  move.l  4(sp),-(sp)
        jsr     _maybe
        addq.l  #4,sp
        add.l   d1,d0
        rts

        xdef    _wide3
_wide3: move.l  4(sp),d1
        move.l  d1,d0
        add.l   d0,d0
        rts

        xdef    _tc1
_tc1:   addq.l  #1,4(sp)
        jmp     _wide3

        xdef    _tc2
_tc2:   addq.l  #1,4(sp)
        jmp     _tc1

        xdef    _tcuse
_tcuse: move.l  4(sp),-(sp)
        jsr     _tc2
        addq.l  #4,sp
        add.l   d1,d0
        rts

        xdef    _viaptr
_viaptr:
        move.l  8(sp),a0
        move.l  4(sp),-(sp)
        jsr     (a0)
        addq.l  #4,sp
        rts

        xdef    _useptr
_useptr:
        pea     _wide
        move.l  8(sp),-(sp)
        jsr     _viaptr
        addq.l  #8,sp
        add.l   d1,d0
        rts

        xdef    _fibp
_fibp:  move.l  4(sp),d0
        bne.s   .rec
        moveq   #1,d1
        rts
.rec:   subq.l  #1,d0
        move.l  d0,-(sp)
        jsr     _fibp
        addq.l  #4,sp
        move.l  d0,a0
        add.l   d1,d0
        move.l  a0,d1
        rts

        xdef    _fibsum
_fibsum:
        move.l  4(sp),-(sp)
        jsr     _fibp
        addq.l  #4,sp
        add.l   d1,d0
        rts

        xdef    _cptr
_cptr:  move.l  a2,-(sp)
        lea     _wide,a2
        move.l  8(sp),-(sp)
        jsr     (a2)
        addq.l  #4,sp
        add.l   d1,d0
        move.l  (sp)+,a2
        rts

        xdef    _cptr2
_cptr2: move.l  a2,-(sp)
        lea     _wide,a2
        move.l  8(sp),-(sp)
        jsr     (a2)
        addq.l  #4,sp
        addq.l  #1,d0
        move.l  (sp)+,a2
        rts
