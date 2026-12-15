; Functions written the way an Amiga C compiler lays them out (arguments on the stack,
; `link a5` frames, d2-d7 saved with movem), for the discovery and decompilation tests.
;
;   long max(long a, long b)           { return a > b ? a : b; }
;   long sum(const long *p, long n)    { long s = 0; while (n-- > 0) s += *p++; return s; }
;   long fact(long n)                  { return n <= 1 ? 1 : n * fact(n - 1); }
;   long clamp(long v)                 { return max(0, v); }
;   void store_fact(long *out, long n) { *out = fact(n); }

        section code,code

        xdef    _max
_max:
        move.l  4(sp),d0
        move.l  8(sp),d1
        cmp.l   d1,d0
        bgt.s   .done
        move.l  d1,d0
.done:  rts

        xdef    _sum
_sum:
        link    a5,#0
        movem.l d2/a2,-(sp)
        move.l  8(a5),a2
        move.l  12(a5),d2
        moveq   #0,d0
        bra.s   .test
.loop:  add.l   (a2)+,d0
.test:  subq.l  #1,d2
        bpl.s   .loop
        movem.l (sp)+,d2/a2
        unlk    a5
        rts

        xdef    _fact
_fact:
        move.l  d2,-(sp)
        move.l  8(sp),d2
        moveq   #1,d0
        cmp.l   d0,d2
        ble.s   .out
        move.l  d2,d0
        subq.l  #1,d0
        move.l  d0,-(sp)
        bsr.s   _fact
        addq.l  #4,sp
        mulu.w  d2,d0
.out:   move.l  (sp)+,d2
        rts

        xdef    _clamp
_clamp:
        move.l  4(sp),-(sp)
        clr.l   -(sp)
        bsr.s   _max
        addq.l  #8,sp
        rts

;   void store_fact(long *out, long n) { *out = fact(n); }
        xdef    _store_fact
_store_fact:
        move.l  8(sp),-(sp)
        bsr.s   _fact
        addq.l  #4,sp
        move.l  4(sp),a0
        move.l  d0,(a0)
        rts
