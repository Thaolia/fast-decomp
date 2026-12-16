; Two-register results (`long long` in d0:d1) in the shapes a caller meets them:
; a routine that computes both, a caller that reads only d0, a routine that leaves a constant
; in d1 beside its result, a call and a tail call that hand the pair on, and a routine that returns
; the pair on two paths.
;
;   struct pair { long hi, lo; } mk(long a, long b);   /* d0 = a + b, d1 = a - b */
;   long sum(long a, long b)  { return mk(a, b).hi + 1; }  /* d1 unread */
;   struct pair wrap(long a, long b) { return mk(a, b); }  /* a call, not a jump */
;   long zero1(long a)        { return a; }            /* d1 = 0 left over */
;   struct pair fwd(long a, long b) { return mk(a, b); }
;   struct pair pick(long c, long a, long b) { return c ? (struct pair){a + b, a - b} : (struct pair){a - b, a + b}; }

        section code,code

        xdef    _mk
_mk:    move.l  4(sp),d1
        move.l  8(sp),d0
        sub.l   d0,d1
        add.l   4(sp),d0
        rts

        xdef    _sum
_sum:   move.l  8(sp),-(sp)
        move.l  8(sp),-(sp)
        jsr     _mk
        addq.l  #8,sp
        addq.l  #1,d0
        rts

        xdef    _wrap
_wrap:  move.l  8(sp),-(sp)
        move.l  8(sp),-(sp)
        jsr     _mk
        addq.l  #8,sp
        rts

        xdef    _zero1
_zero1: moveq   #0,d1
        move.l  4(sp),d0
        rts

        xdef    _fwd
_fwd:   jmp     _mk

        xdef    _pick
_pick:  tst.l   4(sp)
        beq.s   .other
        move.l  8(sp),d0
        add.l   12(sp),d0
        move.l  8(sp),d1
        sub.l   12(sp),d1
        rts
.other: move.l  8(sp),d0
        sub.l   12(sp),d0
        move.l  8(sp),d1
        add.l   12(sp),d1
        rts
