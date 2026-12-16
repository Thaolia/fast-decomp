; A `long long` field tested against zero the way the C compilers do it: the two halves are
; loaded and ored, and the flags of the or are the test. The same two loads as a value, and
; the shapes that are not a 64-bit test (a store between the loads, a call between them,
; a gap between the two addresses).
;
;   struct s { long pad[2]; long long v; };
;   long iszero(struct s *p)    { return p->v == 0; }
;   long nonzero(struct s *p)   { return p->v != 0; }
;   long branch(struct s *p)    { if (p->v) return 1; return 2; }
;   long ored(struct s *p)      { return p->v_hi | p->v_lo; }      /* a value, not a test */
;   long store_between(long *p, long *q) { long a = p[2]; *q = 0; return (a | p[3]) == 0; }
;   long gap(long *p)           { return (p[2] | p[4]) == 0; }

        section code,code

        xdef    _iszero
_iszero:
        move.l  4(sp),a0
        moveq   #0,d1
        move.l  8(a0),d0
        or.l    12(a0),d0
        seq     d1
        moveq   #1,d0
        and.l   d1,d0
        rts

        xdef    _nonzero
_nonzero:
        move.l  4(sp),a0
        moveq   #0,d1
        move.l  8(a0),d0
        or.l    12(a0),d0
        sne     d1
        moveq   #1,d0
        and.l   d1,d0
        rts

        xdef    _branch
_branch:
        move.l  4(sp),a0
        move.l  8(a0),d0
        or.l    12(a0),d0
        beq.s   .zero
        moveq   #1,d0
        rts
.zero:  moveq   #2,d0
        rts

        xdef    _ored
_ored:  move.l  4(sp),a0
        move.l  8(a0),d0
        or.l    12(a0),d0
        rts

        xdef    _store_between
_store_between:
        move.l  4(sp),a0
        move.l  8(sp),a1
        move.l  8(a0),d0
        clr.l   (a1)
        or.l    12(a0),d0
        seq     d0
        and.l   #1,d0
        rts

        xdef    _gap
_gap:   move.l  4(sp),a0
        move.l  8(a0),d0
        or.l    16(a0),d0
        seq     d0
        and.l   #1,d0
        rts
