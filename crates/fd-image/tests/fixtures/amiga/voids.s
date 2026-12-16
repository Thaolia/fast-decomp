; Functions whose callers do not read d0, called through absolute addresses.
;
; A `jsr _f.l` or `jmp _f.l` carries a relocation in the code, which the loader reports as a
; pointer slot: it is the operand of a call, not an address used as a value, and does not make
; the callers of the function unknown.
;
;   void store(long *p)  { *p = 5; }                   /* leaves 5 in d0; the only caller ignores it */
;   void tail(long *p)   { store2(p); }                /* a jmp to store2 */
;   void store2(long *p) { *p = 6; }
;   long calc(long a)    { return a + a; }             /* a caller computes with the result */
;   void kept(long *p)   { *p = 7; }                   /* its address is stored (`publish`): its callers are not all known, it stays a value */
;
; `caller` stores what `calc` returns: a read.

        section code,code

; The entry point is a function of its own: the first function of a file is open to unknown callers.
        xdef    _start
_start: pea     0
        jsr     _caller.l
        addq.l  #4,sp
        jsr     _publish.l
        rts

        xdef    _store
_store: move.l  4(sp),a0
        moveq   #5,d0
        move.l  d0,(a0)
        rts

        xdef    _store2
_store2:
        move.l  4(sp),a0
        moveq   #6,d0
        move.l  d0,(a0)
        rts

        xdef    _tail
_tail:  jmp     _store2.l

        xdef    _calc
_calc:  move.l  4(sp),d0
        add.l   d0,d0
        rts

        xdef    _kept
_kept:  move.l  4(sp),a0
        moveq   #7,d0
        move.l  d0,(a0)
        rts

        xdef    _caller
_caller:
        move.l  4(sp),-(sp)
        jsr     _store.l
        addq.l  #4,sp
        move.l  4(sp),-(sp)
        jsr     _tail.l
        addq.l  #4,sp
        move.l  4(sp),-(sp)
        jsr     _kept.l
        addq.l  #4,sp
        move.l  4(sp),-(sp)
        jsr     _calc.l
        addq.l  #4,sp
        add.l   d0,d0
        move.l  d0,total
        rts

        xdef    _publish
_publish:
        move.l  #_kept,slot
        moveq   #0,d0
        rts

        section data,data
slot:   dc.l    0
total:  dc.l    0
