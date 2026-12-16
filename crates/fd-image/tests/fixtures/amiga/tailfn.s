; A function that only a `jmp` reaches: the tail call of a C function (`return worker(x);`), or the
; jump of a dispatcher to the routine it selects. It starts as a function does, with a `movem` of
; the registers it saves, and nothing falls into it; it is no part of the function that jumps.
;
;   long front(long n)  { if (n) return worker(n); return 0; }
;   long worker(long n) { return n + n; }              /* saves d2/d3 */
; (linked stripped, so that no symbol names the entry)

        section code,code

        xdef    _start
_start: move.l  #7,-(sp)
        jsr     _front
        jsr     _hand
        addq.l  #4,sp
        rts

        xdef    _front
_front: tst.l   4(sp)
        beq.s   .zero
        jmp     _worker.l
.zero:  moveq   #0,d0
        rts

        xdef    _worker
_worker:
        movem.l d2-d3,-(sp)
        move.l  12(sp),d2
        move.l  d2,d3
        add.l   d3,d3
        move.l  d3,d0
        movem.l (sp)+,d2-d3
        rts

; The same bytes reached by a conditional branch inside one function (hand-written code): the block
; that begins with a `movem` is no function, nothing names its address.
;
;   long hand(long n)  { if (n) { /* saves d2/d3 */ return n; } return 0; }

        xdef    _hand
_hand:  tst.l   4(sp)
        bne.s   .second
        moveq   #0,d0
        rts
.second:
        movem.l d2-d3,-(sp)
        move.l  12(sp),d2
        move.l  d2,d0
        movem.l (sp)+,d2-d3
        rts
