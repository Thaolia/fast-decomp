; A switch whose table address is held in a register: `move.l #tab,d7` before a loop that
; reads the selector again and again, then `add.l d0,d0 ; movea.l d0,a1 ; move.w 0(a1,d7.l),d0 ;
; jmp tab(pc,d0.w)` (what GCC emits for AROS when it keeps the table in a callee-saved register).
; The register is set in a block that is not on the straight chain of sole predecessors from the
; jump, so only the value that reaches the loop proves the table. The cases are reached by the jump
; and nothing else.

        section code,code

        xdef    _main
_main:  moveq   #3,d0
        move.l  d0,-(a7)
        jsr     _pick
        addq.l  #4,a7
        rts

        xdef    _pick
_pick:  movem.l d2-d7,-(a7)
        move.l  28(a7),d6
        move.l  #.tab,d7
.top:   move.l  d6,-(a7)
        jsr     _next
        addq.l  #4,a7
        tst.l   d0
        bmi.s   .top
        moveq   #7,d1
        cmp.l   d0,d1
        bcs.s   .out
        add.l   d0,d0
        movea.l d0,a1
        move.w  0(a1,d7.l),d0
        jmp     .tab(pc,d0.w)
.tab:   dc.w    .c0-.tab,.c1-.tab,.c2-.tab,.c3-.tab,.c4-.tab,.c5-.tab,.c6-.tab,.c7-.tab
.c0:    moveq   #60,d0
        bra.s   .done
.c1:    moveq   #61,d0
        bra.s   .done
.c2:    moveq   #62,d0
        bra.s   .done
.c3:    moveq   #63,d0
        bra.s   .done
.c4:    moveq   #64,d0
        bra.s   .done
.c5:    moveq   #65,d0
        bra.s   .done
.c6:    moveq   #66,d0
        bra.s   .done
.c7:    moveq   #67,d0
        bra.s   .done
.out:   moveq   #-1,d0
.done:  movem.l (a7)+,d2-d7
        rts

        xdef    _next
_next:  move.l  4(a7),d0
        subq.l  #1,d0
        rts
