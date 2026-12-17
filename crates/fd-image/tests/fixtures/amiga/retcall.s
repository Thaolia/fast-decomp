; A call made by pushing the address to return to and the address to call, then `rts`: `rts` pops
; the callee and the callee returns to the pushed address (`pea cont(pc)`, `move.l #_helper,-(a7)`,
; `rts`). `_main` calls `_helper` twice this way, once with the callee in a register, and adds to
; its result in the code that follows.

        section code,code

        xdef    _main
_main:  moveq   #5,d0
        pea     .c1(pc)
        move.l  #_helper,-(a7)
        rts
.c1:   addq.l  #1,d0
        lea     _helper(pc),a0
        pea     .c2(pc)
        move.l  a0,-(a7)
        rts
.c2:   addq.l  #3,d0
        rts

        xdef    _helper
_helper: addq.l #2,d0
        rts
