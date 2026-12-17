; An interrupt handler a program installs itself: `_main` stores its address in the level 3 vector
; and nothing calls it. It saves the registers, bumps a counter and ends with `rte`, which user code
; does not otherwise contain. (linked stripped, so that no symbol names the handler)

        section code,code

        xdef    _main
_main:  move.l  #_irq,$6c.w
        move.w  #$c020,$dff09a
        rts

        xdef    _irq
_irq:   movem.l d0/a0,-(sp)
        lea     _count(pc),a0
        move.w  (a0),d0
        addq.w  #1,d0
        move.w  d0,(a0)
        move.w  #$0020,$dff09c
        movem.l (sp)+,d0/a0
        rte

_count: dc.w    0
