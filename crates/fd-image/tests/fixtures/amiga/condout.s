; Handlers of a computed-goto interpreter: `h2`, found only after `h1` (which loads its address),
; ends in a conditional jump to the common code `d_` and runs on into `h3`, an entry of the
; table: both ways of its last jump leave it. That is no reason to take it for data.

        section code,code

        xdef    _main
_main:  move.l  #1,-(sp)
        jsr     _go
        addq.l  #4,sp
        rts

_go:    move.l  4(sp),d0
        tst.l   d0
        bne.s   d_
        moveq   #5,d0
d_:     addq.l  #3,d0
        rts

h1:     moveq   #1,d0
        lea     h2(pc),a0
        bra.s   d_

h2:     tst.l   d0
        bne.w   d_
h3:     moveq   #3,d0
        bra.s   d_

        section data,data
table:  dc.l    h1,h3
