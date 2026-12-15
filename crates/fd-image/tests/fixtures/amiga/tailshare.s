; The end of `_go` is shared by two routines found later, through the table in data: they jump to it
; (`d_`), as the handlers of a gcc computed-goto interpreter jump to their common dispatch code.
; `d_` is a block of `_go`, which runs into it; it is a function of its own once they jump to it.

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

h0:     moveq   #1,d0
        bra.s   d_
h1:     moveq   #2,d0
        bra.s   d_

        section data,data
table:  dc.l    h0,h1
