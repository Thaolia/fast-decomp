; `_c` is stored in a table, with `_p`: when the tables are first looked at, it cannot be told
; from data, because the code after its last call is a zero word (in the real program that call
; does not return, which is only known later). `_p`, found in the same round, calls it: a call
; is more than a word in a table.

        section code,code

        xdef    _main
_main:  moveq   #1,d0
        rts

_p:     move.l  4(sp),-(sp)
        bsr.s   _c
        addq.l  #4,sp
        rts

_c:     link    a5,#0
        jsr     _main
        dc.w    0,4

        section data,data
table:  dc.l    _p,_c
