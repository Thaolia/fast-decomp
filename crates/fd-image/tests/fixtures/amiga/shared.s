; Two routines that share the end of the first one, as libnix's `__divsi3` and `__modsi3` do:
; `_mod` calls the second instruction of `_div`. `_div` is called from `_main`; `_mod` is found
; later, through the pointer in data, and its call is what makes the shared end a function.

        section code,code

        xdef    _main
_main:  move.l  #7,-(sp)
        move.l  #2,-(sp)
        jsr     _div
        addq.l  #8,sp
        rts

_div:   movem.l 4(sp),d0-d1
_tail:  movea.l _base,a0
        jmp     -150(a0)

_mod:   movem.l 4(sp),d0-d1
        bsr.s   _tail
        move.l  d1,d0
        rts

        section data,data
_base:  dc.l    0
table:  dc.l    _mod
