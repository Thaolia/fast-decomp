; `_a` ends in a jump to `_t`, which nothing calls while `_a` is explored: `_t` is first taken
; for a block of `_a`. `_b`, reached only through a pointer in data (found after the first
; pass), then calls `_t`: that call makes `_t` a function of its own.

        section code,code

        xdef    _main
_main:  bsr.s   _a
        bsr.s   _d
        rts

_a:     moveq   #1,d0
        jmp     _t

        nop
        nop
_t:     addq.l  #1,d0
        rts

_b:     bsr.s   _t
        rts

; `_d` ends in a jump to `_u`; nothing calls `_u`, but `_e`, also reached through a pointer,
; loads its address: `_u` is a function too.
_d:     moveq   #2,d0
        jmp     _u

        nop
        nop
_u:     addq.l  #2,d0
        rts

_e:     lea     _u,a0
        rts

        section data,data
table:  dc.l    _b,_e
