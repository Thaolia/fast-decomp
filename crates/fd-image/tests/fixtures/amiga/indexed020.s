; An access through a memory indirection and an index (68020, `([8,a1],d1.w)`), for the scan of
; hardware registers: the address is the one stored in memory plus the index, so the base and the
; displacement name nothing, whatever a1 holds. No register is named, no role voted.

        section code,code

        xdef    _main
_main:  bsr.w   through
        rts

through:
        lea     $dff0a0,a1
        move.w  d0,([8,a1],d1.w)
        rts
