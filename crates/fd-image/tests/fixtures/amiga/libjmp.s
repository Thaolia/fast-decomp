; A routine that ends in a jump through a library vector, as libnix's `__mulsi3` does: the
; library base is kept in a global, the arguments are loaded from the stack into the registers
; the library function reads, and `jmp -n(a0)` runs it in place of the routine's own return.
;
;   long mul(long a, long b)   { return Utility_SMult32(a, b); }
;   long square(long v)        { return mul(v, v); }

        section code,code

        xdef    _mul
_mul:   movem.l 4(sp),d0-d1
        movea.l _base,a0
        jmp     -138(a0)

        xdef    _square
_square:
        move.l  4(sp),d0
        move.l  d0,-(sp)
        move.l  d0,-(sp)
        jsr     _mul
        addq.l  #8,sp
        rts

        section data,data
        xdef    _base
_base:  dc.l    0
