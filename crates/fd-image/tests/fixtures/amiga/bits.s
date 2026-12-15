; Shifts by a constant, for the decompilation tests.
;
;   unsigned long hi24(unsigned long v)    { return v >> 8; }
;   unsigned long top(unsigned long v)     { return v >> 31; }
;   unsigned long lo(unsigned long v)      { return v << 4; }
;   long          sar(long v)              { return v >> 3; }

        section code,code

        xdef    _hi24
_hi24:  move.l  4(sp),d0
        lsr.l   #8,d0
        rts

        xdef    _top
_top:   move.l  4(sp),d0
        moveq   #31,d1
        lsr.l   d1,d0
        rts

        xdef    _lo
_lo:    move.l  4(sp),d0
        lsl.l   #4,d0
        rts

        xdef    _sar
_sar:   move.l  4(sp),d0
        asr.l   #3,d0
        rts
