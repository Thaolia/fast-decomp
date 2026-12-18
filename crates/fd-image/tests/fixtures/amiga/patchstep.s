; A store through a register that an earlier instruction stepped: `move.w (a0)+,(a1)+` reads the
; first word of `patch` and leaves a0 on the second, which the store through (a0) then rewrites.

        section code,code

        xdef    _main
_main:  lea     patch,a0
        lea     var,a1
        move.w  (a0)+,(a1)+         ; reads patch, a0 is now patch+2
        move.w  d1,(a0)             ; rewrites the second moveq
        bsr.s   patch
        rts

patch:  moveq   #1,d2
        moveq   #2,d3
        rts

        section data,data
var:    dc.w    0
