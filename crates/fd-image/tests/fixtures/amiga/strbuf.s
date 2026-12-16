; A string copied out of a byte buffer of the frame that a callee is meant to fill: a callee that
; leaves the buffer unterminated (as every callee of the frame check does) lets the copy run on into
; the registers the function saved, whose bytes lie in memory in the processor's byte order.

        section code,code

        xdef    _main
_main:  moveq   #0,d0
        rts

        xdef    _copy
_copy:  link    a5,#-16
        movem.l d2/a2,-(a7)
        move.l  8(a5),a2
        lea     -16(a5),a0
        move.l  a0,-(a7)
        jsr     _keep
        addq.l  #4,a7
        lea     -16(a5),a0
        move.l  a2,a1
.l:     move.b  (a0)+,(a1)+
        bne.s   .l
        movem.l (a7)+,d2/a2
        unlk    a5
        rts

        xdef    _keep
_keep:  rts
