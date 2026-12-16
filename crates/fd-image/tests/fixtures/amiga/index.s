; A local array read through a signed 16-bit index kept in the frame, with the registers saved
; below it and the array's address handed to a call: the index is the program's, so the saved
; registers are reachable by it as far as a check that starts from any state can tell. They stay
; in memory instead of being promoted.

        section code,code

        xdef    _main
_main:  moveq   #0,d0
        rts

        xdef    _pick
_pick:  link    a5,#-48
        movem.l d2-d3/a2,-(a7)
        move.l  8(a5),a3
        lea     -40(a5),a1
        move.l  a1,-(a7)
        jsr     _fill
        addq.l  #4,a7
        move.w  12(a5),d0
        andi.w  #$3f,d0
        subi.w  #32,d0
        move.w  d0,-44(a5)
        move.w  -44(a5),d0
        ext.l   d0
        asl.l   #2,d0
        lea     -40(a5),a1
        adda.l  d0,a1
        move.l  (a1),8(a3)
        movem.l (a7)+,d2-d3/a2
        unlk    a5
        rts

        xdef    _fill
_fill:  move.l  4(a7),a0
        moveq   #9,d0
.l:     clr.l   (a0)+
        dbra    d0,.l
        rts
