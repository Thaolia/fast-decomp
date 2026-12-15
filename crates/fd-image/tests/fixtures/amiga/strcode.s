; A string kept in the code hunk, whose address the code loads with `move.l #str,d0`: the address of
; data, not of a function. Its bytes decode as instructions (`subq.w #7,(a7)+ ; bvs ; bcc`), and the
; branches land in the middle of instructions of `_run`, which follows it. That must neither make a
; function of the string nor cut `_run` at the middle of its `lsl.l`.

        section code,code

        xdef    _main
_main:  move.l  #str,d0
        move.l  d0,-(sp)
        jsr     _run
        addq.l  #4,sp
        rts

str:    dc.b    "__index",0

        xdef    _run
_run:   move.l  4(sp),d0
        moveq   #0,d1
        rept    46
        move.l  d2,d2
        endr
        lsl.l   #2,d0
        add.l   d1,d0
        rts
        rept    8
        move.l  d2,d2
        endr
        rts
