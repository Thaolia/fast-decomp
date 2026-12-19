; Text and odd data kept between functions of a program written for a 68000 (the CPU model, M68K.md
; "The 68000 model"). Read as code, the text and the bytes after it are branches whose target is
; odd: a 68000 takes an address error on those that are taken, and goes on with the next word when
; they are not. None of it is reached: the data sits between functions, behind an `rts`. Written for
; tests. Linked stripped, so that the unreferenced function is found by the scan of the gaps.
;
;   long first(long x)    { return x + 3; }
;   long second(long x)   { if (x == 0) return 1; return x * 3; }     called by the entry
;   long third(long x)    { return x - 7; }                           called by nothing
;   long fourth(long x)   { return x + 9; }                           called by nothing

        section code,code

_start:
        move.l  #1,-(sp)
        bsr     _first
        addq.l  #4,sp
        move.l  d0,-(sp)
        bsr     _second
        addq.l  #4,sp
        rts

_first:
        move.l  4(sp),d0
        addq.l  #3,d0
        rts

        dc.b    "Please insert the volume named in the drawer, then press any key to go on, "
        dc.b    "or hold the fire button to leave the program.",10,0
        even
        dc.b    $66,$03,$67,$05,$6d,$01,$6c,$07,$6e,$09,$6f,$0b,$64,$ff,$65,$ff,$66,$ff,$67,$ff
        dc.b    "Disk error on unit 0: the block could not be read, try again or abort.",0
        even
        dc.b    "fagaheNu",0,0

_second:
        move.l  4(sp),d0
        beq.s   .zero
        move.l  d0,d1
        add.l   d1,d1
        add.l   d1,d0
        rts
.zero:  moveq   #1,d0
        rts

        dc.b    "Loading, please wait while the files are copied. Kb free: "
        dc.b    "fghijklmnopqrstu",$68,$0b,$69,$0d,$6a,$0f,0
        even
        dc.b    $66,$01,$67,$03,$6d,$05,$6c,$ff,$6e,$ff,$6f,$ff,$61,$01,$60,$03
        even

_third:
        move.l  4(sp),d0
        subq.l  #7,d0
        tst.l   d0
        rts

        dc.b    "Game over. Your score is shown below; press return to play again."
        dc.b    0,0
        even
        dc.b    $67,$09,$66,$0b,$6c,$ff,$6d,$05,$65,$07,$64,$03
        even

_fourth:
        move.l  4(sp),d0
        addq.l  #8,d0
        addq.l  #1,d0
        rts
