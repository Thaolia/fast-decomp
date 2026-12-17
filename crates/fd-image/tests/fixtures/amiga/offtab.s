; A switch whose cases do not start at zero: two signed comparisons hold the selector between 257 and
; 262 (`blt` and `bgt`), and `subi.l` rebases it before it is doubled to index the table.

        section code,code

        xdef    _pick
_pick:  move.l  4(a7),d0
        cmpi.l  #257,d0
        blt.s   .dflt
        cmpi.l  #262,d0
        bgt.s   .dflt
        subi.l  #257,d0
        add.l   d0,d0
        move.w  .tab(pc,d0.l),d0
        jmp     .tab(pc,d0.w)
.tab:   dc.w    .c0-.tab,.c1-.tab,.c2-.tab,.c3-.tab,.c4-.tab,.c5-.tab
.c0:    moveq   #10,d0
        rts
.c1:    moveq   #11,d0
        rts
.c2:    moveq   #12,d0
        rts
.c3:    moveq   #13,d0
        rts
.c4:    moveq   #14,d0
        rts
.c5:    moveq   #15,d0
        rts
.dflt:  moveq   #-1,d0
        rts
