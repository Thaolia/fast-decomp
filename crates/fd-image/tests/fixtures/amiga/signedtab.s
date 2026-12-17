; A switch whose guard is a pair of signed comparisons: the selector is loaded (`move.l` sets the
; flags), `blt` sends the negative values to the default, `cmp.l` against a register that holds the
; largest case sends the larger ones there too, and the table is indexed with the doubled selector.

        section code,code

        xdef    _pick
_pick:  move.l  4(a7),d0
        blt.s   .dflt
        moveq   #5,d1
        cmp.l   d0,d1
        blt.s   .dflt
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
