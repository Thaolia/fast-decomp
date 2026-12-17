; One function that a compiler left as a web of labels: a frame (`link`, `movem`), a loop that
; dispatches through a table whose base a register holds, cases that jump back into the loop through
; a shared tail, one epilogue that releases the frame, and a call made by pushing the address to
; return to and `rts` (`pea cont(pc)`, `move.l d0,-(a7)`, `rts`): the continuation is reached by
; no instruction, only by that address. `_main` stores the address of `_parent` and nothing calls it.
; (linked stripped)

        section code,code

        xdef    _main
_main:  lea     _parent(pc),a0
        move.l  a0,$100.w
        rts

_parent:
        link    a5,#-12
        movem.l d2-d7/a2-a4/a6,-(a7)
        move.l  8(a5),a3
        move.l  12(a5),d5
        tst.l   d5
        beq.w   p_pre
        bra.w   p_first
p_pre:   move.l  d5,a6
        jsr     -132(a6)
        move.l  d0,-4(a5)
        bra.w   p_done
p_first: move.l  #p_tab,d7
p_loop:  move.l  d6,d1
        move.l  16(a3),d2
        move.l  d5,a6
        jsr     -108(a6)
        tst.l   d0
        beq.w   p_pre
        move.l  8(a3),d1
        bne.b   p_chk
p_mid:   move.l  -8(a5),d0
        moveq   #7,d1
        cmp.l   d0,d1
        bcs.w   p_def
        add.l   d0,d0
        move.l  d0,a1
        move.w  0(a1,d7.l),d0
        jmp     p_tab(pc,d0.w)
p_tab:   dc.w    p_c0-p_tab,p_c1-p_tab,p_c2-p_tab,p_c3-p_tab,p_c0-p_tab,p_c1-p_tab,p_c2-p_tab,p_c3-p_tab
p_chk:   move.l  16(a3),d2
        addq.l  #8,d2
        jsr     -972(a6)
        tst.w   d0
        bne.b   p_mid
p_next:  move.l  16(a3),a0
        move.l  (a0),4(a3)
        bra.b   p_loop
p_c0:   move.l  12(a3),a0
        move.l  8(a0),d0
        pea     p_cont(pc)
        move.l  d0,-(a7)
        rts
p_cont: tst.l   d0
        bne.b   p_c1
        bra.w   p_next
p_c1:    addq.l  #2,d4
        bra.b   p_c2x
p_c2:    addq.l  #3,d4
p_c2x:   move.l  d4,-8(a5)
        bra.b   p_next
p_c3:    clr.l   -8(a5)
        bra.b   p_next
p_def:   move.l  d4,-4(a5)
p_done:  move.l  -4(a5),d1
        move.l  d5,a6
        jsr     -462(a6)
        tst.l   -4(a5)
        seq     d0
        ext.w   d0
        movem.l -52(a5),d2-d7/a2-a4/a6
        unlk    a5
        rts
