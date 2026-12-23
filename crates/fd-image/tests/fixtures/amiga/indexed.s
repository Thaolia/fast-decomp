; An access through an index, for the scan of hardware registers. The index is not known, so the
; register is the one the base and the displacement name (the first element of the array the index
; walks), and it only counts for the role of the function. `voices` picks a voice by a number
; (the base of the four voice blocks, the number shifted by four, a displacement into the block);
; `table` adds the register number to the start of the chip, which names none; `mixed` has one
; register of the display by an absolute address and one of the sound by an index; `memory` indexes
; into plain memory; `selfmod` indexes into its own code (it is no patch the scan can name); `both`
; reaches a register by its address and by an index: one register, one vote; `ports` reads the game
; port that an index picks (JOY0DAT, JOY1DAT: the mouse's and the joystick's), which is no role's.

        section code,code

        xdef    _main
_main:  bsr.w   voices
        bsr.w   table
        bsr.w   mixed
        bsr.w   memory
        bsr.w   selfmod
        bsr.w   both
        bsr.w   ports
        rts

voices: lea     $dff0a0,a1
        moveq   #0,d1
        move.w  d7,d1
        lsl.w   #4,d1
        move.w  4(a6),8(a1,d1.w)
        rts

table:  lea     $dff000,a0
        move.w  d0,(a0,d1.w)
        rts

mixed:  move.w  d0,$dff180
        lea     $dff0a0,a1
        move.w  d0,0(a1,d1.w)
        rts

memory: lea     $20000,a2
        move.w  d0,2(a2,d1.w)
        rts

selfmod:
        lea     selfmod,a3
        move.w  d0,2(a3,d1.w)
        rts

both:   move.w  d0,$dff0a8
        lea     $dff0a0,a1
        move.w  d0,8(a1,d1.w)
        rts

ports:  lea     $dff00a,a0
        move.w  0(a0,d1.w),d0
        rts
