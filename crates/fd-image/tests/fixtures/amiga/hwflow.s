; The constant of an address register across blocks, for the scan of hardware registers.
; `_main` loads a6 in its first block and writes through it in the next two, one of them after a
; join of two paths that both carry it. `looping` writes through a register in a loop (a back
; edge). `diverge` joins two paths that load different constants, `callreset` writes after a call that
; changes the register (callkeep.s has the calls that do not): neither access is found, the absolute
; read next to it is.

        section code,code

        xdef    _main
_main:  lea     $dff000,a6
        tst.w   d0
        beq.s   .skip
        move.w  #$7fff,$9a(a6)      ; INTENA, in a block of its own
.skip:  move.w  d1,$96(a6)          ; DMACON, after the join
        bsr.s   looping
        bsr.s   diverge
        bsr.s   callreset
        rts

looping:
        lea     $dff000,a6
        moveq   #7,d1
.loop:  move.w  d0,$180(a6)         ; COLOR00, in a loop
        dbra    d1,.loop
        rts

diverge:
        move.w  $dff006,d2          ; VHPOSR, absolute
        tst.w   d0
        beq.s   .other
        lea     $dff000,a5
        bra.s   .join
.other: lea     $dff002,a5
.join:  move.w  d1,$9a(a5)          ; INTENA or not: a5 is not one constant
        rts

callreset:
        lea     $dff000,a6
        move.w  $dff008,d2          ; DSKDATR, absolute
        bsr.s   looping             ; which loads a6 again
        move.w  d1,$9c(a6)          ; after a call that changes a6: not followed
        rts
