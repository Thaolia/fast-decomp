; What a call does to the constant of an address register, for the scan of hardware registers.
; A register keeps its constant across a call to a function that does not change it (`keeps`, `saved`:
; its `movem` and `link` put the register back, `linked`, `stubbed` ends in a jump to one that does
; not either), across a call of a library (`library`: a function of the base in a6 keeps a2..a7) and
; across a call of a function that only reads the register (`compared`). It loses it when the function it calls
; changes it (`clobbered`, `deep`: two calls down, `thrown`: a jump into the function that does,
; `stepped`: a postincrement) or when the call goes through a register (`indirect`). The absolute read
; of a register in the functions that lose it is the proof that they are scanned.

        section code,code

        xdef    _main
_main:  bsr.s   keeps
        bsr.s   clobbered
        bsr.s   saved
        bsr.s   deep
        bsr.w   library
        bsr.w   indirect
        bsr.w   linked
        bsr.w   stubbed
        bsr.w   thrown
        bsr.w   compared
        bsr.w   stepped
        rts

pure:   addq.w  #1,d0
        rts

keeps:  lea     $dff000,a2
        bsr.s   pure
        bsr.s   pure
        move.w  d0,$40(a2)          ; BLTCON0 after two calls
        rts

wipe:  lea     $20000,a2
        rts

clobbered:
        lea     $dff000,a2
        move.w  $dff006,d2          ; VHPOSR, absolute
        bsr.s   wipe
        move.w  d0,$42(a2)          ; BLTCON1: a2 is not the base any more
        rts

save:   movem.l d2/a2,-(sp)
        lea     $20000,a2
        move.w  d2,(a2)
        movem.l (sp)+,d2/a2
        rts

saved:  lea     $dff000,a2
        bsr.s   save
        move.w  d0,$44(a2)          ; BLTAFWM
        rts

mid:    bsr.s   wipe
        rts

deep:   lea     $dff000,a2
        move.w  $dff008,d2          ; DSKDATR, absolute
        bsr.s   mid
        move.w  d0,$46(a2)          ; BLTALWM: not found
        rts

library:
        lea     $dff000,a3
        jsr     -552(a6)
        move.w  d0,$48(a3)          ; BLTCPTH
        rts

indirect:
        lea     $dff000,a3
        move.w  $dff00a,d2          ; JOY0DAT, absolute
        jsr     (a0)
        move.w  d0,$4a(a3)          ; BLTCPTL: not found
        rts

frame:  link    a6,#0
        addq.w  #1,d0
        unlk    a6
        rts

linked: lea     $dff000,a6
        bsr.s   frame
        move.w  d0,$4c(a6)          ; BLTBPTH
        rts

stub:   bra.w   pure

stubbed:
        lea     $dff000,a4
        bsr.s   stub
        move.w  d0,$4e(a4)          ; BLTBPTL
        rts

throw:  bra.w   wipe

thrown: lea     $dff000,a2
        move.w  $dff00c,d2          ; JOY1DAT, absolute
        bsr.s   throw
        move.w  d0,$50(a2)          ; BLTAPTH: not found (a2 is the base no more)
        rts

look:   cmpa.l  d1,a2
        rts

compared:
        lea     $dff000,a2
        bsr.s   look
        move.w  d0,$52(a2)          ; BLTAPTL: the call only reads a2
        rts

step:   move.w  (a3)+,d0
        rts

stepped:
        lea     $dff000,a3
        move.w  $dff00e,d2          ; CLXDAT, absolute
        bsr.s   step
        move.w  d0,$54(a3)          ; BLTDPTH: not found (a3 moved)
        rts
