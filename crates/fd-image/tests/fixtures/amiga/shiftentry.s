; Six functions whose first instruction has a long operand (an immediate, an absolute address), each
; behind data that the scan of the gaps reads as code: a line A or a line F word, or an instruction
; whose index extension word only the 68020 gives a meaning to (bit 8 or a scale set: the 68000 reads
; the brief format and ignores them, so for it the data is a valid instruction, and for a candidate
; data all the same). Written for tests (the CPU models, M68K.md "The 68000 model"). Linked stripped:
; the entry is an `rts`, and the six are called by `callers`, which nothing calls, so that the scan of
; the gaps finds all seven in the same round.
;
; The scan of the 68000 and the 68010 moved on by one byte, to an odd address, from a probe that found
; nothing to decode; the data read out of step ran on into the first instruction of the function
; behind it, and the run that was rejected ended inside that instruction: the scan accepted a
; candidate four bytes into the long operand. `callers` calls the real entry, but that entry's first
; instruction straddled the candidate, and the function was not found.

        section code,code

_start:
        rts

        dc.w    $fb16
_first:
        movea.l #$0f312d,a1
        move.w  2(a2),d0
        move.w  2(a2),d0
        move.w  d0,d2
        move.w  2(a2),d0
        rts

        dc.w    $4876,$2619
_second:
        movea.l #$02b0c4,a1
        lea     12(a2),a3
        moveq   #5,d4
        tst.l   d3
        move.w  2(a2),d0
        rts

        dc.w    $ad23
_third:
        lea     $03b30a.l,a0
        sub.w   d2,d0
        add.l   d4,d3
        and.w   #$ff,d1
        add.l   d4,d3
        move.l  (sp)+,d3
        rts

        dc.w    $4870,$c229
_fourth:
        lea     $0c7cf2.l,a0
        ext.w   d5
        sub.w   d2,d0
        move.l  8(a2),d3
        addq.l  #1,d3
        move.b  (a3)+,d5
        rts

        dc.w    $a492
_fifth:
        move.l  #$0234c2,d0
        move.l  8(a2),d3
        or.l    d1,d3
        add.w   d1,d2
        move.w  4(a2),d1
        and.w   #$ff,d1
        rts

        dc.w    $41f6,$b6f0
_sixth:
        move.l  #$0abad7,d0
        moveq   #5,d4
        addq.l  #1,d3
        move.w  d0,d2
        move.l  d3,-(sp)
        and.w   #$ff,d1
        move.w  2(a2),d0
        add.w   d1,d2
        rts

callers:
        bsr     _first
        bsr     _second
        bsr     _third
        bsr     _fourth
        bsr     _fifth
        bsr     _sixth
        rts
