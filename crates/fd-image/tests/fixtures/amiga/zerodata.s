; Pointer tables behind a word of zero padding, in a program written for a 68000 (the CPU model, M68K.md
; "The 68000 model"). A pointer whose high word is `0001` to `0007` reads as `ori.b #imm,dN` (the low
; word is its immediate), so for a candidate of the scan of the gaps the zero word and the table are
; instructions that run straight on into the function behind them: the scan's retry two bytes behind the zero word
; found the function at the start of the table, four to twelve bytes early. Written for tests.
; Linked stripped, so that the functions nothing calls are found by the scan of the gaps.
;
;   long first(long x)    { return x + 6 << 2; }       behind one pointer
;   long second(long x)   { return x + 6 << 2; }       behind two pointers
;   long third(long x)    { return x + 6 << 2; }       behind three pointers

        section code,code

_start:
        rts

_head1:
        tst.w   d0
        beq.s   .x
        moveq   #2,d0
.x:     rts
        dc.w    0
        dc.l    $0001a27b
_first:
        move.l  4(sp),d0
        addq.l  #6,d0
        move.l  d0,d1
        lsl.l   #2,d1
        rts

_head2:
        tst.w   d0
        beq.s   .x
        moveq   #2,d0
.x:     rts
        dc.w    0
        dc.l    $0003c2f2,$00017fa8
_second:
        move.l  4(sp),d0
        addq.l  #6,d0
        move.l  d0,d1
        lsl.l   #2,d1
        rts

_head3:
        tst.w   d0
        beq.s   .x
        moveq   #2,d0
.x:     rts
        dc.w    0
        dc.l    $00021d2f,$00040bb5,$0005ceff
_third:
        move.l  4(sp),d0
        addq.l  #6,d0
        move.l  d0,d1
        lsl.l   #2,d1
        rts
