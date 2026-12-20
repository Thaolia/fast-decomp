; Data kept in front of functions in a program written for a 68000 (the CPU model, M68K.md "The 68000
; model"): `lea (bd,a0,a2.w),a0` with an index extension word that has bit 8 set. The family refuses
; that word (its base displacement size is the reserved 0); the 68000 ignores bit 8 and reads the
; brief format, so for the model the data is one more valid instruction, and, right before a
; function, an instruction that swallows the start of the function: the scan of the gaps finds
; the function four bytes early, or, when the probe from the data is rejected, not at all (see
; `fourth`). No 68000 program has such a word (the assemblers write 0 there),
; so it is data. Written for tests. Linked stripped, so that the functions nothing calls are found
; by the scan of the gaps.
;
;   long first(long x)    { return x + 3; }
;   long second(long x)   { if (x == 0) return 1; return x * 3; }     called by the entry
;   long third(long x)    { return x - 7; }                           called by nothing
;   long fourth(long c)   { ... }                                     called by nothing
;   long fifth(long x)    { return x + 9; }                           called by nothing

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

_second:
        move.l  4(sp),d0
        beq.s   .zero
        move.l  d0,d1
        add.l   d1,d1
        add.l   d1,d0
        rts
.zero:  moveq   #1,d0
        rts

        dc.w    $41f0,$a14e
_third:
        move.l  4(sp),d0
        subq.l  #7,d0
        tst.l   d0
        rts

; A short head that returns, a branch over it to the rest: the shape of a function that starts with a
; test of its argument. In front of the data, an `ori.b #0,d0` (a zero long: what zero bytes decode to,
; suspicious for a candidate): the probe from `move.l d0,d1` is rejected, and the run it ends with is
; the one that crosses the data and the head, up to the `bne.s`: the scan goes on at the `rts` behind it
; (a function of one instruction) and the head is never probed.
        dc.w    $2200,$0000,$0000,$41f0,$a14e
_fourth:
        move.l  d0,d2
        moveq   #7,d1
        and.b   d1,d0
        move.b  d0,$12(a3)
        tst.b   d0
        bne.s   .go
        rts
.go:    move.w  $14(a3),d0
        beq.s   .out
        lea     .tab(pc),a0
        move.b  0(a0,d0.w),d0
        addq.l  #2,d0
        rts
.out:   moveq   #0,d0
        rts
.tab:   dc.b    9,8,7,6,5,4,3,2
        even

        dc.w    $41f0,$a14e
_fifth:
        move.l  4(sp),d0
        addq.l  #8,d0
        addq.l  #1,d0
        rts
