; Functions behind a word of zero padding, in a program written for a 68000 (the CPU model, M68K.md
; "The 68000 model"). Each starts with a wait on a custom register, `cmpi.b #n,$dffXXX.l`: the
; low half of that address, `$fXXX`, is a line F word. The padding word ahead of it reads as
; `ori.b #imm,d0` with the opcode of the function (a line F word is never a valid instruction), and the
; instruction after it is the line F word: the probe of the scan of the gaps that starts on the
; padding stops there. Written for tests. Linked stripped, so that the functions nothing calls are
; found by the scan of the gaps.
;
;   void first(void)    { for (;;) { if (d0) ...; } }          ends with a `bra.w`, then the padding
;   void wait_a(void)   { while (beam < 0x27) ; while (beam < 0x29) ; ... }    called by nothing
;   long second(long x) { return x + 5; }                      ends with an `rts`, then the padding
;   void wait_b(void)   { ... }                                called by nothing

        section code,code

_start:
        rts

_first:
        tst.w   d0
        bne.w   .more
        moveq   #2,d0
.more:  bra.w   _first
        dc.w    0
_wait_a:
        cmpi.b  #$27,$dff00e.l
        bcs.b   .go
.l:     cmpi.b  #$29,$dff00e.l
        bcs.b   .l
.go:    move.l  #$0006a400,d0
        move.l  #$00070c18,d1
        move.l  #$0007e2d0,d2
        lea     $0003c3a8.l,a0
        move.w  d0,(a0)
        add.l   d1,d2
        rts

_second:
        move.l  4(sp),d0
        addq.l  #5,d0
        rts
        dc.w    0
_wait_b:
        cmpi.b  #$21,$dff01e.l
        bcs.b   .go
.l:     cmpi.b  #$23,$dff01e.l
        bcs.b   .l
.go:    move.l  #$00045000,d3
        move.l  #$0005d140,d4
        lea     $0003d7c0.l,a1
        move.l  d3,(a1)
        add.l   d4,d3
        rts
