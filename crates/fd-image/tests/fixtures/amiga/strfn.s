; Error messages kept in the code hunk, after the calls that raise them. `_error` never returns,
; but only a jump through a pointer ends it, which discovery cannot prove: the call is followed
; by the message, and the message by the next function. The bytes of the messages decode as
; instructions (`bsr`, `bcs`, `bls` and `moveq` of letters) that run across the start of the
; function that follows and call into the middle of its instructions. No message is a function,
; no function starts at an odd address, and every function is whole.

        section code,code

        xdef    _main
_main:  move.l  #1,-(sp)
        jsr     _check
        move.l  #2,(sp)
        jsr     _again
        addq.l  #4,sp
        rts

        xdef    _error
_error: move.l  _handler,a0
        jmp     (a0)

        xdef    _check
_check: link    a5,#0
        movem.l d2-d3/a2,-(a7)
        move.l  8(a5),d2
        beq.s   .bad
        movem.l (a7)+,d2-d3/a2
        unlk    a5
        rts
.bad:   pea     msg1(pc)
        jsr     _error
msg1:   dc.b    "attempt to compare %s with %s",0
        even

        xdef    _again
_again: link    a5,#0
        movem.l d2-d3/a2,-(a7)
        move.l  8(a5),d2
        move.l  12(a5),-(a7)
        move.l  d2,-(a7)
        lea     _check,a2
        jsr     (a2)
        tst.l   d0
        bne.s   .bad
        movem.l (a7)+,d2-d3/a2
        unlk    a5
        rts
.bad:   pea     msg2(pc)
        jsr     _error
msg2:   dc.b    "number has no integer representation",0
        even

        xdef    _tail
_tail:  link    a5,#0
        move.l  8(a5),d0
        unlk    a5
        rts

        section data,data
_handler: dc.l _main
