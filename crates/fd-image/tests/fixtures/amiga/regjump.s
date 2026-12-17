; A jump through an address register that is no table: `_call` loads a routine from a structure
; its argument points to, restores its registers and jumps to it, leaving the stack as it found it:
; a tail call through the register. `_leave` jumps to an address it pops, a return that leaves
; the frame its caller made.

        section code,code

        xdef    _call
_call:  movem.l d2/a2,-(a7)
        movea.l 12(a7),a0
        movea.l (a0),a1
        movem.l (a7)+,d2/a2
        jmp     (a1)

        xdef    _leave
_leave: move.l  (a7)+,a1
        addq.l  #1,d0
        jmp     (a1)
