; The layout GCC's Amiga back end gives a function that ends in a call that does not return
; (`exit`): a `nop` and a zero word fill up to the next function, which has no symbol and is
; only called. Discovery must end the first function at the filler, not read `0000 48e7` as
; `ori.b #$e7,d0` and run on into the second. (libnix keeps such functions in a table of
; function pointers in the data, as here: the pointer is the only way to them.)
;
;   static void usage(void) { exit(1); }
;   static long seven(void) { return 7; }
;   long start(long (*f)(void) = seven) { if (f() == 0) usage(); }

        section code,code

        xdef    _start
_start:
        lea     _seven(pc),a0
        jsr     (a0)
        tst.l   d0
        beq.s   .out
        bsr.s   _usage
.out:   rts

_usage:
        pea     1.w
        jsr     _exit
        nop
        dc.w    0
_seven:
        movem.l d2-d3/a2,-(sp)
        moveq   #7,d0
        movem.l (sp)+,d2-d3/a2
        rts

        xdef    _exit
_exit:  addq.l  #4,sp
        rts
