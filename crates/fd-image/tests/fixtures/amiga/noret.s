; A register computed for a tail call that never returns, and that the callee does not read.
;
;   void worker(void) { d4 |= 1 << (d0 & 31); /* d4 is callee-saved: nobody can see it */ stop(); }
;   void stop(void)   { RemTask(NULL); for (;;) ; }
;
; `worker` jumps to `stop`, which ends in an endless loop: no caller gets `d4` back, and `stop`
; reads only what it loads itself. The `bset` is a computation on `d0` whose only consumer is the
; `d4` slot of the jump, so the summary of `worker` does not read `d0` (and need not).

        section code,code

        xdef    _start
_start: moveq   #0,d0
        jsr     _worker
        jsr     _stop
        rts

        xdef    _worker
_worker:
        bset    d0,d4
        move.l  d1,d7
        jmp     _stop

        xdef    _stop
_stop:  movea.l 4.w,a6
        suba.l  a1,a1
        jsr     -$120(a6)
.loop:  bra.s   .loop
