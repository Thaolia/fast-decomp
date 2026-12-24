; A small program whose entry has no loop, and whose main loop waits on a bit of an interface
; adapter (not on the raster position): no register that waits names it, an address given for
; the wait does. Written for tests; the values are arbitrary. Linked with its symbols.
;
;   start    the entry: two calls and no loop
;   run      a loop that calls tick, then sync
;   tick     the first call of run's loop
;   sync     tests a bit of an interface adapter until it is set; the branch is at 8 bytes
;   finish   arithmetic only
;   spin     tests another bit of the same adapter in a loop of its own that no loop calls

        section code,code

        xdef    _start
        xdef    _run
        xdef    _tick
        xdef    _sync
        xdef    _finish
        xdef    _spin

_start: jsr     _run
        jsr     _finish
        rts

_run:   jsr     _tick
        jsr     _sync
        tst.w   quit
        beq.s   _run
        rts

_tick:  addq.w  #1,quit
        rts

_sync:  btst    #0,$bfe001
        bne.s   _sync
        rts

_finish: moveq  #1,d0
        rts

_spin:  btst    #1,$bfe001
        bne.s   _spin
        rts

        section data,data
quit:   dc.w    0
