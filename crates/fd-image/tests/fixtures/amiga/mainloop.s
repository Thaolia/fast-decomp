; A small program whose entry has no loop of its own, like the stop of a run that is far from
; the top of the program. The loop that works for each frame is found by what it waits for:
; the raster position. Written for tests; the values are arbitrary. Linked with its symbols.
;
;   start    the entry: no loop
;   setup    waits for a frame once, then a counted loop that calls clear: the loop waits for nothing
;   clear    called by setup's loop
;   game     a loop that calls level once per level
;   level    a loop that calls tick, then waits for a frame
;   tick     the first call of level's loop
;   vwait    reads the raster position until it reaches a line
;   pump     a loop that calls pulse and reads the interrupt requests itself
;   beam     a loop that calls ping, then pulse, and reads the vertical position itself
;   pulse, ping   arithmetic only
;   finish   arithmetic only

        section code,code

        xdef    _start
        xdef    _setup
        xdef    _clear
        xdef    _game
        xdef    _level
        xdef    _tick
        xdef    _vwait
        xdef    _pump
        xdef    _beam
        xdef    _pulse
        xdef    _ping
        xdef    _finish

_start: jsr     _setup
        jsr     _game
        jsr     _pump
        jsr     _beam
        jsr     _finish
        rts

_setup: jsr     _vwait
        moveq   #3,d2
.again: jsr     _clear
        dbra    d2,.again
        rts

_clear: moveq   #0,d1
        rts

_game:  jsr     _level
        tst.w   quit
        beq.s   _game
        rts

_level: jsr     _tick
        jsr     _vwait
        tst.w   quit
        beq.s   _level
        rts

_tick:  addq.w  #1,count
        cmp.w   #9,count
        bne.s   .out
        move.w  #1,quit
.out:   rts

_vwait: move.w  $dff006,d0
        and.w   #$ff00,d0
        cmp.w   #$2c00,d0
        bne.s   _vwait
        rts

_pump:  jsr     _pulse
        move.w  $dff01e,d0
        btst    #5,d0
        beq.s   _pump
        rts

_beam:  jsr     _ping
        jsr     _pulse
        move.w  $dff004,d0
        tst.w   d0
        bpl.s   _beam
        rts

_pulse: addq.w  #2,d3
        rts

_ping:  addq.w  #4,d4
        rts

_finish: moveq  #1,d0
        rts

        section data,data
quit:   dc.w    0
count:  dc.w    0
