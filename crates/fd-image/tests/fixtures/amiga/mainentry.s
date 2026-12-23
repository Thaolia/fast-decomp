; A small program whose entry has a loop that calls a function, and another function that
; loops on a call and waits for the raster position, called before the loop of the entry. The
; loop of the entry is the program's: the other is not looked for. Written for tests; the values
; are arbitrary. Linked with its symbols.
;
;   start    the entry: calls prep, then loops on a call of frame
;   prep     calls aux, outside the loop
;   frame    the first call of the loop of the entry: calls tick
;   tick     arithmetic only
;   aux      a loop that calls beat and reads the raster position
;   beat     arithmetic only

        section code,code

        xdef    _start
        xdef    _prep
        xdef    _frame
        xdef    _tick
        xdef    _aux
        xdef    _beat

_start: jsr     _prep
.loop:  jsr     _frame
        bra.s   .loop

_prep:  jsr     _aux
        rts

_frame: jsr     _tick
        rts

_tick:  addq.w  #1,d2
        rts

_aux:   jsr     _beat
        move.w  $dff006,d0
        bne.s   _aux
        rts

_beat:  addq.w  #3,d3
        rts
