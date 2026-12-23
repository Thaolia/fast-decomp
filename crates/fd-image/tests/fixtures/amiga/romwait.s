; The code of a synthetic firmware image, for tests: the entry has no loop, and a function
; below it loops on a call and waits for the raster position. The test pads it to the size of a
; ROM at its address. Written for tests; the values are arbitrary.
;
;   start   the entry: one call
;   game    a loop that calls tick, then wait
;   tick    arithmetic only
;   wait    reads the raster position

        org     $f80010

start:  jsr     game
        rts

game:   jsr     tick
        jsr     wait
        bra.s   game

tick:   addq.w  #1,d0
        rts

wait:   move.w  $dff006,d1
        rts
