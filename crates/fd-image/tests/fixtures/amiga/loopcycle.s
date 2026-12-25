; Loops that wait and call each other, for the main-loop search. Written for tests; the values are
; arbitrary. Linked with its symbols.
;
;   start    the entry: two calls and no loop
;   alpha    a loop that calls beta, then leaf
;   beta     a loop that calls alpha, then sync: alpha and beta call each other from their loops
;   leaf     a loop that calls sync; alpha calls it, and nothing calls alpha's group back from it
;   solo     a loop that calls sync, called from the entry only
;   sync     tests a bit of an interface adapter until it is set; the branch is at 8 bytes

        section code,code

        xdef    _start
        xdef    _alpha
        xdef    _beta
        xdef    _leaf
        xdef    _solo
        xdef    _sync

_start: jsr     _alpha
        jsr     _solo
        rts

_alpha: jsr     _beta
        jsr     _leaf
        tst.w   quit
        beq.s   _alpha
        rts

_beta:  jsr     _alpha
        jsr     _sync
        tst.w   quit
        beq.s   _beta
        rts

_leaf:  jsr     _sync
        tst.w   quit
        beq.s   _leaf
        rts

_solo:  jsr     _sync
        tst.w   quit
        beq.s   _solo
        rts

_sync:  btst    #0,$bfe001
        bne.s   _sync
        rts

        section data,data
quit:   dc.w    0
