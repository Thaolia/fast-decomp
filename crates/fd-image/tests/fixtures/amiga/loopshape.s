; Shapes of loops that wait, for the main-loop search. Written for tests; the values are
; arbitrary. Linked with its symbols.
;
;   start    the entry: three calls and no loop
;   frame    a loop with two jumps back to its top: the first one is right at the top, the calls
;            come after it; the loop calls tick, sync, then ping
;   tick     the first call of frame's loop
;   sync     tests a bit of an interface adapter until it is set; the branch is at 8 bytes
;   ping     a loop that calls pong, then gate
;   pong     a loop that calls ping, then sync: each of the two is called from the loop of the other
;            and both from the loop of frame
;   mix      a loop that calls tick, which does not wait; sync is called after the loop
;   twin     two loops one after the other: the first calls tick, the second calls sync
;   gate     a jump forward to a point before its loop, which calls sync; ping calls it

        section code,code

        xdef    _start
        xdef    _frame
        xdef    _tick
        xdef    _sync
        xdef    _ping
        xdef    _pong
        xdef    _mix
        xdef    _twin
        xdef    _gate

_start: jsr     _frame
        jsr     _mix
        jsr     _twin
        rts

_frame: tst.w   flag
        bne.s   _frame
        jsr     _tick
        jsr     _sync
        jsr     _ping
        tst.w   quit
        beq.s   _frame
        rts

_tick:  addq.w  #1,quit
        rts

_sync:  btst    #0,$bfe001
        bne.s   _sync
        rts

_ping:  jsr     _pong
        jsr     _gate
        tst.w   quit
        beq.s   _ping
        rts

_pong:  jsr     _ping
        jsr     _sync
        tst.w   quit
        beq.s   _pong
        rts

_mix:   jsr     _tick
        tst.w   quit
        bne.s   _mix
        jsr     _sync
        rts

_twin:  jsr     _tick
        tst.w   quit
        bne.s   _twin
_again: jsr     _sync
        tst.w   quit
        bne.s   _again
        rts

_gate:  tst.w   flag
        bne.s   _ahead
        addq.w  #1,quit
_ahead: addq.w  #1,flag
_hold:  jsr     _sync
        tst.w   quit
        beq.s   _hold
        rts

        section data,data
quit:   dc.w    0
flag:   dc.w    0
