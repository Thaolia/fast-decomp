; A small program whose entry has no loop, and whose loops each end their turn with a library call.
; Six of them wait: for the end of a frame, for the end of the beam's trip (graphics.library), for
; the beam's position, for a signal, for a message (exec.library, through a jump), for a number of
; ticks (dos.library). The last calls a function that is named like a wait but belongs to another
; library. Written for tests; the values are arbitrary. Linked with its symbols.
;
;   start    the entry: seven calls and no loop
;   <loop>   a loop that calls <step>, then <wait>
;   <step>   the first call of the loop
;   <wait>   calls (or jumps to) the library function

        section code,code

LOOP    macro                   ; \1 the loop, \2 its first call, \3 what it calls second
        xdef    \1
        xdef    \2
        xdef    \3
\1:     jsr     \2
        jsr     \3
        tst.w   quit
        beq.s   \1
        rts
\2:     addq.w  #1,quit
        rts
        endm

GFX     macro                   ; \1 the function, \2 the vector
        xdef    \1
\1:     move.l  a6,-(sp)
        move.l  _GfxBase,a6
        jsr     \2(a6)
        movea.l (sp)+,a6
        rts
        endm

        xdef    _start
_start: jsr     _run
        jsr     _blit
        jsr     _beam
        jsr     _sleep
        jsr     _pump
        jsr     _nap
        jsr     _other
        jsr     _finish
        rts

        LOOP    _run,_tick,_sync
        GFX     _sync,-270
        LOOP    _blit,_bstep,_bovp
        GFX     _bovp,-402
        LOOP    _beam,_bmark,_sample
        GFX     _sample,-384

        LOOP    _sleep,_snore,_doze
_doze:  move.l  a6,-(sp)
        movea.l 4.w,a6
        jsr     -318(a6)
        movea.l (sp)+,a6
        rts

        LOOP    _pump,_poll,_idle
_idle:  movea.l 4.w,a6
        jmp     -384(a6)

        LOOP    _nap,_nod,_rest
_rest:  move.l  a6,-(sp)
        move.l  _DOSBase,a6
        jsr     -198(a6)
        movea.l (sp)+,a6
        rts

        LOOP    _other,_step,_load
_load:  move.l  a6,-(sp)
        move.l  _DOSBase,a6
        jsr     -30(a6)
        movea.l (sp)+,a6
        rts

        xdef    _finish
_finish: moveq  #1,d0
        rts

        section data,data
quit:   dc.w    0

        section globals,bss
        xdef    _GfxBase
_GfxBase:
        ds.l    1
        xdef    _DOSBase
_DOSBase:
        ds.l    1
