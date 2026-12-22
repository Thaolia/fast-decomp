; A small program whose functions touch different parts of the hardware, to group them by role
; (screen, joystick, disk drive, and the rest: the engine). Written for tests; the values are
; arbitrary. Linked with its symbols.
;
;   main     the entry: a loop that calls frame
;   frame    the first call of the loop: the engine, touching no register
;   draw     writes two display registers and calls plot
;   plot     a leaf that only draw calls (display helper)
;   stick    reads a joystick register
;   motor    writes a disk register and a disk control register
;   blend    two display registers and one disk register (display by a majority)
;   tie      one display register and one disk register (a tie)
;   step     arithmetic only
;   shared   a leaf that draw and motor both call
;   pointer  reads a pointer (mouse) counter
;   typing   reads the keyboard data register
;   voice    writes sound channel registers
;   comm     writes serial port registers
;   fill     writes blitter registers

        section code,code

        xdef    _main
        xdef    _frame
        xdef    _draw
        xdef    _plot
        xdef    _stick
        xdef    _motor
        xdef    _blend
        xdef    _tie
        xdef    _step
        xdef    _shared
        xdef    _pointer
        xdef    _typing
        xdef    _voice
        xdef    _comm
        xdef    _fill

_main:  moveq   #0,d2
.loop:  jsr     _frame
        addq.w  #1,d2
        cmp.w   #50,d2
        bne.s   .loop
        rts

_frame: jsr     _draw
        jsr     _stick
        jsr     _motor
        jsr     _blend
        jsr     _tie
        jsr     _step
        jsr     _pointer
        jsr     _typing
        jsr     _voice
        jsr     _comm
        jsr     _fill
        rts

_draw:  lea     $dff000,a6
        move.l  a0,$e0(a6)
        move.w  #$0abc,$180(a6)
        jsr     _plot
        jsr     _shared
        rts

_plot:  move.w  d0,d1
        add.w   d1,d1
        rts

_stick: move.w  $dff00c,d0
        rts

_motor: bclr    #7,$bfd100
        move.w  #$4000,$dff024
        jsr     _shared
        rts

_blend: move.l  a0,$dff0e0
        move.w  #$0123,$dff182
        move.w  #$4000,$dff024
        rts

_tie:   move.w  #$0123,$dff184
        move.w  #$4000,$dff024
        rts

_step:  move.l  4(sp),d0
        mulu.w  #7,d0
        add.l   #3,d0
        rts

_shared: moveq  #5,d0
        rts

_pointer: move.w $dff00a,d0
        rts

_typing: move.b $bfec01,d0
        rts

_voice: move.l  a0,$dff0a0
        move.w  #64,$dff0a8
        rts

_comm:  move.w  #372,$dff032
        move.w  d0,$dff030
        rts

_fill:  move.w  #$09f0,$dff040
        move.w  #$0042,$dff058
        rts
