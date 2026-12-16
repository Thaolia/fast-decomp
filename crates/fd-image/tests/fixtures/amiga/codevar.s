; A variable kept in the code hunk, which AmigaOS does not protect: `_main` stores to it and `_get`
; reads it. What the file holds (zero) is not what the load returns.

        section code,code

        xdef    _main
_main:  moveq   #7,d0
        move.w  d0,_var
        bsr     _get
        rts

        xdef    _get
_get:   move.w  _var,d0
        ext.l   d0
        rts

_var:   dc.w    0
