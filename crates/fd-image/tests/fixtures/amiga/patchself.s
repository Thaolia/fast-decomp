; Code that patches its own instructions, for the scan of absolute stores into the program's code.
; `_main` writes the immediate of `patch` by an absolute store, and the byte of the immediate of
; `patch2` through a register that holds the address; the write to `var` is a store to data, not
; to code.

        section code,code

        xdef    _main
_main:  move.w  d1,patch+2          ; an absolute store into the word of the next routine's immediate
        lea     patch2+3,a0
        move.b  d0,(a0)             ; the same through a register that holds the address
        move.w  d1,var              ; data, not code
        bsr.s   patch
        bsr.s   patch2
        rts

patch:  move.w  #0,d3               ; its immediate is patched
        rts

patch2: move.b  #1,d5               ; the low byte of its immediate is patched
        rts

        section data,data
var:    dc.w    0
