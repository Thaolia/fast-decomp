; Accesses to the hardware registers, for the scan of who reads and who writes each one.
; `_main` writes through a6 (`lea $dff000,a6`), by an absolute long store that covers two registers
; and by a read of the beam position; `other` reads and modifies a CIA-A register, steps an address
; register through the colour registers (a postincrement of the source of a move must be stepped
; too), and stores to data, which is not hardware.

        section code,code

        xdef    _main
_main:  lea     $dff000,a6
        move.w  #$7fff,$9a(a6)      ; INTENA, written
        move.l  d0,$dff080          ; COP1LCH and COP1LCL, written
        move.w  $dff006,d0          ; VHPOSR, read
        bsr.s   other
        rts

other:  move.b  $bfe001,d0          ; CIAA_PRA, read
        bset    #1,$bfe001          ; CIAA_PRA, read and written
        lea     $dff180,a0
        lea     buf,a1
        move.w  (a0)+,(a1)+         ; COLOR00 read: a0 is now $dff182
        move.w  d3,(a0)             ; COLOR01, written
        move.w  d1,var              ; data, not hardware
        rts

        section data,data
var:    dc.w    0
buf:    dc.w    0
