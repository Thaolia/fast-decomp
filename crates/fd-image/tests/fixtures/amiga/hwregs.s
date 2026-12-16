; Hardware registers: `_main` writes the custom chip's interrupt and DMA enables through a6 and reads
; a CIA-A register; the decompiled constants should say which register they are.

        section code,code

        xdef    _main
_main:  lea     $dff000,a6
        move.w  #$7fff,$9a(a6)
        move.w  #$8040,$96(a6)
        move.w  #$0f00,$180(a6)
        move.b  $bfe001,d0
        move.b  #$7f,$bfed01
        and.l   #$ff,d0
        rts
