; A small AmigaDOS executable for the Hunk loader tests: three hunks (code, data, chip bss),
; absolute references in both directions, and global and local symbols.

        section code,code
        xdef    start
start:
        lea     message,a0          ; code -> data (RELOC32)
        move.l  #buffer,d0          ; code -> bss
        jsr     helper              ; code -> code
        move.l  table,a1
        moveq   #0,d0
        rts

        xdef    helper
helper:
        move.l  d0,buffer+4
.local: rts

        section data,data
        xdef    table
table:  dc.l    start               ; data -> code
        dc.l    helper
        dc.l    message             ; data -> data
message:
        dc.b    "hello",0
        even

        section buffers,bss_c
buffer: ds.l    16
