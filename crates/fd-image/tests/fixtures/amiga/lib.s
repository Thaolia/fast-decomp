; A disk library with two resident tags, for the RomTag scanner on a relocated Hunk file:
; an auto-init library with a word-relative function table, and a plain tag whose rt_Init is
; code. The library is never run; only its layout matters.

RTF_AUTOINIT    equ     $80
NT_LIBRARY      equ     9
NT_RESOURCE     equ     8

        section code,code
        moveq   #-1,d0              ; run as a program: fail
        rts

tag:    dc.w    $4afc
        dc.l    tag
        dc.l    tag_end
        dc.b    RTF_AUTOINIT,40,NT_LIBRARY,0
        dc.l    name
        dc.l    idstring
        dc.l    inittab
tag_end:

inittab:
        dc.l    64                  ; size of the library base
        dc.l    functions
        dc.l    0                   ; no data table
        dc.l    lib_init

functions:
        dc.w    -1
        dc.w    lib_open-functions
        dc.w    lib_close-functions
        dc.w    lib_expunge-functions
        dc.w    lib_null-functions
        dc.w    lib_add-functions
        dc.w    -1

lib_init:
        move.l  d0,a0
        rts
lib_open:
        move.l  a6,d0
        rts
lib_close:
lib_expunge:
lib_null:
        moveq   #0,d0
        rts
lib_add:
        add.l   d1,d0
        rts

res:    dc.w    $4afc
        dc.l    res
        dc.l    res_end
        dc.b    0,40,NT_RESOURCE,-10
        dc.l    resname
        dc.l    0
        dc.l    res_init
res_end:

res_init:
        moveq   #0,d0
        rts

name:     dc.b  "sample.library",0
idstring: dc.b  "sample 40.1 (15.12.2026)",13,10,0
resname:  dc.b  "sample.resource",0
        even
