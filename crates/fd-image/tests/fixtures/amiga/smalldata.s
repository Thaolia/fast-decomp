; Library bases that `libcall.s` does not reach, as small-data compilers (SAS/C, gcc -fbaserel)
; and register-passing code emit them. The start-up code points a4 at the middle of the data
; (`_LinkerDB`) and every global is then `d(a4)`; nothing else in the program writes a4.
;
;   void start(void)   { DOSBase = OpenLibrary("dos.library", 36); sdwork(); fromret(); fromopen(); }
;   void sdwork(void)  { Open("data", 1005) through DOSBase(a4); inner(); ambig(); wide(); }
;   void inner(void)   { Close(file) through the a6 its only caller loaded }
;   void ambig(void)   { function -30 through an a6 its callers load differently }
;   void wide(void)    { Close through movea.l (d32,a4),a6 }
;   void fromret(void) { a6 = getdos(); Read through it }       /* getdos returns DOSBase */
;   void fromopen(void){ a6 = openit(); Close through it }      /* openit returns OpenLibrary(...) */
;   void gfx(void)     { ambig() with a6 = GfxBase }

        section code,code

        xdef    _start
_start: lea     _LinkerDB,a4
        movea.l 4.w,a6
        lea     dosname(pc),a1
        moveq   #36,d0
        jsr     -552(a6)
        move.l  d0,_DOSBase-_LinkerDB(a4)
        lea     gfxname(pc),a1
        moveq   #0,d0
        jsr     -552(a6)
        move.l  d0,_GfxBase-_LinkerDB(a4)
        bsr     _sdwork
        bsr     _fromret
        bsr     _fromopen
        bsr     _gfx
        rts

        xdef    _sdwork
_sdwork:
        move.l  a6,-(sp)
        move.l  _DOSBase-_LinkerDB(a4),a6
        move.l  #fname,d1
        move.l  #1005,d2
        jsr     -30(a6)
        move.l  d0,d1
        bsr     _inner
        bsr     _ambig
        bsr     _wide
        movea.l (sp)+,a6
        rts

        xdef    _inner
_inner: move.l  d1,d2
        jsr     -36(a6)
        rts

        xdef    _ambig
_ambig: jsr     -30(a6)
        rts

        xdef    _wide
_wide:  move.l  a6,-(sp)
        movea.l (_DOSBase-_LinkerDB.l,a4),a6
        moveq   #0,d1
        jsr     -36(a6)
        movea.l (sp)+,a6
        rts

        xdef    _getdos
_getdos:
        move.l  _DOSBase-_LinkerDB(a4),d0
        rts

        xdef    _fromret
_fromret:
        move.l  a6,-(sp)
        bsr     _getdos
        move.l  d0,a6
        moveq   #1,d1
        move.l  #buffer,d2
        moveq   #8,d3
        jsr     -42(a6)
        movea.l (sp)+,a6
        rts

        xdef    _openit
_openit:
        move.l  a6,-(sp)
        movea.l 4.w,a6
        lea     dosname(pc),a1
        moveq   #0,d0
        jsr     -552(a6)
        movea.l (sp)+,a6
        rts

        xdef    _fromopen
_fromopen:
        move.l  a6,-(sp)
        bsr     _openit
        move.l  d0,a6
        moveq   #2,d1
        jsr     -36(a6)
        movea.l (sp)+,a6
        rts

        xdef    _gfx
_gfx:   move.l  a6,-(sp)
        move.l  _GfxBase-_LinkerDB(a4),a6
        bsr     _ambig
        movea.l (sp)+,a6
        rts

dosname:
        dc.b    "dos.library",0
gfxname:
        dc.b    "graphics.library",0
fname:  dc.b    "data",0
        even

        section globals,bss
_GfxBase:
        ds.l    1
_DOSBase:
        ds.l    1
_LinkerDB:
        ds.b    0
buffer: ds.b    64
