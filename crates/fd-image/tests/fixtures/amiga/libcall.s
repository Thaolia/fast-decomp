; Library calls through a base kept in a global, as the compilers for the Amiga emit them. `_main`
; opens dos.library through ExecBase (`movea.l 4.w,a6`) and stores the result in `_DOSBase`; `_work`
; reloads `a6` from it before each call and calls three functions whose arguments are in `d1`,
; `d2` and `d3`, none of them the first registers of the convention. `_pass` calls through an `a6`
; its caller supplies: nothing says which library that is.
;
;   void main(void)  { DOSBase = OpenLibrary("dos.library", 36); if (DOSBase) work(); }
;   long work(void) { f = Open("data", 1005); n = Read(f, buffer, 64); Close(f); return n; }
;   long pass(struct Library *base) { return Open("data", 1005) through base; }
;   long closeit(long f) { return Close(f); }              /* jmp -36(a6) */
;   long clash(void)     { return graphics function -30; } /* _GfxBase opened as intuition.library */

        section code,code

        xdef    _main
_main:  move.l  a6,-(sp)
        movea.l 4.w,a6
        lea     dosname(pc),a1
        moveq   #36,d0
        jsr     -552(a6)
        move.l  d0,_DOSBase
        beq.s   .out
        lea     intname(pc),a1
        moveq   #0,d0
        jsr     -552(a6)
        move.l  d0,_GfxBase
        bsr     _work
        move.l  d0,-(sp)
        bsr     _closeit
        addq.l  #4,sp
.out:   movea.l (sp)+,a6
        rts

        xdef    _work
_work:  movem.l d2-d4/a6,-(sp)
        move.l  _DOSBase,a6
        move.l  #fname,d1
        move.l  #1005,d2
        jsr     -30(a6)
        move.l  d0,d4
        move.l  _DOSBase,a6
        move.l  d4,d1
        move.l  #buffer,d2
        moveq   #64,d3
        jsr     -42(a6)
        move.l  d0,d3
        move.l  _DOSBase,a6
        move.l  d4,d1
        jsr     -36(a6)
        move.l  d3,d0
        movem.l (sp)+,d2-d4/a6
        rts

        xdef    _pass
_pass:  move.l  a6,-(sp)
        move.l  8(sp),a6
        move.l  #fname,d1
        move.l  #1005,d2
        jsr     -30(a6)
        movea.l (sp)+,a6
        rts

        xdef    _closeit
_closeit:
        move.l  4(sp),d1
        move.l  _DOSBase,a6
        jmp     -36(a6)

        xdef    _clash
_clash: move.l  a6,-(sp)
        move.l  _GfxBase,a6
        jsr     -30(a6)
        movea.l (sp)+,a6
        rts

dosname:
        dc.b    "dos.library",0
intname:
        dc.b    "intuition.library",0
fname:  dc.b    "data",0
        even

        section globals,bss
        xdef    _DOSBase
_DOSBase:
        ds.l    1
        xdef    _GfxBase
_GfxBase:
        ds.l    1
buffer: ds.b    64
