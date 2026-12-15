; A computed goto, as gcc compiles `goto *labels[n]` (Lua's interpreter loop): a table of the
; labels' addresses in the data hunk, a jump through the loaded address. The labels are code of
; `_go` that only the jump reaches; `.l0` runs on into `.l1`, which the table names too.
;
;   long go(long n)   { static void *labels[] = { &&l0, &&l1, &&done }; goto *labels[n]; ... }

        section code,code

        xdef    _main
_main:  move.l  #1,-(sp)
        jsr     _go
        addq.l  #4,sp
        rts

_go:    move.l  4(sp),d0
        lsl.l   #2,d0
        lea     tbl,a0
        movea.l 0(a0,d0.l),a1
        jmp     (a1)
l0:    moveq   #10,d0
l1:    addq.l  #1,d0
done:  rts

        section data,data
tbl:    dc.l    l0,l1,done
