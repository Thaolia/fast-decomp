; A function that returns two registers, as libgcc's 64-bit routines do (`long long` in d0:d1),
; and its caller, which reads both.
;
;   struct pair { long hi, lo; } split(long v);        /* d0 = v >> 16, d1 = v & 0xffff */
;   long join(long v)  { struct pair p = split(v); return p.hi + p.lo; }

        section code,code

        xdef    _split
_split: move.l  4(sp),d0
        move.l  d0,d1
        and.l   #$ffff,d1
        swap    d0
        and.l   #$ffff,d0
        rts

        xdef    _join
_join:  move.l  4(sp),-(sp)
        jsr     _split
        addq.l  #4,sp
        add.l   d1,d0
        rts
