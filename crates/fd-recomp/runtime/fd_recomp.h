/* The runtime of C emitted by fd-recomp: the machine state, the operations the IR defines that C
 * does not have, and the hooks the program that embeds the code must provide.
 *
 * Every IR value of 64 bits or fewer is a `uint64_t` holding the value zero-extended to its width,
 * as the reference interpreter (`fd_ir::eval_small`) keeps it; the emitted code masks after each
 * operation. A value of 65 to 128 bits is an `unsigned __int128` kept the same way (the bits above
 * its width are 0). Wider values and lane-wise operations are not translated. */
#ifndef FD_RECOMP_H
#define FD_RECOMP_H

#include <stdint.h>

#define FD_NORETURN __attribute__((noreturn))

__extension__ typedef unsigned __int128 fd_u128;
__extension__ typedef __int128 fd_i128;

/* The registers of the instruction set, by IR register number. `user` is the embedder's. */
typedef struct fd_state {
    uint64_t r[FD_NREGS];
    /* The address the last return went to: a call continues only when it is the one it pushed, any
     * other makes it return in turn, so that a return through a restored stack pointer (the exit of
     * a C runtime) unwinds the C calls the way it unwinds the machine stack. */
    uint64_t ra;
    void *user;
    /* The registers wider than 64 bits (up to 128: the m68k FPU's 80-bit fp0-fp7), by the same
     * register number as `r`: register `n` is `w[n]`, zero-extended to its width (a host keeps the
     * bits above it 0, the emitted code relies on it), and `r[n]` is not used for it. The slots of
     * the other registers are not used. It is the last field so that no offset above moves, and as
     * an `unsigned __int128` it is 16-byte aligned. */
    fd_u128 w[FD_NREGS];
} fd_state;

/* ---- hooks: the embedder defines them ----------------------------------------------------- */

/* Big- or little-endian load of `bytes` (1, 2, 4 or 8) at `addr`, as the instruction set does it;
 * the value is zero-extended. */
extern uint64_t fd_load(fd_state *s, uint64_t addr, unsigned bytes);
extern void fd_store(fd_state *s, uint64_t addr, unsigned bytes, uint64_t value);
/* An operation the recompiler does not translate (`what` says which). */
extern void fd_unknown(fd_state *s, uint64_t va, const char *what) FD_NORETURN;
/* The IR's `trap`/`trapif` (`kind` is its name), or an unreachable instruction. */
extern void fd_trap(fd_state *s, uint64_t va, const char *kind) FD_NORETURN;
/* A call or jump to an address no recompiled function starts at (`va` is 0: the dispatcher does
 * not know the caller). It may return: the hook then stands for the callee, as a host function
 * (a library routine) does, and must leave the machine as the callee's return would, the
 * return address popped. */
extern void fd_unresolved(fd_state *s, uint64_t va, uint64_t target);
/* A library call that `--fd-dir` names (an Amiga `jsr -n(a6)`): `library` is `dos.library`,
 * `name` the function (`Open`) and `lvo` the vector offset (30). It stands for the callee as
 * `fd_unresolved` does, and ends with `fd_host_return(s)`. Only files that have such a call
 * use it. */
extern void fd_lib_call(fd_state *s, const char *library, const char *name, uint32_t lvo);

/* A machine instruction the host performs (`kind` is one of FD_SYS_*, `operand` its value): `va` is
 * its address and `next` the address after it. The hook says where execution goes on by the
 * address it leaves in `s->ra`: `next` to continue after the instruction, any other address to
 * leave the function, as a return that does not go to the caller does. */
extern void fd_system(fd_state *s, uint64_t va, uint64_t next, unsigned kind, uint64_t operand);
/* A function the host stands for (the recompiler was told so): `addr` is where it starts. The same
 * contract as `fd_unresolved`: it ends with `fd_host_return(s)`. */
extern void fd_hook(fd_state *s, uint64_t addr);

/* The status register becomes the operand, or is combined with it (m68k: `move` to SR, `andi`,
 * `ori` and `eori` to SR). */
#define FD_SYS_STATUS_SET 0u
#define FD_SYS_STATUS_AND 1u
#define FD_SYS_STATUS_OR 2u
#define FD_SYS_STATUS_XOR 3u
/* The status register becomes the operand and the processor waits for an interrupt (`stop`). */
#define FD_SYS_STOP 4u
/* The reset line of the peripherals (`reset`). */
#define FD_SYS_RESET 5u
/* The exception whose vector number is the operand (`trap #n` is 32 + n). */
#define FD_SYS_EXCEPTION 6u
/* The return from an exception (`rte`): the host pops the frame and leaves the address in `s->ra`. */
#define FD_SYS_EXCEPTION_RETURN 7u

/* ---- points the host may define before this header ------------------------------------------
 * FD_ENTER(va): the first statement of the function that starts at `va`.
 * FD_TICK(va, cost): between two machine instructions, before the one at `va`, once for each run
 * of the instructions that start in the same block; `cost` is the sum of what the recompiler was
 * told they cost.
 * FD_RETURNED(va): control came back into the function at `va`, after a call (or an instruction
 * the host performed) that returned there: what ran meanwhile may have changed what the function
 * is the translation of.
 * All are statements inside a `void` function with the state in `s`, so a definition may return
 * from the function, as the check after a call does. */
#ifndef FD_ENTER
#define FD_ENTER(va)
#endif
#ifndef FD_RETURNED
#define FD_RETURNED(va)
#endif
#ifndef FD_TICK
#define FD_TICK(va, cost)
#endif

/* FD_TAIL(call): the function ends by going on in another function of the file (`call` is
 * `f_<hex>(s)`): a jump of the machine code, not a call. Where the compiler can be told to make
 * it one (clang, GCC 15 and later; for WebAssembly only when the target has tail calls,
 * `-mtail-call`), the C stack does not grow, however long a loop of the program runs through
 * two functions. Elsewhere it is a call followed by a return, and such a loop is as deep as it
 * is long. A host may define it before this header. */
#ifndef FD_TAIL
#if defined(__has_attribute)
#if __has_attribute(musttail) && (!defined(__wasm__) || defined(__wasm_tail_call__))
#define FD_TAIL(call) __attribute__((musttail)) return call
#endif
#endif
#endif
#ifndef FD_TAIL
#define FD_TAIL(call)                                                                              \
    do {                                                                                           \
        call;                                                                                      \
        return;                                                                                    \
    } while (0)
#endif

/* ---- generated: the function starting at `addr`, run to its return --------------------------- */
void fd_dispatch(fd_state *s, uint64_t addr);

/* ---- operations --------------------------------------------------------------------------- */

/* For a hook that stands for a callee (`fd_unresolved`): return from it as the instruction set
 * does, popping the return address. */
static inline void fd_host_return(fd_state *s);

#define FD_MASK(w) ((w) >= 64 ? ~(uint64_t)0 : (((uint64_t)1 << (w)) - 1))

static inline int64_t fd_sx(uint64_t a, unsigned w) { return (int64_t)(a << (64 - w)) >> (64 - w); }

static inline uint64_t fd_shl(uint64_t a, uint64_t b, unsigned w) { return b >= w ? 0 : (a << b) & FD_MASK(w); }
static inline uint64_t fd_lshr(uint64_t a, uint64_t b, unsigned w) { return b >= w ? 0 : a >> b; }
static inline uint64_t fd_ashr(uint64_t a, uint64_t b, unsigned w) {
    return (uint64_t)(fd_sx(a, w) >> (b < w - 1 ? b : w - 1)) & FD_MASK(w);
}
static inline uint64_t fd_rol(uint64_t a, uint64_t b, unsigned w) {
    unsigned n = (unsigned)(b % w);
    return n == 0 ? a : ((a << n) | (a >> (w - n))) & FD_MASK(w);
}
static inline uint64_t fd_ror(uint64_t a, uint64_t b, unsigned w) {
    unsigned n = (unsigned)(b % w);
    return n == 0 ? a : ((a << (w - n)) | (a >> n)) & FD_MASK(w);
}
static inline uint64_t fd_clz(uint64_t a, unsigned w) { return a == 0 ? w : (unsigned)__builtin_clzll(a) - (64 - w); }
static inline uint64_t fd_ctz(uint64_t a, unsigned w) {
    unsigned n = a == 0 ? 64 : (unsigned)__builtin_ctzll(a);
    return n < w ? n : w;
}
/* The 128-bit product of two 64-bit values, from 32-bit limbs: a multiplication of two
 * `unsigned __int128` is a call of the compiler's runtime (`__multi3`) where there is no wide
 * multiply (WebAssembly), which a freestanding link may not have. The same goes for a 128-bit
 * shift by a variable count (`__ashlti3` ...): the wide helpers below work on two halves. */
static inline void fd_umul64(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo) {
    uint64_t a0 = a & 0xffffffffu, a1 = a >> 32, b0 = b & 0xffffffffu, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
    *lo = (mid << 32) | (p00 & 0xffffffffu);
    *hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}
static inline uint64_t fd_mulhiu(uint64_t a, uint64_t b, unsigned w) {
    uint64_t hi, lo;
    fd_umul64(a, b, &hi, &lo);
    return w == 64 ? hi : ((hi << (64 - w)) | (lo >> w)) & FD_MASK(w);
}
static inline uint64_t fd_mulhis(uint64_t a, uint64_t b, unsigned w) {
    int64_t x = fd_sx(a, w), y = fd_sx(b, w);
    uint64_t hi, lo;
    fd_umul64((uint64_t)x, (uint64_t)y, &hi, &lo);
    hi -= (x < 0 ? (uint64_t)y : 0) + (y < 0 ? (uint64_t)x : 0);
    return w == 64 ? hi : ((hi << (64 - w)) | (lo >> w)) & FD_MASK(w);
}
/* Carry out of `a + b + c` at width `w`, borrow of `a - b - c`, and the signed overflows. */
static inline uint64_t fd_addcarry(uint64_t a, uint64_t b, uint64_t c, unsigned w) {
    uint64_t m = FD_MASK(w), p = (a + b) & m, t = (p + (c & 1)) & m;
    return (p < a) | (t < p);
}
static inline uint64_t fd_subborrow(uint64_t a, uint64_t b, uint64_t c) { return a < b || (a == b && (c & 1)); }
static inline uint64_t fd_addoverflow(uint64_t a, uint64_t b, uint64_t c, unsigned w) {
    uint64_t r = a + b + (c & 1);
    return (~(a ^ b) & (a ^ r)) >> (w - 1) & 1;
}
static inline uint64_t fd_suboverflow(uint64_t a, uint64_t b, uint64_t c, unsigned w) {
    uint64_t r = a - b - (c & 1);
    return ((a ^ b) & (a ^ r)) >> (w - 1) & 1;
}

/* ---- values of 65 to 128 bits ----------------------------------------------------------------
 * `fd_u128`, zero-extended to the width `w` of the IR type (65 to 128). The operations that move
 * bits by a count that is not a constant are written on the two 64-bit halves. */
#define FD_W(hi, lo) (((fd_u128)(uint64_t)(hi) << 64) | (uint64_t)(lo))
static inline uint64_t fd_hi(fd_u128 a) { return (uint64_t)(a >> 64); }
static inline fd_u128 fd_pack(uint64_t hi, uint64_t lo) { return ((fd_u128)hi << 64) | lo; }
static inline fd_u128 fd_wmask(unsigned w) {
    return fd_pack(w >= 128 ? ~(uint64_t)0 : ((uint64_t)1 << (w - 64)) - 1, ~(uint64_t)0);
}
/* Shifts of a 128-bit value by 0 to 127. */
static inline fd_u128 fd_shl128(fd_u128 a, unsigned n) {
    uint64_t lo = (uint64_t)a, hi = fd_hi(a);
    if (n == 0) return a;
    if (n >= 64) return fd_pack(lo << (n - 64), 0);
    return fd_pack((hi << n) | (lo >> (64 - n)), lo << n);
}
static inline fd_u128 fd_shr128(fd_u128 a, unsigned n) {
    uint64_t lo = (uint64_t)a, hi = fd_hi(a);
    if (n == 0) return a;
    if (n >= 64) return fd_pack(0, hi >> (n - 64));
    return fd_pack(hi >> n, (lo >> n) | (hi << (64 - n)));
}
static inline fd_u128 fd_sar128(fd_u128 a, unsigned n) {
    uint64_t lo = (uint64_t)a;
    int64_t hi = (int64_t)fd_hi(a);
    if (n == 0) return a;
    if (n >= 64) return fd_pack((uint64_t)(hi >> 63), (uint64_t)(hi >> (n - 64)));
    return fd_pack((uint64_t)(hi >> n), (lo >> n) | ((uint64_t)hi << (64 - n)));
}
/* The low `w` bits sign-extended to 128 bits. */
static inline fd_u128 fd_sx_w(fd_u128 a, unsigned w) {
    return (w >= 128 || !((fd_hi(a) >> (w - 65)) & 1)) ? a : a | ~fd_wmask(w);
}
/* A shift or rotate count of 65 to 128 bits: saturated to 64 bits (every count past the width is
 * the same shift), and taken modulo the width. */
static inline uint64_t fd_cnt(fd_u128 n) { return fd_hi(n) ? ~(uint64_t)0 : (uint64_t)n; }
static inline uint64_t fd_cntmod(fd_u128 n, unsigned w) {
    uint64_t two64 = ((~(uint64_t)0 % w) + 1) % w;
    return ((fd_hi(n) % w) * two64 + (uint64_t)n % w) % w;
}
static inline fd_u128 fd_shl_w(fd_u128 a, uint64_t n, unsigned w) {
    return n >= w ? 0 : fd_shl128(a, (unsigned)n) & fd_wmask(w);
}
static inline fd_u128 fd_lshr_w(fd_u128 a, uint64_t n, unsigned w) { return n >= w ? 0 : fd_shr128(a, (unsigned)n); }
static inline fd_u128 fd_ashr_w(fd_u128 a, uint64_t n, unsigned w) {
    return fd_sar128(fd_sx_w(a, w), (unsigned)(n < w - 1 ? n : w - 1)) & fd_wmask(w);
}
static inline fd_u128 fd_rol_w(fd_u128 a, uint64_t n, unsigned w) {
    unsigned k = (unsigned)(n % w);
    return k == 0 ? a : (fd_shl128(a, k) | fd_shr128(a, w - k)) & fd_wmask(w);
}
static inline fd_u128 fd_ror_w(fd_u128 a, uint64_t n, unsigned w) {
    unsigned k = (unsigned)(n % w);
    return k == 0 ? a : (fd_shr128(a, k) | fd_shl128(a, w - k)) & fd_wmask(w);
}
/* The product modulo 2^w, and bits w to 2w-1 of the 2w-bit product (unsigned and signed). */
static inline fd_u128 fd_mul_w(fd_u128 a, fd_u128 b, unsigned w) {
    uint64_t hi, lo;
    fd_umul64((uint64_t)a, (uint64_t)b, &hi, &lo);
    hi += (uint64_t)a * fd_hi(b) + fd_hi(a) * (uint64_t)b;
    return fd_pack(hi, lo) & fd_wmask(w);
}
static inline void fd_umul128(fd_u128 a, fd_u128 b, fd_u128 *hi, fd_u128 *lo) {
    uint64_t h0, l0, h1, l1, h2, l2, h3, l3;
    fd_umul64((uint64_t)a, (uint64_t)b, &h0, &l0);
    fd_umul64((uint64_t)a, fd_hi(b), &h1, &l1);
    fd_umul64(fd_hi(a), (uint64_t)b, &h2, &l2);
    fd_umul64(fd_hi(a), fd_hi(b), &h3, &l3);
    fd_u128 mid = (fd_u128)h0 + l1 + l2;
    fd_u128 top = (fd_u128)h1 + h2 + l3 + (uint64_t)(mid >> 64);
    *lo = fd_pack((uint64_t)mid, l0);
    *hi = fd_pack(h3 + (uint64_t)(top >> 64), (uint64_t)top);
}
static inline fd_u128 fd_mulhi_part(fd_u128 hi, fd_u128 lo, unsigned w) {
    return w == 128 ? hi : (fd_shl128(hi, 128 - w) | fd_shr128(lo, w)) & fd_wmask(w);
}
static inline fd_u128 fd_mulhiu_w(fd_u128 a, fd_u128 b, unsigned w) {
    fd_u128 hi, lo;
    fd_umul128(a, b, &hi, &lo);
    return fd_mulhi_part(hi, lo, w);
}
static inline fd_u128 fd_mulhis_w(fd_u128 a, fd_u128 b, unsigned w) {
    fd_u128 x = fd_sx_w(a, w), y = fd_sx_w(b, w), hi, lo;
    fd_umul128(x, y, &hi, &lo);
    if (fd_hi(x) >> 63) hi -= y;
    if (fd_hi(y) >> 63) hi -= x;
    return fd_mulhi_part(hi, lo, w);
}
static inline uint64_t fd_clz_w(fd_u128 a, unsigned w) {
    uint64_t hi = fd_hi(a), lo = (uint64_t)a;
    if (a == 0) return w;
    return (hi ? (unsigned)__builtin_clzll(hi) : 64 + (unsigned)__builtin_clzll(lo)) - (128 - w);
}
static inline uint64_t fd_ctz_w(fd_u128 a, unsigned w) {
    uint64_t hi = fd_hi(a), lo = (uint64_t)a;
    if (a == 0) return w;
    return lo ? (unsigned)__builtin_ctzll(lo) : 64 + (unsigned)__builtin_ctzll(hi);
}
static inline uint64_t fd_popcnt_w(fd_u128 a) { return __builtin_popcountll((uint64_t)a) + __builtin_popcountll(fd_hi(a)); }
static inline fd_u128 fd_bswap_w(fd_u128 a, unsigned w) {
    return fd_shr128(fd_pack(__builtin_bswap64((uint64_t)a), __builtin_bswap64(fd_hi(a))), 128 - w);
}
/* Bit `i` (0 to 127) of `a`; the carry out of `a + b + c` at width `w`, the borrow of `a - b - c`
 * and the signed overflows, as for the narrow widths. */
static inline uint64_t fd_bit_w(fd_u128 a, unsigned i) { return (uint64_t)fd_shr128(a, i) & 1; }
static inline uint64_t fd_addcarry_w(fd_u128 a, fd_u128 b, uint64_t c, unsigned w) {
    fd_u128 m = fd_wmask(w), p = (a + b) & m, t = (p + (c & 1)) & m;
    return (p < a) | (t < p);
}
static inline uint64_t fd_subborrow_w(fd_u128 a, fd_u128 b, uint64_t c) { return a < b || (a == b && (c & 1)); }
static inline uint64_t fd_addoverflow_w(fd_u128 a, fd_u128 b, uint64_t c, unsigned w) {
    fd_u128 r = (a + b + (c & 1)) & fd_wmask(w);
    return fd_bit_w(~(a ^ b) & (a ^ r), w - 1);
}
static inline uint64_t fd_suboverflow_w(fd_u128 a, fd_u128 b, uint64_t c, unsigned w) {
    fd_u128 r = (a - b - (c & 1)) & fd_wmask(w);
    return fd_bit_w((a ^ b) & (a ^ r), w - 1);
}

/* ---- the extended-precision float op `fx` --------------------------------------------------
 * `fd_fx_<fn>(a, b, fpcr)` is the IR op `fx.<fn> a, b, fpcr` (docs/internals/IR.md, "Extended-precision
 * float ops"): `a` and `b` are 80-bit extended values (`b` is not read by a unary function), `fpcr`
 * the control register (only bits 7-4 are read). The result is the exception byte shifted above the
 * value, `value | exc << value_bits`: 88 bits for the functions that give an extended number, 12
 * for `cmp`, 16, 24 and 40 for `toi8`, `toi16` and `toi32`, 40 for `tof32`, 72 for `tof64`.
 *
 * Written from the specification with the arithmetic done on 64-bit pieces: no product, division or
 * variable-count shift of an `unsigned __int128` (a freestanding wasm32 build has no `__multi3` and
 * the like), no floating-point type, no library. Only addition, subtraction, comparison and
 * shifts by a constant are used on `fd_u128` directly. */
#define FD_FX_SNAN 0x40u
#define FD_FX_OPERR 0x20u
#define FD_FX_OVFL 0x10u
#define FD_FX_UNFL 0x08u
#define FD_FX_DZ 0x04u
#define FD_FX_INEX2 0x02u

#define FD_FX_BIAS 16383
#define FD_FX_EMIN (-16383)
#define FD_FX_QUIET ((uint64_t)1 << 62)

/* The class of an operand. */
enum { FD_FXC_ZERO, FD_FXC_INF, FD_FXC_NAN, FD_FXC_FINITE };
/* What a rounding produced, before it is packed in a format. */
enum { FD_FXK_ZERO, FD_FXK_INF, FD_FXK_MAX, FD_FXK_VALUE };

/* An unpacked operand: a finite one is `(m / 2^63) * 2^exp` with bit 63 of `m` set. */
typedef struct {
    unsigned cls, sign;
    int exp;
    uint64_t m;
    fd_u128 raw; /* the 80 bits as given */
} fd_fxu;
/* The result: value and exception byte. */
typedef struct {
    fd_u128 v;
    unsigned x;
} fd_fxr;
/* A rounding precision: `p` mantissa bits and finite exponents `emin` to `emax`; below `2^emin` a
 * result is denormalized to `q` bits; `maxbits` ones make the largest finite number. */
typedef struct {
    unsigned p;
    int emin, emax;
    unsigned q, maxbits;
} fd_fxp;
typedef struct {
    unsigned kind;
    uint64_t kept;
    int qexp;
    unsigned x;
} fd_fxrd;

static inline fd_fxr fd_fxi_res(fd_u128 v, unsigned x) {
    fd_fxr r;
    r.v = v;
    r.x = x;
    return r;
}
static inline fd_u128 fd_fxi_sign(unsigned s) { return s ? FD_W(0x8000, 0) : 0; }
static inline fd_u128 fd_fxi_inf(unsigned s) { return fd_fxi_sign(s) | FD_W(0x7fff, 0); }
static inline fd_fxr fd_fxi_invalid(void) { return fd_fxi_res(FD_W(0x7fff, ~(uint64_t)0), FD_FX_OPERR); }
static inline unsigned fd_fxi_clz64(uint64_t x) { return x ? (unsigned)__builtin_clzll(x) : 64; }
static inline unsigned fd_fxi_clz128(fd_u128 x) {
    return fd_hi(x) ? fd_fxi_clz64(fd_hi(x)) : 64 + fd_fxi_clz64((uint64_t)x);
}
/* The rounding precision of FPCR bits 7-6: 1 single, 2 double, 0 and the reserved 3 extended. */
static inline fd_fxp fd_fxi_prec(unsigned sel) {
    fd_fxp p;
    p.p = 64, p.emin = FD_FX_EMIN, p.emax = 16383, p.q = 64, p.maxbits = 64;
    if (sel == 1) p.p = 24, p.emin = -126, p.emax = 127, p.q = 24, p.maxbits = 24;
    if (sel == 2) p.p = 53, p.emin = -1022, p.emax = 1023, p.q = 53, p.maxbits = 53;
    return p;
}
/* `fsglmul` and `fsgldiv`: a 24-bit mantissa in the extended exponent range. */
static inline fd_fxp fd_fxi_prec_sgl(void) {
    fd_fxp p = fd_fxi_prec(0);
    p.p = 24;
    return p;
}

static inline fd_fxu fd_fxi_unpack(fd_u128 v) {
    fd_fxu u;
    uint64_t mant = (uint64_t)v;
    unsigned e = (unsigned)(fd_hi(v) & 0x7fff);
    u.raw = v & fd_wmask(80);
    u.sign = (unsigned)((fd_hi(v) >> 15) & 1);
    u.m = 0;
    u.exp = 0;
    if (e == 0x7fff) {
        u.cls = (mant << 1) == 0 ? FD_FXC_INF : FD_FXC_NAN;
    } else if (mant == 0) {
        u.cls = FD_FXC_ZERO;
    } else {
        unsigned lz = fd_fxi_clz64(mant);
        u.cls = FD_FXC_FINITE;
        u.m = mant << lz;
        u.exp = (int)e - FD_FX_BIAS - (int)lz;
    }
    return u;
}
static inline int fd_fxi_snan(fd_fxu u) { return u.cls == FD_FXC_NAN && !(((uint64_t)u.raw & FD_FX_QUIET) != 0); }
static inline fd_u128 fd_fxi_quieted(fd_fxu u) { return u.raw | FD_W(0, FD_FX_QUIET); }

/* `kept * 2^qexp` (`kept` not zero) as an extended number, denormalized when it is below 2^-16383. */
static inline fd_u128 fd_fxi_pack_value(unsigned sign, uint64_t kept, int qexp) {
    unsigned bits = 64 - fd_fxi_clz64(kept);
    int top = qexp + (int)bits - 1;
    if (top >= FD_FX_EMIN) return fd_fxi_sign(sign) | FD_W(top + FD_FX_BIAS, kept << (64 - bits));
    return fd_fxi_sign(sign) | FD_W(0, kept << (qexp - (FD_FX_EMIN - 63)));
}
/* A finite operand back to its canonical bits (exact). */
static inline fd_u128 fd_fxi_pack_exact(unsigned sign, uint64_t m, int exp) {
    if (exp >= FD_FX_EMIN) return fd_fxi_sign(sign) | FD_W(exp + FD_FX_BIAS, m);
    return fd_fxi_sign(sign) | FD_W(0, m >> (FD_FX_EMIN - exp));
}

/* Whether the directed or nearest rounding of a truncated value goes one unit away from zero. */
static inline int fd_fxi_up(unsigned mode, unsigned sign, uint64_t kept, unsigned guard, unsigned sticky) {
    switch (mode) {
    case 0: return guard && (sticky || (kept & 1));
    case 1: return 0;
    case 2: return sign && (guard || sticky);
    default: return !sign && (guard || sticky);
    }
}

/* Rounds the magnitude `(sig / 2^127) * 2^exp` (bit 127 of `sig` set; `sticky`: more non-zero bits
 * below its last) to `P` by `mode` (0 nearest even, 1 toward zero, 2 down, 3 up). The value is
 * checked for underflow, rounded, then checked for overflow. */
static inline fd_fxrd fd_fxi_round_core(unsigned sign, fd_u128 sig, unsigned sticky, int exp, unsigned mode,
                                        fd_fxp P) {
    fd_fxrd r;
    int tiny = exp < P.emin;
    int nbits = tiny ? exp - P.emin + (int)P.q : (int)P.p;
    int qexp = tiny ? P.emin - ((int)P.q - 1) : exp - ((int)P.p - 1);
    uint64_t kept;
    unsigned guard, low, x = 0;
    if (nbits >= 1) {
        unsigned drop = 128 - (unsigned)nbits;
        kept = (uint64_t)fd_shr128(sig, drop);
        guard = (unsigned)fd_bit_w(sig, drop - 1);
        low = (sig & (fd_shl128(1, drop - 1) - 1)) != 0;
    } else if (nbits == 0) {
        kept = 0, guard = 1, low = (sig << 1) != 0;
    } else {
        kept = 0, guard = 0, low = 1;
    }
    sticky = sticky || low;
    if (guard || sticky) x |= FD_FX_INEX2;
    if (tiny) x |= FD_FX_UNFL;
    if (fd_fxi_up(mode, sign, kept, guard, sticky)) {
        kept++;
        if (!tiny && (P.p == 64 ? kept == 0 : kept == ((uint64_t)1 << P.p))) {
            kept = (uint64_t)1 << (P.p - 1);
            qexp++;
        }
    }
    r.kept = kept, r.qexp = qexp, r.x = x, r.kind = FD_FXK_VALUE;
    if (kept == 0) {
        r.kind = FD_FXK_ZERO;
    } else if (qexp + (int)(64 - fd_fxi_clz64(kept)) - 1 > P.emax) {
        int to_inf = mode == 0 || (mode == 2 && sign) || (mode == 3 && !sign);
        r.kind = to_inf ? FD_FXK_INF : FD_FXK_MAX;
        r.x |= FD_FX_OVFL;
    }
    return r;
}
/* The same, as an extended number. */
static inline fd_fxr fd_fxi_round_ext(unsigned sign, fd_u128 sig, unsigned sticky, int exp, unsigned mode,
                                      fd_fxp P) {
    fd_fxrd r = fd_fxi_round_core(sign, sig, sticky, exp, mode, P);
    switch (r.kind) {
    case FD_FXK_ZERO: return fd_fxi_res(fd_fxi_sign(sign), r.x);
    case FD_FXK_INF: return fd_fxi_res(fd_fxi_inf(sign), r.x);
    case FD_FXK_MAX:
        return fd_fxi_res(fd_fxi_pack_value(sign, ~(uint64_t)0 << (64 - P.maxbits), P.emax - 63), r.x);
    default: return fd_fxi_res(fd_fxi_pack_value(sign, r.kept, r.qexp), r.x);
    }
}
static inline fd_fxr fd_fxi_round_unp(fd_fxu u, unsigned mode, fd_fxp P) {
    return fd_fxi_round_ext(u.sign, fd_pack(u.m, 0), 0, u.exp, mode, P);
}

/* The result of a dyadic operation when an operand is a NaN: `a`'s (the destination register's) if
 * both are, quieted; SNAN when either is signalling. */
static inline int fd_fxi_dyadic_nan(fd_fxu a, fd_fxu b, fd_fxr *r) {
    if (a.cls != FD_FXC_NAN && b.cls != FD_FXC_NAN) return 0;
    *r = fd_fxi_res(fd_fxi_quieted(a.cls == FD_FXC_NAN ? a : b), (fd_fxi_snan(a) || fd_fxi_snan(b)) ? FD_FX_SNAN : 0);
    return 1;
}
static inline fd_fxr fd_fxi_monadic_nan(fd_fxu a) {
    return fd_fxi_res(fd_fxi_quieted(a), fd_fxi_snan(a) ? FD_FX_SNAN : 0);
}

static inline fd_fxr fd_fxi_add(fd_fxu a, fd_fxu b, unsigned subtract, unsigned mode, fd_fxp P) {
    fd_fxr r;
    unsigned bsign = b.sign ^ subtract;
    if (fd_fxi_dyadic_nan(a, b, &r)) return r;
    if (a.cls == FD_FXC_INF && b.cls == FD_FXC_INF)
        return a.sign == bsign ? fd_fxi_res(fd_fxi_inf(a.sign), 0) : fd_fxi_invalid();
    if (a.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_inf(a.sign), 0);
    if (b.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_inf(bsign), 0);
    if (a.cls == FD_FXC_ZERO && b.cls == FD_FXC_ZERO)
        return fd_fxi_res(fd_fxi_sign(a.sign == bsign ? a.sign : mode == 2), 0);
    b.sign = bsign;
    if (a.cls == FD_FXC_ZERO) return fd_fxi_round_unp(b, mode, P);
    if (b.cls == FD_FXC_ZERO) return fd_fxi_round_unp(a, mode, P);
    {
        /* `x` is the operand of larger magnitude, `y` the other. */
        int a_big = a.exp > b.exp || (a.exp == b.exp && a.m >= b.m);
        fd_fxu x = a_big ? a : b, y = a_big ? b : a;
        unsigned d = (unsigned)(x.exp - y.exp), sticky = 0, lz;
        fd_u128 big = (fd_u128)x.m << 63, small = (fd_u128)y.m << 63, sum;
        if (d >= 128) {
            small = 0, sticky = 1;
        } else {
            if (d >= 64) sticky = (small & (fd_shl128(1, d) - 1)) != 0;
            small = fd_shr128(small, d);
        }
        if (x.sign == y.sign) sum = big + small;
        else if (sticky) sum = big - small - 1; /* the dropped fraction is subtracted: borrow one place */
        else sum = big - small;
        if (sum == 0) return fd_fxi_res(fd_fxi_sign(mode == 2), 0);
        lz = fd_fxi_clz128(sum);
        return fd_fxi_round_ext(x.sign, fd_shl128(sum, lz), sticky, x.exp + 1 - (int)lz, mode, P);
    }
}

/* `u` with all but the top 24 bits of the mantissa cleared (`fsglmul`). */
static inline fd_fxu fd_fxi_trunc24(fd_fxu u) {
    u.m &= 0xffffff0000000000u;
    return u;
}

static inline fd_fxr fd_fxi_mul(fd_fxu a, fd_fxu b, unsigned mode, fd_fxp P) {
    fd_fxr r;
    unsigned sign = a.sign ^ b.sign;
    uint64_t hi, lo;
    if (fd_fxi_dyadic_nan(a, b, &r)) return r;
    if ((a.cls == FD_FXC_INF && b.cls == FD_FXC_ZERO) || (a.cls == FD_FXC_ZERO && b.cls == FD_FXC_INF))
        return fd_fxi_invalid();
    if (a.cls == FD_FXC_INF || b.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_inf(sign), 0);
    if (a.cls == FD_FXC_ZERO || b.cls == FD_FXC_ZERO) return fd_fxi_res(fd_fxi_sign(sign), 0);
    fd_umul64(a.m, b.m, &hi, &lo);
    if (hi >> 63) return fd_fxi_round_ext(sign, fd_pack(hi, lo), 0, a.exp + b.exp + 1, mode, P);
    return fd_fxi_round_ext(sign, fd_shl128(fd_pack(hi, lo), 1), 0, a.exp + b.exp, mode, P);
}

/* `(hi:lo) / d` for `hi < d`: the 64-bit quotient, bit by bit, and the remainder. */
static inline uint64_t fd_fxi_div128(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *rem) {
    uint64_t q = 0, r = hi;
    unsigned i;
    for (i = 0; i < 64; i++) {
        uint64_t carry = r >> 63;
        r = (r << 1) | (lo >> 63);
        lo <<= 1;
        q <<= 1;
        if (carry || r >= d) r -= d, q |= 1;
    }
    *rem = r;
    return q;
}

static inline fd_fxr fd_fxi_div(fd_fxu a, fd_fxu b, unsigned mode, fd_fxp P) {
    fd_fxr r;
    unsigned sign = a.sign ^ b.sign;
    uint64_t q1, q2, r1, r2;
    int adjust;
    if (fd_fxi_dyadic_nan(a, b, &r)) return r;
    if ((a.cls == FD_FXC_ZERO && b.cls == FD_FXC_ZERO) || (a.cls == FD_FXC_INF && b.cls == FD_FXC_INF))
        return fd_fxi_invalid();
    if (a.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_inf(sign), 0);
    if (a.cls == FD_FXC_ZERO || b.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_sign(sign), 0);
    if (b.cls == FD_FXC_ZERO) return fd_fxi_res(fd_fxi_inf(sign), FD_FX_DZ);
    /* The quotient of the mantissas, 128 bits in two steps; the last remainder is the sticky bit. */
    if (a.m >= b.m) {
        q1 = fd_fxi_div128(a.m >> 1, a.m << 63, b.m, &r1), adjust = 0;
    } else {
        q1 = fd_fxi_div128(a.m, 0, b.m, &r1), adjust = -1;
    }
    q2 = fd_fxi_div128(r1, 0, b.m, &r2);
    return fd_fxi_round_ext(sign, fd_pack(q1, q2), r2 != 0, a.exp - b.exp + adjust, mode, P);
}

/* Bit `k` of the radicand of a square root, counted from the integer bit of `m / 2^63 * 2^odd`. */
static inline unsigned fd_fxi_sqbit(uint64_t m, unsigned odd, unsigned k) {
    if (odd) return k < 64 ? (unsigned)(m >> (63 - k)) & 1 : 0;
    return (k >= 1 && k <= 64) ? (unsigned)(m >> (64 - k)) & 1 : 0;
}
static inline fd_fxr fd_fxi_sqrt(fd_fxu a, unsigned mode, fd_fxp P) {
    fd_u128 rem = 0, root = 0;
    unsigned i, odd;
    if (a.cls == FD_FXC_NAN) return fd_fxi_monadic_nan(a);
    if (a.cls == FD_FXC_ZERO) return fd_fxi_res(fd_fxi_sign(a.sign), 0);
    if (a.sign) return fd_fxi_invalid();
    if (a.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_inf(0), 0);
    /* An odd exponent takes one more digit into the integer part; two radicand bits per root bit. */
    odd = (unsigned)(a.exp & 1);
    for (i = 0; i < 70; i++) {
        fd_u128 trial = (root << 2) | 1;
        rem = (rem << 2) | ((fd_u128)fd_fxi_sqbit(a.m, odd, 2 * i) << 1) | fd_fxi_sqbit(a.m, odd, 2 * i + 1);
        if (rem >= trial) rem -= trial, root = (root << 1) | 1;
        else root <<= 1;
    }
    /* floor(exp / 2): `exp - odd` is even, so the division is exact. */
    return fd_fxi_round_ext(0, root << 58, rem != 0, (a.exp - (int)odd) / 2, mode, P);
}

/* The magnitude `a` rounds to as an integer by `mode`, and whether that changed it: for a finite
 * non-zero `a` below 2^64; 0 from there up. */
static inline int fd_fxi_intmag(fd_fxu a, unsigned mode, uint64_t *k, unsigned *inexact) {
    unsigned drop, guard = 0, sticky = 0;
    uint64_t kept = 0;
    if (a.exp >= 64) return 0;
    drop = a.exp >= 63 ? 0 : (unsigned)(63 - a.exp);
    if (drop == 0) {
        kept = a.m;
    } else if (drop < 64) {
        kept = a.m >> drop;
        guard = (unsigned)(a.m >> (drop - 1)) & 1;
        sticky = (a.m & (((uint64_t)1 << (drop - 1)) - 1)) != 0;
    } else if (drop == 64) {
        guard = 1;
        sticky = (a.m << 1) != 0;
    } else {
        sticky = 1;
    }
    *k = kept + (uint64_t)fd_fxi_up(mode, a.sign, kept, guard, sticky);
    *inexact = guard || sticky;
    return 1;
}
static inline fd_fxr fd_fxi_int(fd_fxu a, unsigned mode) {
    uint64_t k;
    unsigned inexact;
    if (a.cls == FD_FXC_NAN) return fd_fxi_monadic_nan(a);
    if (a.cls == FD_FXC_ZERO) return fd_fxi_res(fd_fxi_sign(a.sign), 0);
    if (a.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_inf(a.sign), 0);
    if (!fd_fxi_intmag(a, mode, &k, &inexact)) return fd_fxi_res(fd_fxi_pack_exact(a.sign, a.m, a.exp), 0);
    if (k == 0) return fd_fxi_res(fd_fxi_sign(a.sign), inexact ? FD_FX_INEX2 : 0);
    return fd_fxi_res(fd_fxi_pack_value(a.sign, k, 0), inexact ? FD_FX_INEX2 : 0);
}

/* `fmove.b/.w/.l` of `a`. */
static inline fd_fxr fd_fxi_toint(fd_fxu a, unsigned bits, unsigned mode) {
    uint64_t max = ((uint64_t)1 << (bits - 1)) - 1, clamp = a.sign ? max + 1 : max, k;
    unsigned inexact, x;
    if (a.cls == FD_FXC_NAN)
        return fd_fxi_res((fd_u128)(((uint64_t)a.raw | FD_FX_QUIET) >> (64 - bits)),
                          fd_fxi_snan(a) ? FD_FX_SNAN : FD_FX_OPERR);
    if (a.cls == FD_FXC_ZERO) return fd_fxi_res(0, 0);
    if (a.cls == FD_FXC_INF) return fd_fxi_res(clamp, FD_FX_OPERR);
    if (!fd_fxi_intmag(a, mode, &k, &inexact)) return fd_fxi_res(clamp, FD_FX_OPERR);
    x = inexact ? FD_FX_INEX2 : 0;
    if (k <= clamp) return fd_fxi_res(a.sign ? ((0 - k) & (((uint64_t)1 << bits) - 1)) : k, x);
    return fd_fxi_res(clamp, x | FD_FX_OPERR);
}

/* The condition codes `N Z I NaN` (8 4 2 1) of `dest - src` (`fcmp src, dest`); I is never set. */
static inline fd_fxr fd_fxi_cmp(fd_fxu src, fd_fxu dest) {
    unsigned n_dest = dest.sign ? 8 : 0, n_src_not = src.sign ? 0 : 8;
    unsigned x = (fd_fxi_snan(src) || fd_fxi_snan(dest)) ? FD_FX_SNAN : 0;
    if (src.cls == FD_FXC_NAN || dest.cls == FD_FXC_NAN) return fd_fxi_res(1, x); /* unordered: NaN alone */
    if (dest.cls == FD_FXC_INF && src.cls == FD_FXC_INF)
        return fd_fxi_res(dest.sign == src.sign ? 4 | n_dest : n_dest, 0);
    if (dest.cls == FD_FXC_INF) return fd_fxi_res(n_dest, 0);
    if (src.cls == FD_FXC_INF) return fd_fxi_res(n_src_not, 0);
    if (dest.cls == FD_FXC_ZERO && src.cls == FD_FXC_ZERO) return fd_fxi_res(4 | n_dest, 0);
    if (dest.cls == FD_FXC_ZERO) return fd_fxi_res(n_src_not, 0);
    if (src.cls == FD_FXC_ZERO) return fd_fxi_res(n_dest, 0);
    if (dest.sign != src.sign) return fd_fxi_res(n_dest, 0);
    if (dest.exp == src.exp && dest.m == src.m) return fd_fxi_res(4, 0);
    if (dest.exp > src.exp || (dest.exp == src.exp && dest.m > src.m)) return fd_fxi_res(n_dest, 0);
    return fd_fxi_res(dest.sign ? 0 : 8, 0);
}

static inline fd_fxr fd_fxi_fromi(uint64_t v) {
    uint64_t mag = (v >> 63) ? 0 - v : v;
    unsigned lz;
    if (v == 0) return fd_fxi_res(0, 0);
    lz = fd_fxi_clz64(mag);
    return fd_fxi_res(fd_fxi_pack_exact((unsigned)(v >> 63), mag << lz, 63 - (int)lz), 0);
}

/* An IEEE binary32 (23 fraction bits, 8 exponent bits) or binary64 (52, 11) number as an extended one. */
static inline fd_fxr fd_fxi_fromieee(uint64_t v, unsigned frac, unsigned expb) {
    unsigned sign = (unsigned)(v >> (frac + expb)) & 1;
    unsigned e = (unsigned)(v >> frac) & ((1u << expb) - 1), emax = (1u << expb) - 1;
    int bias = (int)(emax >> 1);
    uint64_t f = v & (((uint64_t)1 << frac) - 1);
    if (e == emax) {
        uint64_t mant = ((uint64_t)1 << 63) | (f << (63 - frac)) | FD_FX_QUIET;
        if (f == 0) return fd_fxi_res(fd_fxi_inf(sign), 0);
        return fd_fxi_res(fd_fxi_sign(sign) | FD_W(0x7fff, mant), ((f >> (frac - 1)) & 1) ? 0 : FD_FX_SNAN);
    }
    if (e == 0) {
        unsigned lz;
        if (f == 0) return fd_fxi_res(fd_fxi_sign(sign), 0);
        lz = fd_fxi_clz64(f);
        return fd_fxi_res(fd_fxi_pack_exact(sign, f << lz, 63 - (int)lz + 1 - bias - (int)frac), 0);
    }
    return fd_fxi_res(fd_fxi_pack_exact(sign, ((uint64_t)1 << 63) | (f << (63 - frac)), (int)e - bias), 0);
}

/* `a` as an IEEE binary32/binary64 number by `mode`, with the overflow and underflow of that format. */
static inline fd_fxr fd_fxi_toieee(fd_fxu a, unsigned mode, unsigned frac, unsigned expb) {
    uint64_t sign_bit = (uint64_t)a.sign << (frac + expb), emax = ((uint64_t)1 << expb) - 1;
    fd_fxp P;
    fd_fxrd r;
    if (a.cls == FD_FXC_NAN) {
        uint64_t mant = (uint64_t)a.raw | FD_FX_QUIET;
        return fd_fxi_res(sign_bit | (emax << frac) | ((mant >> (63 - frac)) & (((uint64_t)1 << frac) - 1)),
                          fd_fxi_snan(a) ? FD_FX_SNAN : 0);
    }
    if (a.cls == FD_FXC_ZERO) return fd_fxi_res(sign_bit, 0);
    if (a.cls == FD_FXC_INF) return fd_fxi_res(sign_bit | (emax << frac), 0);
    P.p = frac + 1, P.q = frac + 1, P.maxbits = frac + 1;
    P.emax = (1 << (expb - 1)) - 1, P.emin = 1 - P.emax;
    r = fd_fxi_round_core(a.sign, fd_pack(a.m, 0), 0, a.exp, mode, P);
    switch (r.kind) {
    case FD_FXK_ZERO: return fd_fxi_res(sign_bit, r.x);
    case FD_FXK_INF: return fd_fxi_res(sign_bit | (emax << frac), r.x);
    case FD_FXK_MAX: return fd_fxi_res(sign_bit | ((emax - 1) << frac) | (((uint64_t)1 << frac) - 1), r.x);
    default:
        /* A denormal is `kept` multiples of 2^(emin - frac); a normal number adds its biased exponent
         * above the fraction (the integer bit of `kept` counts for one). */
        return fd_fxi_res(sign_bit | (r.kept + ((uint64_t)(r.qexp - (P.emin - (int)frac)) << frac)), r.x);
    }
}

/* `neg` and `abs`: the operand with sign `sign`, not rounded; UNFL for a denormalized operand. */
static inline fd_fxr fd_fxi_signed(fd_fxu a, unsigned sign) {
    if (a.cls == FD_FXC_NAN) return fd_fxi_monadic_nan(a);
    if (a.cls == FD_FXC_ZERO) return fd_fxi_res(fd_fxi_sign(sign), 0);
    if (a.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_inf(sign), 0);
    return fd_fxi_res(fd_fxi_pack_exact(sign, a.m, a.exp), a.exp < FD_FX_EMIN ? FD_FX_UNFL : 0);
}

static inline fd_fxr fd_fxi_round_op(fd_fxu a, unsigned mode, fd_fxp P) {
    if (a.cls == FD_FXC_NAN) return fd_fxi_monadic_nan(a);
    if (a.cls == FD_FXC_ZERO) return fd_fxi_res(fd_fxi_sign(a.sign), 0);
    if (a.cls == FD_FXC_INF) return fd_fxi_res(fd_fxi_inf(a.sign), 0);
    return fd_fxi_round_unp(a, mode, P);
}

/* The result as `value | exc << vbits`, the value cut to `vbits`. */
static inline fd_u128 fd_fxi_out(fd_fxr r, unsigned vbits) {
    return (r.v & (fd_shl128(1, vbits) - 1)) | fd_shl128((fd_u128)r.x, vbits);
}

#define FD_FX_DEF(name, vbits, expr)                                                               \
    static inline fd_u128 fd_fx_##name(fd_u128 a, fd_u128 b, uint64_t fpcr) {                      \
        fd_fxu ua = fd_fxi_unpack(a), ub = fd_fxi_unpack(b);                                       \
        unsigned mode = (unsigned)(fpcr >> 4) & 3;                                                 \
        unsigned sel = (unsigned)(fpcr >> 6) & 3;                                                  \
        fd_fxp P = fd_fxi_prec(sel), PS = fd_fxi_prec_sgl();                        \
        (void)ua, (void)ub, (void)mode, (void)P, (void)PS;                                         \
        return fd_fxi_out(expr, vbits);                                                            \
    }
FD_FX_DEF(round, 80, fd_fxi_round_op(ua, mode, P))
FD_FX_DEF(add, 80, fd_fxi_add(ua, ub, 0, mode, P))
FD_FX_DEF(sub, 80, fd_fxi_add(ua, ub, 1, mode, P))
FD_FX_DEF(mul, 80, fd_fxi_mul(ua, ub, mode, P))
FD_FX_DEF(div, 80, fd_fxi_div(ua, ub, mode, P))
FD_FX_DEF(sglmul, 80, fd_fxi_mul(fd_fxi_trunc24(ua), fd_fxi_trunc24(ub), mode, PS))
FD_FX_DEF(sgldiv, 80, fd_fxi_div(ua, ub, mode, PS)) /* the operands whole: only `fsglmul` truncates */
FD_FX_DEF(sqrt, 80, fd_fxi_sqrt(ua, mode, P))
FD_FX_DEF(neg, 80, fd_fxi_signed(ua, !ua.sign))
FD_FX_DEF(abs, 80, fd_fxi_signed(ua, 0))
FD_FX_DEF(int, 80, fd_fxi_int(ua, mode))
FD_FX_DEF(intrz, 80, fd_fxi_int(ua, 1))
FD_FX_DEF(cmp, 4, fd_fxi_cmp(ua, ub))
FD_FX_DEF(fromi, 80, fd_fxi_fromi((uint64_t)a))
FD_FX_DEF(toi8, 8, fd_fxi_toint(ua, 8, mode))
FD_FX_DEF(toi16, 16, fd_fxi_toint(ua, 16, mode))
FD_FX_DEF(toi32, 32, fd_fxi_toint(ua, 32, mode))
FD_FX_DEF(fromf32, 80, fd_fxi_fromieee((uint32_t)a, 23, 8))
FD_FX_DEF(fromf64, 80, fd_fxi_fromieee((uint64_t)a, 52, 11))
FD_FX_DEF(tof32, 32, fd_fxi_toieee(ua, mode, 23, 8))
FD_FX_DEF(tof64, 64, fd_fxi_toieee(ua, mode, 52, 11))

static inline void fd_host_return(fd_state *s) {
    s->ra = fd_load(s, s->r[FD_SP], FD_PTR_BYTES);
    s->r[FD_SP] = (s->r[FD_SP] + FD_PTR_BYTES) & FD_MASK(8 * FD_PTR_BYTES);
}

#endif
