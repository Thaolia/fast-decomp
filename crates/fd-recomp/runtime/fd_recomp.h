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

static inline void fd_host_return(fd_state *s) {
    s->ra = fd_load(s, s->r[FD_SP], FD_PTR_BYTES);
    s->r[FD_SP] = (s->r[FD_SP] + FD_PTR_BYTES) & FD_MASK(8 * FD_PTR_BYTES);
}

#endif
