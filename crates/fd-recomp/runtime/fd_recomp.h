/* The runtime of C emitted by fd-recomp: the machine state, the operations the IR defines that C
 * does not have, and the hooks the program that embeds the code must provide.
 *
 * Every IR value is a `uint64_t` holding the value zero-extended to its width, as the reference
 * interpreter (`fd_ir::eval_small`) keeps it; the emitted code masks after each operation. */
#ifndef FD_RECOMP_H
#define FD_RECOMP_H

#include <stdint.h>

#define FD_NORETURN __attribute__((noreturn))

/* The registers of the instruction set, by IR register number. `user` is the embedder's. */
typedef struct fd_state {
    uint64_t r[FD_NREGS];
    /* The address the last return went to: a call continues only when it is the one it pushed, any
     * other makes it return in turn, so that a return through a restored stack pointer (the exit of
     * a C runtime) unwinds the C calls the way it unwinds the machine stack. */
    uint64_t ra;
    void *user;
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
static inline uint64_t fd_mulhiu(uint64_t a, uint64_t b, unsigned w) {
    return (uint64_t)(((unsigned __int128)a * b) >> w) & FD_MASK(w);
}
static inline uint64_t fd_mulhis(uint64_t a, uint64_t b, unsigned w) {
    return (uint64_t)(((__int128)fd_sx(a, w) * fd_sx(b, w)) >> w) & FD_MASK(w);
}
/* Carry out of `a + b + c` at width `w`, borrow of `a - b - c`, and the signed overflows. */
static inline uint64_t fd_addcarry(uint64_t a, uint64_t b, uint64_t c, unsigned w) {
    return (uint64_t)(((unsigned __int128)a + b + (c & 1)) >> w) & 1;
}
static inline uint64_t fd_subborrow(uint64_t a, uint64_t b, uint64_t c) {
    return (unsigned __int128)a < (unsigned __int128)b + (c & 1);
}
static inline uint64_t fd_addoverflow(uint64_t a, uint64_t b, uint64_t c, unsigned w) {
    uint64_t r = a + b + (c & 1);
    return (~(a ^ b) & (a ^ r)) >> (w - 1) & 1;
}
static inline uint64_t fd_suboverflow(uint64_t a, uint64_t b, uint64_t c, unsigned w) {
    uint64_t r = a - b - (c & 1);
    return ((a ^ b) & (a ^ r)) >> (w - 1) & 1;
}

static inline void fd_host_return(fd_state *s) {
    s->ra = fd_load(s, s->r[FD_SP], FD_PTR_BYTES);
    s->r[FD_SP] = (s->r[FD_SP] + FD_PTR_BYTES) & FD_MASK(8 * FD_PTR_BYTES);
}

#endif
