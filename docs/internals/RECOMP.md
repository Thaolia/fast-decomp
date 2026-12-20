# fd-recomp — the C backend (recompilation)

`fd-recomp` turns the lifted IR of every function of an image into C that does what the machine
code did. It is the mechanical half of the Amiga plan: no hand-written replacement of the
operating system, the ROM itself is the input. Only m68k images are wired in so far
(`Session::recompile`, `fast-decomp recomp FILE --out OUT.c`); the emitter itself reads the
register-form IR and knows nothing of an instruction set.

## What is emitted

One C file, one translation unit:

1. `#define FD_NREGS n`, then the runtime header (`runtime/fd_recomp.h`, embedded in the crate);
2. a prototype per function, then the functions, in address order;
3. `fd_dispatch(s, addr)`, a `switch` over every function's start, for indirect calls and jumps.

The machine state is `fd_state { uint64_t r[FD_NREGS]; uint64_t ra; void *user; fd_u128 w[FD_NREGS]; }`:
one slot per IR register in `r` (`d0` is 0, `sp` is 15, the flags have slots too), `ra` and `user`
for the runtime and the embedder, and `w`, the registers wider than 64 bits. A function is
`static void f_<hex>(fd_state *s)`.
Each IR value of 64 bits or fewer is a `uint64_t` holding the value zero-extended to its width, masked after
each operation, exactly as `fd_ir::eval_small` keeps it; the emitter's operation table mirrors that
function, so the IR interpreter is the specification. A value is a local (`v12`) only when it must
be: a constant is written where it is used, a pure value (arithmetic, comparison, extension, bit
field) read once by the next instruction that uses it in its block is an expression there, and a
read of a register (`s->r[0]`) used once is too, when nothing writes that register or calls out
in between. What nothing reads is not emitted.

**Registers and values of 65 to 128 bits.** The m68k's `fp0`-`fp7` are 80 bits (the lifter's `fmovem` reads
and writes them whole, as `getreg`, `extract`, `concat` and `setreg`; its next operations work on 80 to 88
bits), and the product of two 64-bit values is 128. A register of more than
64 bits (up to 128) lives in `w[n]`, an `unsigned __int128` (`fd_u128`), `n` being the register's own
IR number as for `r` (`fp0` is 30, so `w[30]`; the slots of the other registers, and `r[n]` of a wide
register, are not used). `w` is the last field of the struct, after `ra` and `user`, so no other
offset moved, and its alignment makes the whole struct 16-byte aligned. A host that sets or reads such
a register does it there, zero-extended to its width: the bits above (bit 80 and up of an `fp`
register) are 0, as for a narrow value, and the emitted code relies on it. A host that never touches
the FPU does not read the field. Wide IR values are `fd_u128` locals (a constant is written
`FD_W(high, low)`, two 64-bit halves) and obey the same rule as the narrow ones: zero-extended to
their width, masked after each operation. Translated on them: the constants, `getreg`/`setreg`,
`add sub mul and or xor not neg`, the four shifts and rotates (a count of any width: past the width a
shift gives 0, a rotate takes it modulo the width, as IR.md says), `umin umax smin smax`, `icmp` of
the ten conditions, `select`, `zext sext trunc extract insert concat` across the 64-bit boundary
(the narrow side may be any width), `clz ctz popcnt bswap parity`, `addcarry subborrow addoverflow
suboverflow`, `mulhiu` and `mulhis` (up to 128 bits, from four 64 x 64 products). Not translated on a value of
more than 64 bits: `udiv urem sdiv srem` (a native `/` and `%` on `unsigned __int128` is a call of
the compiler runtime, `__udivti3` and `__umodti3`, which a freestanding build lacks, see *Linking to
WebAssembly* in *Not done*), `load` and `store` (the lifter splits them), the saturating ops, and the binary32/binary64 float ops; each is an
`fd_unknown` as before, as is anything wider than 128 bits or lane-wise. The extended-precision float op
`fx` is translated (next paragraph). Everything moves bits by a
count that is not a constant (shifts, rotates, the sign extension of a wide value, the products)
through helpers of the runtime header written on two 64-bit halves (`fd_shl_w`, `fd_mulhiu_w`, ...), never
a variable-count shift or a product of two `__int128`.

**The extended-precision float op `fx`.** All 21 functions of `Op::FExt` (`round add sub mul div sglmul
sgldiv sqrt neg abs int intrz cmp fromi toi8 toi16 toi32 fromf32 fromf64 tof32 tof64`, the 68881/68882
arithmetic of IR.md, *Extended-precision float ops*) are translated. The emitter writes a call of
`fd_fx_<fn>(a, b, fpcr)`, a `static inline` function of `fd_recomp.h` that takes the two 80-bit operands as
`fd_u128` and the control word as `uint64_t` and returns the exception byte above the value
(`value | exc << value_bits`: 88 bits for an extended result, 72 for `tof64`, 40 for `toi32` and `tof32`, 24,
16 and 12 for `toi16`, `toi8` and `cmp`); a result of 64 bits or fewer is the `uint64_t` low half of it. The
op is pure, so a result read once is an expression where it is read. The helpers are a second implementation,
written from the specification and not from `fd-ir/src/softx80.rs` (which is the definition: where they
differ the Rust is right unless IR.md says otherwise): the operand unpacked to class, sign, exponent and a
normalized 64-bit mantissa, the exact sum, product or quotient in 128 bits (`fd_umul64` for the product, a
bit-by-bit 128/64 division run twice with the last remainder as sticky bit, a digit-by-digit square root, 70
root bits and the remainder as sticky bit), then one rounding routine (underflow check, rounding by mode and
precision, overflow check) shared by every function. They use no floating-point type, no library and no
compiler-runtime routine: on `fd_u128` only addition, subtraction, comparison and shifts by a constant, the
variable shifts being `fd_shl128` and `fd_shr128` on two halves, so a freestanding `wasm32` build links.

**Dead register writes.** A write of a register in `s->r` (a flag, a data register) that a later
write of the same register in the same block overwrites is not emitted, when nothing between the
two reads it, calls, traps, returns or hands over to the host (`fd_system`, a division by zero).
The host sees `s->r` at the start of a block (`FD_TICK`), around calls, in the hooks of a trap or a
host operation, and at the end of the function: those are as the machine had them. It does not see
the registers inside a block from `fd_load` and `fd_store`, which run in the middle of an
instruction: a hook that reads `s->r` there reads what the block has written so far, with the
overwritten writes missing. On the Kickstart 3.1 ROM this makes the C 24 MB instead of 52 MB (and
the AROS ROM 42 MB instead of 90), and `gcc -fsyntax-only` 4 s instead of 16 s.

Control flow is `goto` between labelled blocks (the IR is not structured). A call pushes the
return address (call address plus the decoded instruction length) with `fd_store` at `sp - 4`,
then calls `f_<hex>(s)`, or `fd_dispatch` when the target is not a constant; the callee's lifted
`rts` pops it. So the emitted code keeps the real stack discipline, and a function can read its
own arguments and return address as the machine does. An indirect jump, and a tail jump to
a library function or to an address no function starts at, is a call followed by a return. A
tail call to a function of the file is `FD_TAIL(f_<hex>(s))`: a jump where the compiler can be
told to make it one (`musttail`: clang, GCC 15 and later; for WebAssembly only with the target's
tail calls, `-mtail-call`), a call followed by a return elsewhere. It matters when a loop of the
program runs through two functions (a routine entered in its middle from elsewhere is two: the
first falls into the second, which jumps back): as calls, each turn adds two C frames, and an
unpacker's copy loop overflows the stack. Nothing is emitted after the call (values written once
and used once are placed before it, never after), so the attribute's rule holds.

**Returns that do not go to the caller.** A return records the address it popped in `s->ra`
(`fd_state`), and after each call the caller checks that it is the address it pushed; if it is not,
it returns in turn. That is what a C runtime's `exit` does by restoring the stack pointer it saved at
startup and executing `rts`: the machine stack and the C stack unwind together, to the frame whose
return address it was. Limits: two frames of one recursion share a return address, so a non-local
return stops at the innermost; `rtd` is not told apart from `rts`.

**`setjmp` and `longjmp`.** `longjmp` restores the registers and the stack pointer of the buffer and
returns to the address saved there: the instruction after the call of `setjmp`, in the middle of a
function. A function that calls a function the image names `setjmp`, `_setjmp`, `__setjmp`,
`___setjmp`, `sigsetjmp` or `_sigsetjmp` records its stack pointer before each such call (`spK`) and
has a label after it (`r<address>`). The check after every call of that function is then
`if (s->ra != RET) { if (s->ra == <address after a setjmp call> && s->r[sp] == spK) goto r<address>;
return; }`: the C functions between the `longjmp` and that function return as for any non-local
return, and it resumes after its `setjmp` call, with the registers `longjmp` set. The stack pointer
tells the activation apart when the function is entered again by a deeper call. Lua's `pcall` and
coroutines, which are `setjmp`/`longjmp`, run this way. Limit: values the IR keeps in C variables
across a call are not restored, and the lifted code keeps none between machine instructions.

## The CPU model

`recomp --cpu 68000` (`Options::cpu_model`) recompiles the image as the program of a 68000 machine (an
A500): [M68K.md](M68K.md) (*The 68000 model*) says what the 68000 lacks and reads differently. Every
instruction of the family that the 68000 does not have (`unpk`, a bit field, `extb.l`, a long multiply,
`bkpt`, ...) that a path reaches is one `fd_trap(s, <address>, "illegal");`, the address being that of the
operation word (a 68000 faults at the first word, whatever follows it), and the function goes on being
translated on the other paths. Every line F word (`$Fxxx`: a coprocessor, MMU or cache word, and one
nothing decodes) is `fd_trap(s, <address>, "line_f");` and every line A word (`$Axxx`)
`fd_trap(s, <address>, "line_a");`, and a branch to an odd address is `fd_trap(s, <address>, "address");`
where it is taken (`bra` and `bsr` always; `bcc` as `if (cond) fd_trap(...)`, the path where it is not
taken goes on). The hook does not return in the tests' embedder; a host that wants the exception of the
68000 (vector 4 for `"illegal"`, 10 and 11 for the lines, 3 for `"address"`) takes it there. The kind is
not `"ud"`, which is the instruction defined to fault (`illegal`, `$4AFC`). The recompiler itself checks no
address for evenness: the `if (x & 1) fd_trap(..)` it prints for a `trapif` tests the 1-bit condition,
not an address. Under the
default model, `--cpu 68020`, the C is what it was before the option existed. The instruction costs
(`FD_TICK`) count a word the model lacks as one fetched word. `crates/fd-pipeline/tests/recomp.rs` runs the
fixture `cpumodel` both ways; `recomp_diff.rs` compares C and IR for the fixtures, the single
instructions and the sequences with the 68000 model too (the harness compares the kind of every trap).

`--cpu 68010` is the 68000 plus what the 68010 added: `movec` (the vector base, the user stack pointer
and the function codes: translated, as moves of registers of the state), `moves` (a `move` of the
memory, the IR has no function codes), `rtd`, `move from CCR` and `bkpt` (`fd_trap(.., "bp")`) are
translated, and everything the 68020 added is `fd_trap(.., "illegal")` as on the 68000, the other
control registers of `movec` (the cache and MMU ones) included. The C has no supervisor mode and no
exception frame, so the 68010's differences there are the host's: the privilege violation of `move
from SR` in user mode, and the frame an exception pushes (the 68010 has a format and vector word the
68000 has not, and `rte` pops it): `fd_system` and `fd_trap` tell the host what the instruction is, and it
builds the frame its CPU builds (M68K.md, *The 68010 model*).

## What the embedder provides

| Hook | Called for |
|---|---|
| `fd_load(s, addr, bytes)`, `fd_store(s, addr, bytes, value)` | every memory access, in the instruction set's byte order |
| `fd_unknown(s, va, what)` | an operation the emitter cannot translate (counted, see below) |
| `fd_trap(s, va, kind)` | the IR's `trap`/`trapif`, unreachable code; `kind` is the trap's kind (`"ud"`, `"de"`, `"bp"`, ..., `"unreachable"`), and `"illegal"`, `"line_a"`, `"line_f"`, `"address"` for what the 68000 model takes an exception on (see *The CPU model*) |
| `fd_unresolved(s, va, target)` | a call or jump to an address no recompiled function starts at; it may return, standing for the callee (a host function: it ends with `fd_host_return(s)`, which pops the return address and records it) |
| `fd_system(s, va, next, kind, operand)` | an instruction the machine performs and the IR cannot say: see *A host that is a machine* |
| `fd_hook(s, addr)` | with `--hooks`, a function the host stands for; the same contract as `fd_unresolved` |
| `fd_lib_call(s, library, name, lvo)` | with `--fd-dir`, an Amiga library call the `.fd` files name: `fd_lib_call(s, "dos.library", "Open", 30)`; the same contract as `fd_unresolved` (stands for the callee, ends with `fd_host_return(s)`); only defined by hosts of files that contain such a call |

Memory, the chip-set, interrupts and the ROM/RAM map are therefore the embedder's: the C is the
CPU, nothing more. The generated prologue also defines `FD_SP` (the stack pointer's register number)
and `FD_PTR_BYTES`. `crates/fd-pipeline/tests/recomp.rs` has a complete small embedder (flat
memory, a C-convention `call` helper).

## A host that is a machine

A program that owns the machine (a boot block, a trackloader, a demo) runs in supervisor mode,
takes interrupts, loads its own code and writes over it. The host of such a program is the
machine's memory, time and devices; what follows is what the C gives it. None of it changes the C
of a host that defines nothing: the three macros are empty by default.

**Privileged instructions.** The writes of the status register (`move` to SR, `andi`, `ori` and
`eori` to SR), `stop`, `reset`, `trap #n` and `rte` are
emitted as `fd_system(s, va, next, FD_SYS_..., operand); if (s->ra != next) return;`. The host
does what the instruction does (the swap of the stack pointers when the supervisor bit changes,
the exception frame) and leaves in `s->ra` the address execution goes on at: `next` to continue,
any other to leave the function as a non-local return does. `rte` is the hook followed by a
return: the host pops the frame. The operand is a constant, a register or a word of memory read
in the instruction's addressing mode (`move (a0)+,sr` reads it and steps `a0`); an indexed mode
stays an `fd_unknown`. The kinds are in `fd_recomp.h`. The moves of the user stack pointer
(`move An,usp`, `move usp,An`) and `movec` to and from `usp` and `vbr` are not hooks: they are
translated, as moves of registers of the state.

**Time and interrupts.** `FD_TICK(va, cost)` is emitted between two machine instructions, before
the one at `va`, once for each run of instructions that start in the same block; `cost` is four
for each word of those instructions, the time the 68000 takes to fetch them (a host adds what the
data accesses cost in `fd_load` and `fd_store`). A host advances its clock there and delivers an
interrupt between two instructions: it pushes the frame, calls the handler through
`fd_dispatch`, and the handler's `rte` returns to it.

**Hooked functions.** `--hooks FILE` (`RecompOptions::hooks`) lists addresses of functions the host
stands for: each is emitted as `FD_ENTER(va); fd_hook(s, va);` in place of its code. An address no
function starts at is refused.

**Code that changes.** `--function-table` (`RecompOptions::function_table`) appends
`fd_code_ranges[]`, `fd_functions[]` and `fd_num_functions`: for each function its start, the runs
of bytes its blocks cover and the FNV-1a hash (64 bits) of those bytes in address order. With
them a host knows whether its memory still holds the code a function was translated from:

- `FD_ENTER(va)` is the first statement of the function that starts at `va`;
- `FD_RETURNED(va)` follows the check after each call and each `fd_system`: control came back
  into a function while other code ran, which may have written over it.

Both are statements in a `void` function, so a definition may return from it. The C of several
snapshots of one memory links into one program when each file is compiled with its own names
for `fd_dispatch` and the three tables (`-Dfd_dispatch=...`), the functions being `static`.

**Operands the program rewrites.** A snapshot may name *volatile* bytes (IMAGE.md, *Amiga memory
snapshots*). An operand whose extension words hold one is read from memory when the instruction
runs (M68K.md, *Operands read at run time*), the data byte of a `moveq` too, and those bytes are
left out of the function's runs and hash: one translation serves every value the program stores
there. A volatile byte anywhere else in an instruction (the rest of the operation word, a branch
displacement, a `movem` mask) is reported
with the operations not translated: `the program rewrites this instruction, outside an operand
that is read when it runs`.

## Checks

- `tests/recomp.rs` (fd-pipeline), on snapshots built by the test: the privileged instructions
  and `trap #n` reach the host with their kind and operand and execution goes on where the host
  says; the ticks of each block and their costs; a hooked function and the `FD_RETURNED` after
  its call; the table's hashes against the bytes; an operand named volatile follows the memory
  (`105 1077`) where the same code without the range keeps the snapshot's constant (`105 105`).
- `tests/recomp.rs` (fd-pipeline): the `calc` fixture recompiled, built with the host `cc` and run
  (`max`, `sum` over an array, recursive `fact`, `clamp`, a caller storing through a pointer; the
  stack pointer must come back exactly); the `prog` fixture executed from its own relocated
  image; the same C compiled by `clang --target=wasm32 -c` (an object: there is no wasm linker in
  the toolchain used here, so the linking step is not exercised; *Linking to WebAssembly* below
  says what the object needs from the compiler runtime: nothing).
- `tests/recomp.rs` (fd-pipeline): an `fmovem.x fp0-fp1,-(a7)` followed by `fmovem.x (a7)+,fp2-fp3`
  (the lifter's 80-bit `getreg`, `extract`, `concat` and `setreg`): memory holds the word, the zero
  pad word and the mantissa of each register, `fp2` and `fp3` come back equal to `fp0` and `fp1`, and
  the offsets of `r`, `ra` and `user` in `fd_state` are what they were (`w` after them).
- `tests/recomp_wide.rs` (fd-pipeline), the values of 65 to 128 bits. 2,074 small functions of
  hand-written IR (a made-up instruction set whose registers have every width the tests need:
  1, 8, 16, 24, 32, 40, 64, 65, 72, 80, 88, 96, 120, 127, 128 bits), one per operation and width
  (the list in *Registers and values of 65 to 128 bits*, with shift counts of 8, 32, 64, 128 and the
  value's own width, every comparison, every conversion between widths across the 64-bit
  boundary, every offset of `extract` and `insert`, every split of `concat`, constants of both
  halves, expression chains, a value alive across blocks, a register written twice), run by
  the interpreter and, as C, by the host `cc` at `-O0`, `-O1` and `-O2` on 24 states each (zero, all
  ones, the sign bit, the halves around bit 64, random bits; 48,741 runs): every register the
  function names is compared in both halves, with no mismatch. A few results are worked out by
  hand and checked against both: the 64 x 64 -> 128 product of `mulu.l` and `muls.l`
  (`(2^64-1)^2`, `(2^32+1)^2`, `2^63 * 2`, `-2^63 * 2`), shifts of an 80-bit value by 0, 1, 63, 64, 79, 80
  and 200, comparisons across bit 64 and of an 80-bit sign. Negative controls (the same comparison on
  C that has been broken must report mismatches): the carry of an add that does not cross the halves
  (`+` as `^`), a shift of 64 done as 0, rotate left as right, `mulhiu` as `mulhis`, an inverted
  carry, `clz` as `ctz`, the sign extension of 64 bits done as a zero extension, a signed compare done
  unsigned, a wide register read cut to its low half. Division and remainder at 128 bits, a 128-bit
  load and store, a 256-bit value and a lane-wise operation are checked to be reported as not
  translated. The C of the whole file is built for `wasm32` at `-O0`, `-O1`, `-O2` and `-Os`, and
  the object must name no `__multi3`, `__ashlti3`, `__lshrti3`, `__ashrti3`, `__udivti3` or
  `__umodti3` (an undefined function is an import, so its name is in the object; the check is seen to
  bite: a product, a variable shift and a division of two `unsigned __int128` do name `__multi3`,
  `__ashlti3` and `__udivti3`). The C of the 45 Amiga fixtures, built the same way at the same four
  levels, imports only `fd_load`, `fd_store`, `fd_unresolved`, `fd_trap` and `fd_system`.
- `tests/recomp_fx.rs` (fd-pipeline), the `fd_fx_<fn>` helpers against `fd_ir::softx80`, bit for bit
  (value and exception byte), for each of the 21 functions: 400,000 comparisons each (25,000 for each of
  the 16 combinations of FPCR bits 7-4, which is every rounding mode at every precision, the reserved
  precision 3 included, with random bits elsewhere in the word and above bit 80 of the operands), 8,400,000
  in all at `-O2`, then 80,000 each at `-O0` and 80,000 each with `-fsanitize=undefined` (every record is
  also an undefined-behaviour check on the C), no mismatch. Seeded (`Rng::stream`), streamed to the C
  program through its standard input. The operands (`tests/common/fx_operands.rs`) are drawn per class:
  zeros of every exponent, denormals (exponent 0, integer bit clear), pseudo-denormals (exponent 0,
  integer bit set), unnormals, infinities with and without the integer bit, quiet and signalling NaNs of
  every payload, normal numbers at the limits of extended, double and single (largest, smallest normal,
  first denormalized exponents), mantissas on, just above and just below a rounding tie of 24, 53 and 64
  bits (and of the denormalized grid), operands built for the function (a sum whose smaller operand is
  half a last place, a cancellation, a product or quotient whose exponent is next to a limit, exact
  quotients and perfect squares, integers and halves around 2^7, 2^15, 2^31, 2^63 for the conversions,
  binary32/64 bit patterns with exponent fields 0, 1, maximum), and random bits. Every flag of the
  exception byte that a function can raise is checked to occur in the expected results of that
  function (the test prints the counts). Negative controls: 26 breakages of the C text (the round-down
  and round-up rule inverted, round toward zero away, ties up, ties blind to the sticky bit, the sticky
  bit of the rounding, of a sum and of a quotient dropped, underflow only when inexact, overflow of the
  directed modes to infinity, a square root with an odd exponent taken as even, the root of a negative
  number not invalid, the quiet bit one place off, pseudo-denormals read as the x87 does, the sign of two
  zeros in `cmp`, the clamp of a negative `toi16`, the largest finite double, the 24-bit truncation of
  `fsglmul` cut at 28 bits, a product not renormalized, the sign of `fromi`, the half of an integer part, a
  binary32 denormal not normalized, `neg` of a denormal not flagged, `fsgldiv` truncating its operands, the sign
  of a NaN in `cmp`, the single precision ignored) are
  each seen by the function that uses the broken place.
- `tests/recomp_wide.rs` (fd-pipeline), the `fx` op through the emitter: 47 small functions of IR (each
  function alone with its result whole, then with the exception byte split from the value; a chain of
  two `fx` ops with the integer ops between them, a result used once and twice, a `cmp` feeding a
  `select`, `sext` and `zext` into `fromi` then `round` (`fmove.l` under a precision), constant operands,
  a result alive across blocks), 1,200 states each (56,400 runs) drawn with the same operand generator,
  run by the interpreter (`fd_ir::Interp`, which calls `softx80`) and, as the C the emitter writes, by the
  host `cc` at `-O0`, `-O1` and `-O2`: no mismatch. The calls of the wrong helper (add as sub, mul as
  sglmul, `toi8` as `toi16`) and `cmp` cut to 8 bits are seen. Its C is also built for `wasm32` at `-O0`,
  `-O1`, `-O2` and `-Os` with the wide cases' check (no `__multi3`, `__ashlti3`, ...); an object of
  every `fd_fx_<fn>` built that way (`clang --target=wasm32 -nostdlib -c`) has no undefined symbol but
  `__linear_memory` and `__stack_pointer`.
- On the Kickstart 3.1 ROM (local only; the output is never committed): 5,274 functions, about
  50 MB of C, emitted in under three seconds, byte-identical between two runs, 158 operations not
  translated; the file compiles without error with gcc and with `clang --target=wasm32 -c`.
  Compiling is not running: the ROM has not been executed.

- `tests/recomp_diff.rs` (fd-pipeline), the per-function differential test. The register-form IR
  that `Session::for_each_lifted` hands over (the very IR `recompile` gives the emitter) is run
  by the IR interpreter (`fd_ir::Interp`) and, as the C the emitter writes for it, natively, on the
  same seeded pseudo-random states: data registers drawn from small, edge and random values,
  address registers mostly in a small window (aligned or not, often aliasing one another),
  flags, and `sr_sys` and the other registers random. Memory is the same on both sides without a
  table: a byte nobody wrote reads as `Memory::background(seed, address)` (the C harness
  re-implements the hash), and the C keeps what it writes in an overlay. Compared at the end of
  each run: every register of 64 bits or fewer (flags included, exactly, so a slot left unmasked
  is a difference), how the run ended (return, trap and its kind, call or jump out of the function
  and its target), and every store, in order, with its address, width and value. The C harness defines
  `FD_TICK` as a budget of 4,000 basic blocks: a run beyond it is given up unless the
  interpreter finished the same run in fewer instructions than that (the C must then have too).
  A run stops where the function calls or jumps to another function (or to any address): in
  the interpreter every call site is made `noreturn` in a copy of the IR, in the C the functions
  are renamed `real_f_<hex>` and each old name is a stub that records the target and leaves the
  run, so a direct call, a call by `fd_dispatch`, a tail call (`FD_TAIL`) and an indirect jump
  all reach it. Registers and stores up to that point and the target are compared. The C pushes
  the return address before a call and the IR does not: the expectation built from the IR has the
  stack pointer lowered by an address and that push as its last store, with the address computed
  from the decoded instruction, so both are checked. `undef` is 0 in the C, so the interpreter's oracle answers 0.
  The registers of more than 64 bits (the FPU's, 80 bits) are compared too, in both halves: they
  are drawn from zero, all ones, a lone top bit and random halves, and the C harness sets and reads
  `st.w`. The inputs are the 45 Amiga fixtures (195 of their 196 functions, 96 states each; 113 before
  calls were compared; none has an FPU register), every instruction shape the m68k decoder accepts
  (one function per shape and per two kinds of extension words, plus 105 shapes of the FPU's `fmovem`
  with their register lists, which random extension words almost never reach: 7,838 compared of
  8,197, 32 states each, 60 of them with 80-bit values; `bcc` and `dbcc` laid out so both ways end in
  the function), and 6,000 random sequences of two to six such instructions, a third of them ending
  with a call or a jump (6,552 compared of 7,190, 24 states each, 155 with 80-bit values; here the
  emitter's dead-write and single-use rules act across instructions). The functions still skipped
  (359 of the shapes, 638 of the sequences) are the unknown effects (the host's: privileged
  instructions, `moves`, the FPU's transcendental functions, `fmovecr`, packed decimal, `fsave`, the MMU) and never a wide operation: before the
  wide values the lifter's only wide operations were in `fmovem`, which no shape reached. Negative controls: the same comparison on C whose additions are subtractions, on C where one
  helper is swapped for another (rotate left/right, arithmetic/logical shift, multiply as add, add
  overflow as sub overflow, inverted borrow and carry, `clz` as `ctz`, a store one byte off), on C
  where an 80-bit register is wrong (the exponent word taken one bit off, the two parts of a value
  joined one bit off, a wide register read that keeps its low 64 bits), and on C with a wrong call (return address pushed wrong, stack pointer off, a register changed just
  before the call, a wrong target by address or by name) must report mismatches.
  `FD_DIFF_IMAGES=path:path cargo test -p fd-pipeline --test recomp_diff the_images_named` runs the
  same comparison, 16 states each, on any image (a ROM or a program kept outside the repository; only
  counts are printed): on the Kickstart 3.1 ROM 5,119 of 5,160 functions compared, 79,692 runs, and on the 1.3 ROM
  2,752 of 2,782, 42,759 runs: no mismatch (measured after the FPU arithmetic was lifted; 8 of the 3.1 functions
  hold values wider than 64 bits).
  Limits: only the code up to the first call or jump out of the function is compared, not what
  the callee does or what runs after it (the check after the call, the registers the callee
  leaves); library calls (`fd_lib_call`, only with `--fd-dir`) are not exercised, their hook gets
  names and not the target address; no host effect (`fd_system`), nothing the emitter does not translate (what is
  not: the FPU instructions the lifter keeps as unknown effects, and a division wider than 64 bits); IR operations the m68k
  lifter never writes are not exercised (`mulhi`, `umin`/`umax`/`smin`/`smax`, `ctz`, `popcnt`,
  `bswap`, `parity`, `neg`, `switch`, `unreachable`); the states are random, so a rarely taken path (an exact
  overflow, a particular condition) is reached by chance; the host `cc` at `-O1` only.

With `--embed-image` (`Session::recompile_with(true)`) the C also holds the image's initial memory,
relocations applied: `fd_segments[]` (address, size, bytes), `fd_num_segments` and the entry point
`fd_entry`. A host copies the segments into its memory and calls `fd_dispatch(fd_entry)`: the result
is one self-contained program (`tests/recomp.rs` does it for the `prog` fixture; a 25 KB Hunk CLI
tool of 1995 with 337 functions became a 1.3 MB static Linux executable that needs no Amiga file).

A library call is a call to `base - n`, an address no function starts at, so it reaches
`fd_unresolved` with that address (the base is a run-time value, so the host cannot tell which
library it was): a host that stands for `exec.library` and `dos.library` implements the few routines
a program calls in a `switch` over the offset (a small Linux host did that for a 1995 freeware Hunk
tool: its recompiled C, built with gcc, ran and produced the same bytes as `sed`; the program and the
host are local and not part of the repository).

**With `--fd-dir DIR`** the calls and tail jumps that the `.fd` files name (M68K.md, *Library
calls*, the same sites the decompiled text names) are emitted as
`fd_lib_call(s, "dos.library", "Open", 30);` in place of the dispatch: the host switches on the
library and function names, or on the vector within a library, instead of an address. The call
pushes its return address as any call does; the hook stands for the callee and ends with
`fd_host_return(s)` (a tail jump is the hook followed by a return). A call whose library is not
told stays an `fd_dispatch` and reaches `fd_unresolved`, so a host keeps both hooks. The library
string is the one the `.fd` file's name gives (`dos_lib.fd` is `dos.library`); nothing checks that
the program meant that library, the evidence is the same as in the text (`likely`). Without the
option the C is the same as before apart from the declaration of the hook in the runtime header.
`crates/fd-pipeline/tests/recomp.rs` (`a_named_library_call_reaches_the_hook_with_its_names`) is a
host that prints `dos.library Open 30` and returns a value in `d0`.

Two larger freeware ports were recompiled the same way and compared with a native build of the same
sources (programs, hosts and outputs are local): GNU `bc` 1.07.1 (318 functions; 400 random
programs, 3,292 output lines, byte-identical with the system `bc`) and the amiport build of Lua 5.4.7
(1,110 functions, 83 computed-goto handlers; scripts covering the standard libraries, coroutines,
`pcall`, metamethods, file I/O and error messages print what the native build prints, apart from
table and function addresses and the wrap of the 32-bit integer; `gcc -O2` is needed, as the
handlers tail-call each other). Both programs' own behaviour is kept where it differs from the
Linux build (libnix reads `*` as an escape in the command line, so `-e 'k*2'` is not `k*2`).

## Not done

- The 158 operations of the ROM that are not translated (counted before `fd_system`) are
  instructions the lifter keeps as `unknown` (privileged, coprocessor, cache and MMU control);
  those that did not become an `fd_system` (`movec`, `moves`, the coprocessor, cache and MMU
  control, a privileged instruction with an indexed operand) stop the program at run time.
- The floating-point registers are 80 bits and the emitter translates them (`fd_state::w`): the `fmovem`
  of data registers (exact in the lifter) is C, and so is the IR op `fx` (the 68881's exact 80-bit
  arithmetic, *The extended-precision float op `fx`*). What the lifter turns into `fx` is the lifter's
  business (M68K.md): an FPU instruction it still keeps as `unknown` reaches `fd_unknown` (or the host).
  The lifter turns the 68881/2 moves, arithmetic and conditionals into `fx` (M68K.md, *The FPU*); what it keeps as
  `unknown` is `fmovecr`, the transcendental functions, `frem`/`fmod`/`fscale`/`fgetexp`/`fgetman`, packed
  decimal, `fsave`/`frestore` and the MMU.
- Not translated on values of more than 64 bits: `udiv`, `urem`, `sdiv` and `srem` (the C `/` and `%` on an
  `unsigned __int128` call `__udivti3` and `__umodti3`, which the C needs from the compiler runtime
  and a freestanding wasm32 link does not have: measured by `clang --target=wasm32 -O0` and `-O1`), for
  `load` and `store` (the lifter splits a wide transfer into 64-bit ones; `fmovem` does), the
  saturating operations and the binary32/binary64 float ones on wide values (`fx` itself is translated), values wider than 128 bits, and lane-wise
  operations: each is an `fd_unknown` that names the operation. Nothing of the m68k lifter reaches
  them today.
- The per-function differential test (*Checks*) leaves out the host's unknown effects and the
  operations the emitter does not translate, stops at the first call or jump out of the function,
  and does not exercise `fd_lib_call`: the code after a call (the check of `s->ra`, the `longjmp`
  resume points) and what a callee does are compared only through whole programs.
- A host for the ROM: the memory map, the custom chips, the CIAs, interrupts and DMA. The plan
  treats it as a separate project.
- Self-modifying code and `SetFunction` patches: a patched vector goes through `fd_dispatch` only
  if its target was discovered; otherwise `fd_unresolved` is called. The C never follows code that
  changed: with `--function-table` a host can see that it did and translate again (*A host that is
  a machine*); an operand is read at run time only when a snapshot names it volatile.
  Code that patches the operands of its own instructions is found ahead of time:
  `fd_pipeline::patched_code(&session)` returns the bytes of discovered instructions that an
  instruction of the program stores to, as sorted, merged `(address, size)` ranges, for a host or a
  later pass to treat as data (`cargo run --release -p fd-pipeline --example patched_code -- IMAGE`
  prints them). It names an address by an absolute operand (`move.w d1,$3f7a0.l`) or by an address
  register that holds a constant in the same block (`lea` of an address, `movea.l #imm`, then a
  store through `(an)`, `(an)+`, `-(an)`, `d(an)`). A store through any other register, or an index,
  is not found. On the Kickstart 1.3, 2.0, 3.0, 3.1 and CD32 ROMs, the AROS ROM, the KickSlopStart
  ROM, another firmware ROM and the Lua 5.4 port it finds nothing; a demo's stages have a few
  ranges each (`move.w #imm` operands changed by the program).
- Linking to WebAssembly: measured on the object of `clang --target=wasm32 -nostdlib -c`, whose undefined
  functions are its imports (`wasm-objdump -x`, the names `env.*`). Before the wide values the multiply-high
  helpers imported `__multi3` at `-O1` and `-O2`, and the carry and multiply helpers `__multi3`,
  `__lshrti3` and `__ashrti3` at `-O0` (the `calc` fixture alone needed `__lshrti3` at `-O0`): the product
  and the shift of two `unsigned __int128` by a variable count are calls of the compiler runtime on
  a target with no 128-bit instructions, whatever the `unsigned __int128` is used for. They are now
  written on 64-bit halves (`fd_umul64` from 32-bit limbs, `fd_shl128` and its kin from 64-bit shifts),
  and the runtime header, every fixture's C and the C of `tests/recomp_wide.rs` import nothing but the
  host's hooks at `-O0`, `-O1`, `-O2` and `-Os`. A constant shift of an `unsigned __int128` (`>> 64`, to take
  the high half) and its addition, subtraction, comparison and bitwise operations are inline. The link
  itself is not exercised (no wasm linker here).
