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

The machine state is `fd_state { uint64_t r[FD_NREGS]; void *user; }`: one slot per IR register
(`d0` is 0, `sp` is 15, the flags have slots too). A function is `static void f_<hex>(fd_state *s)`.
Each IR value is a `uint64_t` holding the value zero-extended to its width, masked after
each operation, exactly as `fd_ir::eval_small` keeps it; the emitter's operation table mirrors that
function, so the IR interpreter is the specification. A value is a local (`v12`) only when it must
be: a constant is written where it is used, a pure value (arithmetic, comparison, extension, bit
field) read once by the next instruction that uses it in its block is an expression there, and a
read of a register (`s->r[0]`) used once is too, when nothing writes that register or calls out
in between. What nothing reads is not emitted.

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

## What the embedder provides

| Hook | Called for |
|---|---|
| `fd_load(s, addr, bytes)`, `fd_store(s, addr, bytes, value)` | every memory access, in the instruction set's byte order |
| `fd_unknown(s, va, what)` | an operation the emitter cannot translate (counted, see below) |
| `fd_trap(s, va, kind)` | the IR's `trap`/`trapif`, unreachable code |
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
  the toolchain used here, so the linking step is not exercised).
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
  The inputs are the 45 Amiga fixtures (195 of their 196 functions, 96 states each; 113 before
  calls were compared), every instruction shape the m68k decoder accepts (one function per shape
  and per two kinds of extension words, 7,588 compared of 8,092, 32 states each; `bcc` and `dbcc`
  laid out so both ways end in the function), and 6,000 random sequences of two to six such
  instructions, a third of them ending with a call or a jump (6,126 compared of 7,186, 24 states
  each; 4,961 of 6,014 before calls were compared; here the emitter's dead-write and single-use
  rules act across instructions). Negative controls: the same comparison on C whose additions are subtractions, on C where one
  helper is swapped for another (rotate left/right, arithmetic/logical shift, multiply as add, add
  overflow as sub overflow, inverted borrow and carry, `clz` as `ctz`, a store one byte off), and on
  C with a wrong call (return address pushed wrong, stack pointer off, a register changed just
  before the call, a wrong target by address or by name) must report mismatches.
  `FD_DIFF_IMAGES=path:path cargo test -p fd-pipeline --test recomp_diff the_images_named` runs the
  same comparison, 16 states each, on any image (a ROM or a program kept outside the repository; only
  counts are printed): on the Kickstart 3.1 ROM 5,110 of 5,160 functions compared, 79,552 runs, and on the 1.3 ROM
  2,751 of 2,782, 42,729 runs: no mismatch.
  Limits: only the code up to the first call or jump out of the function is compared, not what
  the callee does or what runs after it (the check after the call, the registers the callee
  leaves); library calls (`fd_lib_call`, only with `--fd-dir`) are not exercised, their hook gets
  names and not the target address; no host effect (`fd_system`), nothing the emitter does not translate (the FPU and the
  64-bit multiply and divide, which the lifter writes in wide types); IR operations the m68k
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
- The floating-point registers are 80 bits and the emitter stops at 64: the `fmovem` of data registers
  (exact in the lifter) and every FPU arithmetic instruction (an `unknown` in the lifter) reach
  `fd_unknown`. The Kickstart 3.1 ROM has 41 FPU instructions in 12 functions. The reasons the arithmetic is not lifted are in M68K.md
  (*Limits and next steps*).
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
- Linking to WebAssembly: `__int128` is used by the multiply-high and carry helpers, which needs
  the compiler runtime (`__multi3` and friends) at link time on wasm32.
