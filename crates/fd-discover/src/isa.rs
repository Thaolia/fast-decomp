//! The instruction-set interface of discovery. Everything else in the crate is ISA-neutral;
//! [`crate::x86::X86`] is the one implementation (AArch64 would be the second).

use fd_core::EntryEncoding;
use fd_image::{FuncHint, Image};

/// What one instruction does to control flow.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Flow {
    /// Continues with the next instruction.
    Next,
    /// Direct call of the address.
    Call(u64),
    CallIndirect,
    /// Direct unconditional jump.
    Jump(u64),
    JumpIndirect,
    /// Direct conditional jump; the other successor is the next instruction.
    CondJump(u64),
    Return,
    Trap(Trap),
    /// Control leaves in a way discovery does not follow (far return, `iret`, `sysret`).
    Stop,
    /// The bytes do not decode.
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Trap {
    /// An undefined-instruction trap or a fail-fast interrupt: execution never continues.
    Undefined,
    /// A breakpoint or a privileged instruction: a debugger may resume after it, so it does not
    /// prove that a function never returns.
    Break,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Step {
    /// Length in bytes; 0 for [`Flow::Invalid`].
    pub len: u32,
    pub flow: Flow,
}

/// A decoder positioned in one executable range.
pub(crate) trait Cursor {
    /// Moves to byte `offset` of the range.
    fn seek(&mut self, offset: usize);
    /// Decodes the instruction at the current position and moves past it.
    fn step(&mut self) -> Step;
    /// For the indirect call or jump just decoded: the address of its memory operand when that
    /// address is a constant (`[rip+disp]`, `[abs]`).
    fn constant_slot(&self) -> Option<u64>;
    /// For the indirect call or jump through a register just decoded: the constant address an
    /// earlier instruction of the straight-line decode since the last `seek` loaded the register
    /// from, with no write of it in between (`mov rdx, [rip+x]; call rdx`).
    fn register_slot(&self) -> Option<u64>;
    /// An address the instruction just decoded materialises as a value (`lea r, [rip+x]`; with
    /// `immediates`, also `mov`/`push` of an immediate).
    fn address_operand(&self, immediates: bool) -> Option<u64>;
    /// The address a jump to an absolute address names (m68k `jmp addr.l`): where a function that
    /// only jumps reach, a tail call, is entered. Not a value the code materialises.
    fn jump_operand(&self) -> Option<u64> {
        None
    }
    /// Whether the instruction just decoded is one that compiled user-mode code does not
    /// contain (port I/O, privileged and far-control instructions, a zero-byte `add`). Used only
    /// to reject low-confidence function candidates.
    /// `relaxed`: for a candidate where a linker places functions, an instruction small data
    /// decodes to but code has too is not suspicious (x86: `00 02`, `add [rdx], al`).
    /// `supervisor`: the image is a system's own code (a Kickstart ROM), where privileged
    /// instructions are what exception handlers and the dispatcher are made of (m68k: `rte`,
    /// `stop`, `move to sr`).
    fn suspicious(&self, relaxed: bool, supervisor: bool) -> bool;
    /// Whether the instruction just decoded is a branch to an odd address that the decoder does
    /// not follow (the m68k's 68000 model: the address error is all the taken edge does, so the
    /// graph has none, and a `bcc` has the flow of an instruction that goes on). A probe stops
    /// there as it does at a jump to an odd address, so that the code after the branch is not
    /// swept into the candidate it rejects.
    fn odd_branch(&self) -> bool {
        false
    }
    /// Whether the instruction just decoded holds a word that the family refuses or reads another
    /// way, and that the CPU model reads as it is (the m68k's 68000 and 68010 models: an index
    /// extension word with bit 8 or a scale set, which only the 68020 gives a meaning; no program
    /// for the model contains one). The instruction is valid for the model, so a path that
    /// reaches it goes on; for a candidate it is evidence of data (`suspicious`), and a probe
    /// stops before it, as it does at a word the family refuses, so that the data is not
    /// swept into the function that follows it.
    fn data_word(&self) -> bool {
        false
    }
    /// After [`step`](Cursor::step) returned [`Flow::Invalid`]: when the CPU takes an exception at
    /// the word (the m68k's 68000 model: line A, and the line F words nothing decodes), steps over
    /// it as a two-byte trap, marks it suspicious, and returns its length. The explorer uses it
    /// for the word wherever it stands in a path (it starts a path, which would otherwise have no
    /// block, or ends the block of the instructions before it); the scans of the gaps and
    /// pointers do not (their candidates stop at the word as at any invalid word, and where they
    /// resume is what it always was).
    fn step_over_exception(&mut self) -> Option<u32> {
        None
    }
    /// What the instruction just decoded does to the stack pointer, the frame register and the
    /// epilogue's scratch register; `None` when it changes none of them. Calls are `None`
    /// (premise P4: a call returns with the stack pointer where it was) unless they clobber the
    /// scratch register set earlier in the straight-line decode since the last `seek`.
    fn stack_op(&mut self) -> Option<StackOp>;
    /// The constant the first (`index` 0) or second (1) integer argument register of the
    /// image's convention for imports holds at the call or jump just decoded, when the
    /// straight-line decode since the last `seek` shows it (`mov edx, 1` with no write of the
    /// register since), and the address of the instruction the constant comes from: the fact
    /// holds only while no other path joins the code between that instruction and this one.
    /// For the calls whose argument decides whether they return (DISCOVERY.md, "noreturn").
    fn argument_constant(&self, _index: usize) -> Option<(u64, u64)> {
        None
    }
    /// Says that the call just decoded returned the constant `value` in the result register
    /// (`GetCurrentProcess`: the pseudo handle).
    fn set_result(&mut self, _value: u64) {}
}

/// The effect of one instruction on the stack pointer and the frame register (x86: `rbp`), for
/// the stack-depth analysis (`crate::depth`). Sizes are in bytes; the stack grows down.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum StackOp {
    /// The stack pointer moves down by `n` bytes (up when negative): push, pop, `sub`/`add`/`lea`
    /// of the stack pointer with a constant.
    Grow(i32),
    /// `pop` into the frame register: the stack pointer moves up by `n` bytes and the frame
    /// register gets a value from memory.
    PopFrame(i32),
    /// Frame register := stack pointer + `n`.
    SetFrame(i32),
    /// Stack pointer := frame register + `n`.
    FromFrame(i32),
    /// Stack pointer := frame register, then pop the 8-byte frame register (`leave`).
    Leave,
    /// Push the 8-byte frame register, frame register := stack pointer, stack pointer moves
    /// down by `n` (`enter n, 0`).
    Enter(i32),
    /// Push the 4-byte frame register, frame register := stack pointer, stack pointer moves
    /// down by `n` (`link a5,#-n`).
    Link(i32),
    /// Stack pointer := frame register, then pop the 4-byte frame register (`unlk a5`).
    Unlink,
    /// The frame register gets a value the analysis does not follow.
    ClobberFrame,
    /// Scratch register := stack pointer + `n` (x86: `lea r11, [rsp+n]`, which MSVC's epilogue
    /// restores the stack pointer from). The analysis follows the scratch register within a
    /// block only: it is unknown at every block start.
    SetScratch(i32),
    /// Stack pointer := scratch register (`mov rsp, r11`).
    FromScratch,
    /// The scratch register gets another value (any write of it, a call).
    ClobberScratch,
    /// The stack pointer gets a value the analysis does not follow.
    Lost,
    /// Not an instruction: the unwind tables say that the stack has grown by `n` bytes when
    /// the instruction at this address runs (an *anchor*, placed before that instruction's own
    /// effect).
    Anchor(i32),
}

/// One block of the straight-line chain that ends in an indirect jump (see [`Isa::resolve_jump`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChainBlock {
    pub start: u32,
    pub end: u32,
    /// How control goes from this block to the next one in the chain.
    pub exit: ChainExit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ChainExit {
    /// The conditional jump ending the block is taken.
    Taken,
    /// It is not taken.
    NotTaken,
    /// Fallthrough or unconditional jump.
    Plain,
}

/// A register fact that holds whenever control reaches the start of the chain.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RegFact {
    Unknown,
    /// Only the low `n` bits can be set (`n` < 64).
    Zext(u8),
    Const(u64),
}

/// The effect of one block on one register, for the forward must-analysis behind [`RegFact`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RegEffect {
    Keep,
    Set(RegFact),
}

/// What an indirect jump was proven to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum JumpProof {
    Table(TableProof),
    /// The target is one constant read from non-writable memory.
    Constant(u64),
    /// Not proven. `table_like` says a load from a table at a constant address feeds the target;
    /// `needs` is the set of registers (ISA numbering, bit per register) whose value at the
    /// chain start the proof was missing; `settled` says that no knowledge about earlier code
    /// can change the answer (the target is a pointer read from a location that is no table);
    /// `pointer` says that the target has the shape of a code pointer and of nothing a switch
    /// is made of (see `x86_tables`).
    Unresolved {
        table_like: bool,
        needs: u32,
        settled: bool,
        pointer: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TableProof {
    pub table_va: u64,
    pub entry: EntryEncoding,
    pub load_va: u64,
    pub targets: Vec<u64>,
    /// The code does not prove how many entries the table has: the selector is not checked (or
    /// only confined by a mask or a zero extension to more values than there are plausible
    /// entries), and the table was taken to end before the first implausible entry. Heuristic.
    pub truncated: bool,
    /// The bytes the table occupies, `(address, length)`: the target table, and for a two-level
    /// table the index table (`(0, 0)` otherwise).
    pub extent: [(u64, u64); 2],
    /// For a `truncated` table: the registers whose value at the start of the chain the
    /// selector depends on (what facts about them could bound it).
    pub needs: u32,
    /// The selector is the base register of the load, not its index (a register holds the table's
    /// address: `move.w 0(a1,d7.l),d0`).
    pub selector_base: bool,
}

/// What the prover may ask about the function it works on.
pub(crate) trait TargetCheck {
    /// Whether a jump-table target is acceptable: executable, decodable, not the start of
    /// another function. `strict` is set for a table whose bound is not proven by a guard: the
    /// target must then lie in the function's own stretch of code, on an instruction boundary
    /// of the straight decode from its entry.
    ///
    /// Whether tables without a proven bound are wanted at all is [`TargetCheck::unproven_tables`].
    fn plausible_target(&mut self, va: u64, strict: bool) -> bool;

    /// Where another jump table of the function is known to start after `table_va`: a table
    /// without a proven bound ends there at the latest.
    fn next_table(&self, table_va: u64) -> Option<u64>;

    /// Whether a table whose bound the code does not prove may be recovered from where its
    /// plausible entries end.
    fn unproven_tables(&self) -> bool;

    /// Whether `va` is the entry of a function that is entered by calls: not a fragment.
    fn function_entry(&self, va: u64) -> bool;
}

/// The alignment linkers give functions (COMDATs, sections of one function each).
pub(crate) const FUNCTION_ALIGN: u64 = 16;

pub(crate) trait Isa {
    type Cursor<'a>: Cursor;

    /// Whether code of this instruction set enters the middle of one of its own instructions by
    /// design (m68k: SAS/C skips an instruction with `cmpi.w #imm,d0` whose immediate is that
    /// instruction): such a jump target is a function entry of its own, overlapping the first.
    const OVERLAPPING_ENTRIES: bool = false;

    /// Whether code that only jumps reach, far from the rest of the jumper's code, is a function
    /// once something calls it or takes its address (m68k: no unwind records say where functions
    /// start, and a linker script puts a library routine anywhere, tail-called by its user), and
    /// whether a direct call settles what an earlier candidate verdict said (a routine that
    /// ends in a call whose callee is not yet known to never return decodes into data after it).
    const DETACHED_CODE_IS_CODE: bool = false;

    /// Whether a jump through a register with the stack where the routine found it is a tail call
    /// even when nothing says what the stack held at the routine's entry (a candidate found by
    /// the scan of the gaps or by a pointer): the depth is then taken from the routine's own
    /// first instruction, so a jump that follows pops of what the routine pushed is balanced,
    /// and one that pops the return address is not.
    const RELATIVE_POINTER_TAIL_CALLS: bool = false;

    /// Whether the instruction that returns from an exception (m68k `rte`) ends a function in any
    /// image, not only in a system's own code: a program installs handlers of its own (an interrupt
    /// level, a trap vector) and nothing calls them, and they end with it.
    const EXCEPTION_RETURN_ENDS_CODE: bool = false;

    /// Whether an instruction of this set may start at an odd address (m68k: never). No function
    /// starts at one, and a candidate function, found from a stored or loaded address and not
    /// from a call, that jumps to one is data that decodes by chance (a string kept in the code
    /// hunk).
    const ODD_ADDRESSES: bool = true;

    /// Whether a function that is called or named takes the place of a candidate of the scan of
    /// the gaps that starts inside the instruction it begins with (the bytes of the candidate are
    /// those of the instruction, read out of step). The call or the name is evidence of the
    /// entry; the candidate is only code that decoded, and with both the function has no first
    /// instruction and is not found. The m68k's models before the 68020 do it: their scan, which
    /// reads data as the brief index format, accepts such candidates (the default model's output
    /// is not changed).
    const CALLED_FUNCTION_BEATS_GAP_CANDIDATE: bool = false;

    /// Whether the scan of the gaps, after rejecting a probe that starts on a zero word, probes two
    /// bytes on and keeps that candidate when it decodes cleanly (m68k: the zero word between two
    /// functions, which is padding and not code; the models before the 68020 do it, the default
    /// model's output is not changed).
    const RETRY_BEHIND_ZERO_WORD: bool = false;

    /// The length of an instruction that is a stub by itself, a jump to an absolute address (m68k
    /// `jmp abs.l`: 6), when the code it jumps to stays a function of its own after the scan of the
    /// gaps found the stub; `0` for none. The models before the 68020 only: the default model's
    /// output is not changed.
    const JUMP_STUB_LEN: u32 = 0;

    /// Whether `bytes`, the start of a candidate, begin like data and no function: the retry of the
    /// scan behind a zero word is not taken there (m68k: an operation word `00xx`, the `ori` that
    /// the high word of a pointer or a small number decodes to).
    fn starts_like_data(_bytes: &[u8]) -> bool {
        false
    }

    /// Whether, in an image without relocations, an address taken from data or code is a function
    /// only when padding or a byte some function owns comes just before it (x86: `int3`, `nop`,
    /// `ret`, the zeros between functions). An instruction set whose functions follow each other
    /// without any (m68k: `rts` is the last word of one and the next begins at once) does not
    /// have this rule.
    const PADDING_BEFORE_ABSOLUTE_CANDIDATES: bool = true;

    /// Whether `bytes` start with a string (text kept in the code hunk, after a call that does
    /// not return). Never for the instruction sets that keep their strings elsewhere.
    fn text_at(_bytes: &[u8]) -> bool {
        false
    }

    /// A cursor over `bytes`, which are loaded at `va`.
    fn cursor<'a>(bytes: &'a [u8], va: u64) -> Self::Cursor<'a>;

    /// Length of the padding at the start of `bytes` (trap fill, no-ops, zero bytes); 0 when
    /// the bytes do not start with padding.
    fn padding_len(bytes: &[u8]) -> usize;

    /// Whether `before`, the byte in front of an address aligned to [`FUNCTION_ALIGN`], is the
    /// trap fill a linker puts between functions (x86: `int3`, which MSVC's linker and LLVM's
    /// write; compilers align the jump targets inside a function with no-ops, if at all).
    fn is_function_fill(before: u8) -> bool;

    /// Whether `bytes`, which [`Isa::padding_len`] counts as padding, is the no-op a hot-patchable
    /// function starts with (MSVC `/hotpatch`: x86-64 `66 90`, so that the first instruction is
    /// at least two bytes long). Padding only where it does not follow function fill.
    fn is_hotpatch_nop(bytes: &[u8]) -> bool;

    /// Calls `found(thunk offset, slot address)` for every position in `from..to` of `bytes`
    /// (loaded at `va`) that holds the encoding of a jump through a constant memory slot, and
    /// for the start of a landing-pad marker directly before one. Positions are not known to be
    /// instruction starts; the caller keeps those whose slot is an import.
    fn scan_slot_jumps(bytes: &[u8], va: u64, from: usize, to: usize, found: &mut dyn FnMut(usize, u64));

    /// Proves what the indirect jump ending the last block of `chain` does. `chain` is a path:
    /// each block is the only predecessor of the next. `code` gives the bytes of a block, `facts`
    /// the register facts at the start of the first block.
    fn resolve_jump<'a>(
        image: &Image,
        code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
        chain: &[ChainBlock],
        facts: &dyn Fn(u8) -> RegFact,
        check: &mut dyn TargetCheck,
    ) -> JumpProof;

    /// The effect of the block `bytes` (loaded at `va`) on register `reg`. `win64` selects the
    /// registers a call preserves.
    fn block_effect(bytes: &[u8], va: u64, reg: u8, win64: bool) -> RegEffect;

    /// What an unwind record says about the stack: `(offset, depth)`, the stack has grown by
    /// `depth` bytes since the function was entered when the instruction at `offset` from the
    /// range's start runs (the end of the prologue; 0 for a record whose frame exists before
    /// its first instruction, `FRAME_AT_START`). `None` when the record does not say it exactly.
    fn unwind_depth(image: &Image, hint: &FuncHint) -> Option<(u32, i32)>;

    /// What the code of a function that is one block ending in a tail call does, when it only
    /// forwards to another function (`bytes` is that block, at `va`).
    fn thunk_shape(bytes: &[u8], va: u64) -> Option<crate::program::Thunk>;
}
