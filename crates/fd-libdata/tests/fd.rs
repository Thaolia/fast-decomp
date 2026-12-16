//! The `.fd` parser, on small hand-written files.

use fd_libdata::fd::{self, Func};

const SAMPLE: &str = "\
* a comment
##base _SampleBase
##bias 30
##public
Open(name,accessMode)(d1,d2)
Close(file)(d1)
##private
Hidden()()
##public
Read(file,buffer,length)(d1/d2/d3)
Copy(src,dst,len)(a0/a1/d0)
##end
";

fn names(file: &fd::FdFile) -> Vec<(&str, u32)> {
    file.funcs.iter().map(|f| (f.name.as_str(), f.lvo)).collect()
}

#[test]
fn offsets_start_at_the_bias_and_grow_by_six() {
    let file = fd::parse(SAMPLE);
    assert_eq!(file.base, "_SampleBase");
    assert_eq!(
        names(&file),
        [("Open", 30), ("Close", 36), ("Hidden", 42), ("Read", 48), ("Copy", 54)],
        "{:?}",
        file.warnings
    );
    assert!(file.warnings.is_empty(), "{:?}", file.warnings);
}

#[test]
fn registers_follow_the_declaration_order_whatever_the_separator() {
    let file = fd::parse(SAMPLE);
    let open = file.at(30).expect("Open");
    assert_eq!(open.params, [("name".to_string(), 1), ("accessMode".to_string(), 2)]);
    let read = file.by_name("Read").expect("Read");
    assert_eq!(read.params.iter().map(|p| p.1).collect::<Vec<_>>(), [1, 2, 3]);
    let copy = file.by_name("Copy").expect("Copy");
    assert_eq!(copy.params.iter().map(|p| p.1).collect::<Vec<_>>(), [8, 9, 0], "a0 is 8, a1 is 9");
}

#[test]
fn private_entries_keep_their_offsets_and_are_marked() {
    let file = fd::parse(SAMPLE);
    let flags: Vec<(&str, bool)> = file.funcs.iter().map(|f| (f.name.as_str(), f.private)).collect();
    assert_eq!(
        flags,
        [("Open", false), ("Close", false), ("Hidden", true), ("Read", false), ("Copy", false)]
    );
}

#[test]
fn a_function_without_arguments_has_no_parameters() {
    let file = fd::parse("##bias 6\nForbid()()\n");
    assert_eq!(file.funcs, [Func { name: "Forbid".into(), lvo: 6, params: vec![], private: false }]);
}

#[test]
fn a_bias_directive_in_the_middle_moves_the_next_offset() {
    let file = fd::parse("##bias 30\nA()()\n##bias 60\nB()()\nC()()\n");
    assert_eq!(names(&file), [("A", 30), ("B", 60), ("C", 66)]);
}

#[test]
fn upper_case_registers_ranges_and_carriage_returns_are_tolerated() {
    let file = fd::parse("##bias 6\r\nF(a,b,c)(D0,A0-A1)\r\n");
    let f = file.by_name("F").expect("F");
    assert_eq!(f.params.iter().map(|p| p.1).collect::<Vec<_>>(), [0, 8, 9], "{:?}", file.warnings);
}

#[test]
fn a_bad_line_is_reported_and_its_offset_is_still_spent() {
    let file = fd::parse("##bias 6\nA()()\nB(x,y)(d0)\nnot an entry\nC()()\nD(x)(a7)\nE()()\n");
    // `B` names two arguments and one register, `D` asks for the stack pointer: both dropped,
    // each still occupying its vector. The line that is no entry occupies none.
    assert_eq!(names(&file), [("A", 6), ("C", 18), ("E", 30)]);
    assert_eq!(file.warnings.len(), 3, "{:?}", file.warnings);
    assert!(file.warnings[0].starts_with("line 3:"), "{:?}", file.warnings);
}

#[test]
fn a_file_without_a_base_or_a_bias_starts_after_the_four_standard_vectors() {
    // A library's open, close, expunge and reserved vectors take -6 to -24.
    let file = fd::parse("A()()\n");
    assert_eq!(file.base, "");
    assert_eq!(names(&file), [("A", 30)]);
}

/// A file laid out as the NDK's are, written here from the conventions (never copied from one):
/// banner and section comments, `##base`, `##bias`, `##public`/`##private`, upper-case registers,
/// slash and comma separated lists, an entry with no argument, and a second `##bias` that jumps
/// back to a lower offset (the next entries are taken at the new bias; two entries can then share
/// a vector, and `at` answers the first).
const NDK_LAYOUT: &str = "\
*
* A made-up layout in the NDK's style.
*
*--- functions in V36 or higher (distributed as Release 2.0) ---
##base _DOSBase
##bias 30
##public
Open(name,accessMode)(D1/D2)
Close(file)(D1)
Read(file,buffer,length)(D1/D2/D3)
##private
InternalLoadSeg(fh,table,funcarray,stack)(D0/A0/A1/A2)
##public
OpenLibrary(libName,version)(a1,d0)
CreateNewProc(tags)(d1)
Forbid()()
##bias 36
Duplicate(a,b)(d0,d1)
##end
";

#[test]
fn a_file_in_the_layout_of_the_ndk_is_read_with_its_conventions() {
    let file = fd::parse(NDK_LAYOUT);
    assert!(file.warnings.is_empty(), "{:?}", file.warnings);
    assert_eq!(file.base, "_DOSBase");
    assert_eq!(
        names(&file),
        [
            ("Open", 30),
            ("Close", 36),
            ("Read", 42),
            ("InternalLoadSeg", 48),
            ("OpenLibrary", 54),
            ("CreateNewProc", 60),
            ("Forbid", 66),
            ("Duplicate", 36),
        ]
    );
    let regs = |name: &str| file.by_name(name).expect(name).params.iter().map(|p| p.1).collect::<Vec<_>>();
    assert_eq!(regs("Open"), [1, 2], "d1, d2");
    assert_eq!(regs("InternalLoadSeg"), [0, 8, 9, 10], "d0, a0, a1, a2");
    assert_eq!(regs("OpenLibrary"), [9, 0], "a1, d0: the order of the entry, not of the registers");
    assert_eq!(regs("CreateNewProc"), [1]);
    assert_eq!(regs("Forbid"), [] as [u8; 0]);
    let private: Vec<&str> = file.funcs.iter().filter(|f| f.private).map(|f| f.name.as_str()).collect();
    assert_eq!(private, ["InternalLoadSeg"]);
    // `##end` stops nothing, and a bias that went back leaves two entries at 36: the first wins.
    assert_eq!(file.at(36).map(|f| f.name.as_str()), Some("Close"));
    assert_eq!(file.by_name("Duplicate").map(|f| f.lvo), Some(36));
}

/// A value wider than a register, a `double`, is passed in two (the math libraries' `.fd` files list
/// `Log(parm)(d0/d1)`): the entry has more registers than arguments, and each register is read
/// whatever the arguments are named. Fewer registers than arguments stays an error.
#[test]
fn an_argument_that_takes_two_registers_is_read() {
    let file = fd::parse(
        "##bias 30\nLog(parm)(d0/d1)\nPow(exp,arg)(d2/d3,d0/d1)\nSincos(cosptr,parm)(d2/d0/d1)\nBad(a,b,c)(d0/d1)\n",
    );
    assert_eq!(file.warnings.len(), 1, "only `Bad` has fewer registers than arguments: {:?}", file.warnings);
    assert!(file.warnings[0].starts_with("line 5:"), "{:?}", file.warnings);
    let regs = |name: &str| file.by_name(name).map(|f| f.params.iter().map(|p| p.1).collect::<Vec<_>>());
    assert_eq!(regs("Log"), Some(vec![0, 1]));
    assert_eq!(regs("Pow"), Some(vec![2, 3, 0, 1]));
    assert_eq!(regs("Sincos"), Some(vec![2, 0, 1]));
    // the offsets of the entries after are unaffected
    assert_eq!(file.by_name("Sincos").map(|f| f.lvo), Some(42));
}
