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
