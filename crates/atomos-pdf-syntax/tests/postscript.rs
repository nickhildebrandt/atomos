// SPDX-License-Identifier: Apache-2.0

//! The PostScript lexer that `CMap` files and Type 4 functions share: every
//! token of the PostScript Language Reference (third edition, section
//! 3.2), the bounds of its numbers (Appendix B) and of the nesting of its
//! procedures, the errors by their byte offsets, a `ToUnicode` `CMap` and
//! Type 4 bodies from ISO 32000-2 lexed to the tokens the specification
//! gives them, and two properties: any bytes are lexed to an end, and any
//! tokens written as text lex back to themselves.
//!
//! The tests ported from upstream hayro-postscript (commit abc33a272)
//! keep their inputs; their expectations follow atomos's lexer where it
//! differs: integers of 32 bits, strings checked when they are lexed,
//! procedures lexed whole.

use atomos_budget::{Budget, Cancellation, Limits, Resource, Stop};
use atomos_pdf_syntax::postscript::{Error, Lexer, NESTING, Number, Token};
use proptest::prelude::*;

/// A token as a test compares it: names by how they were written,
/// strings decoded, procedures by their tokens.
#[derive(Debug, Clone, PartialEq)]
enum Lexed {
    Integer(i32),
    Real(f64),
    Executable(Vec<u8>),
    Literal(Vec<u8>),
    Immediate(Vec<u8>),
    String(Vec<u8>),
    Procedure(Vec<Lexed>),
}

/// A budget without limits: the lexer's work and a string's bytes
/// counted, never refused.
fn unlimited() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// `token` as a test compares it; a procedure's tokens lexed again.
fn lexed(token: Token<'_>) -> Lexed {
    match token {
        Token::Number(Number::Integer(value)) => Lexed::Integer(value),
        Token::Number(Number::Real(value)) => Lexed::Real(value),
        Token::Name(name) if name.is_immediate() => Lexed::Immediate(name.as_bytes().to_vec()),
        Token::Name(name) if name.is_literal() => Lexed::Literal(name.as_bytes().to_vec()),
        Token::Name(name) => Lexed::Executable(name.as_bytes().to_vec()),
        Token::String(string) => Lexed::String(
            string
                .decode(&unlimited())
                .expect("no budget refuses")
                .to_vec(),
        ),
        Token::Procedure(procedure) => Lexed::Procedure(
            all(procedure.tokens(&unlimited()))
                .expect("a procedure's tokens lex again without error"),
        ),
    }
}

/// Every token `lexer` gives, to the end or the first error.
fn all(mut lexer: Lexer<'_>) -> Result<Vec<Lexed>, Error> {
    let mut tokens = Vec::new();
    while let Some(token) = lexer.read()? {
        tokens.push(lexed(token));
    }
    Ok(tokens)
}

/// Every token of `input`.
fn lex(input: &[u8]) -> Result<Vec<Lexed>, Error> {
    all(Lexer::new(input, &unlimited()))
}

/// The one token of `input`.
fn one(input: &[u8]) -> Lexed {
    let mut tokens = lex(input).expect("the input lexes");
    assert_eq!(tokens.len(), 1, "one token in {input:?}");
    tokens.remove(0)
}

fn integer(value: i32) -> Lexed {
    Lexed::Integer(value)
}

fn real(value: f64) -> Lexed {
    Lexed::Real(value)
}

fn executable(bytes: &[u8]) -> Lexed {
    Lexed::Executable(bytes.to_vec())
}

fn literal(bytes: &[u8]) -> Lexed {
    Lexed::Literal(bytes.to_vec())
}

fn immediate(bytes: &[u8]) -> Lexed {
    Lexed::Immediate(bytes.to_vec())
}

fn string(bytes: &[u8]) -> Lexed {
    Lexed::String(bytes.to_vec())
}

fn procedure(tokens: Vec<Lexed>) -> Lexed {
    Lexed::Procedure(tokens)
}

/// The executable names of the words of `text`, in order.
fn words(text: &str) -> Vec<Lexed> {
    text.split_whitespace()
        .map(|word| executable(word.as_bytes()))
        .collect()
}

// Section 3.2.1: white space and the end of the input.

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.1, Table 3.1: the six
/// white-space characters).
#[test]
fn each_white_space_character_separates_two_tokens() {
    assert_eq!(
        lex(b"1\x002\t3\n4\x0c5\r6 7\r\n8"),
        Ok((1..=8).map(integer).collect())
    );
}

/// Verifies: REQ-PDF-15. Technique: equivalence partitioning. Oracle:
/// specification (PostScript Language Reference sections 3.2.1 and 3.2.2:
/// white space and comments are no tokens).
#[test]
fn input_of_only_trivia_ends_at_its_last_byte() {
    for input in [
        &b""[..],
        b"   ",
        b"% only a comment\n",
        b"% unended comment",
    ] {
        let mut lexer = Lexer::new(input, &unlimited());
        assert_eq!(lexer.read(), Ok(None), "{input:?}");
        assert_eq!(lexer.offset(), input.len(), "{input:?}");
        assert_eq!(lexer.read(), Ok(None), "and stays at its end: {input:?}");
    }
}

// Section 3.2.2: comments.

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.2: a comment runs from `%`
/// to the end of its line, delimiters included).
#[test]
fn a_comment_runs_to_the_end_of_its_line() {
    assert_eq!(
        lex(b"% comment\n42 % another\r/Name%(){}<>[]/ tail"),
        Ok(vec![integer(42), literal(b"Name")])
    );
}

// Section 3.2.3: numbers.

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.3, its examples of integers).
#[test]
fn signed_and_unsigned_integers_read_as_integers() {
    assert_eq!(
        lex(b"123 -98 43445 0 +17"),
        Ok(vec![
            integer(123),
            integer(-98),
            integer(43445),
            integer(0),
            integer(17)
        ])
    );
}

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.3, its examples of reals,
/// and the forms its grammar adds: a sign before a point, a signed
/// exponent).
#[test]
fn reals_read_in_every_form_of_the_grammar() {
    assert_eq!(
        lex(b"-.002 34.5 -3.62 123.6e10 1.0E-5 1E6 -1. 0.0 1.e5 +.5 1e+2"),
        Ok(vec![
            real(-0.002),
            real(34.5),
            real(-3.62),
            real(123.6e10),
            real(1.0e-5),
            real(1e6),
            real(-1.0),
            real(0.0),
            real(1e5),
            real(0.5),
            real(100.0),
        ])
    );
}

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.3, its examples of radix
/// numbers; digits above 9 of either case).
#[test]
fn radix_numbers_read_in_their_base() {
    assert_eq!(
        lex(b"8#1777 16#FFFE 2#1000 36#Z 36#ZZ 16#ffff"),
        Ok(vec![
            integer(0o1777),
            integer(0xFFFE),
            integer(0b1000),
            integer(35),
            integer(1295),
            integer(0xFFFF),
        ])
    );
}

/// Verifies: REQ-PDF-15. Technique: boundary value analysis. Oracle:
/// specification (PostScript Language Reference section 3.2.3 and
/// Appendix B, Table B.1: an integer is 32 bits, and one beyond is
/// converted to a real).
#[test]
fn an_integer_one_past_32_bits_reads_as_a_real() {
    assert_eq!(
        lex(b"2147483647 2147483648 -2147483648 -2147483649"),
        Ok(vec![
            integer(i32::MAX),
            real(2_147_483_648.0),
            integer(i32::MIN),
            real(-2_147_483_649.0),
        ])
    );
}

/// Verifies: REQ-PDF-15. Technique: boundary value analysis. Oracle:
/// specification (PostScript Language Reference section 3.2.3 and
/// Appendix B: a radix number is 32 bits, read as their pattern; more is
/// a limitcheck).
#[test]
fn a_radix_number_of_32_bits_is_their_pattern_and_33_are_refused() {
    let ones = "1".repeat(32);
    assert_eq!(
        lex(format!("16#7FFFFFFF 16#80000000 16#FFFFFFFF 2#{ones}").as_bytes()),
        Ok(vec![
            integer(i32::MAX),
            integer(i32::MIN),
            integer(-1),
            integer(-1)
        ])
    );
    assert_eq!(lex(b"1 16#100000000"), Err(Error::Range { offset: 2 }));
    assert_eq!(
        lex(format!("2#1{ones}").as_bytes()),
        Err(Error::Range { offset: 0 })
    );
}

/// Verifies: REQ-PDF-15. Technique: boundary value analysis. Oracle:
/// specification (PostScript Language Reference Appendix B: a real
/// beyond the implementation's range is a limitcheck; here the range of
/// double precision).
#[test]
fn a_real_beyond_double_precision_is_refused_by_its_offset() {
    assert_eq!(lex(b"1e400"), Err(Error::Range { offset: 0 }));
    assert_eq!(lex(b"x -1e400"), Err(Error::Range { offset: 2 }));
    assert_eq!(
        lex("9".repeat(400).as_bytes()),
        Err(Error::Range { offset: 0 })
    );
    assert_eq!(one(b"1e308"), real(1e308));
}

/// Verifies: REQ-PDF-15. Technique: equivalence partitioning. Oracle:
/// specification (PostScript Language Reference sections 3.2.3 and 3.2.5:
/// a run of regular characters that is no number is an executable name).
#[test]
fn runs_that_miss_the_grammar_of_numbers_are_names() {
    for name in [
        &b"-|"[..],
        b"|-",
        b"23A",
        b"13-456",
        b"-",
        b"+",
        b".",
        b"1e",
        b"1e+",
        b".e5",
        b"1.5.5",
        b"1a.5",
        b"+-5",
        b"-16#FF",
        b"16#",
        b"1#1",
        b"37#1",
        b"8#9",
        b"16#+F",
        b"99999999999#1",
        b"\xff\xfe",
    ] {
        assert_eq!(one(name), executable(name), "{name:?}");
    }
}

/// Verifies: REQ-PDF-15. Technique: equivalence partitioning. Oracle:
/// specification (PostScript Language Reference section 3.2.3: an integer
/// and a real both have a real value).
#[test]
fn a_number_s_value_as_a_real_is_its_value() {
    assert!((Number::Integer(-3).as_f64() - -3.0).abs() < f64::EPSILON);
    assert!((Number::Real(2.5).as_f64() - 2.5).abs() < f64::EPSILON);
}

// Section 3.2.4: strings.

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.4: parentheses that balance
/// need no escape; the escapes of Table 3.2).
#[test]
fn literal_strings_balance_their_parentheses_and_decode_their_escapes() {
    let cases: [(&[u8], &[u8]); 15] = [
        (b"()", b""),
        (b"(Hello)", b"Hello"),
        (b"(Hi (()) there)", b"Hi (()) there"),
        (b"(a\\nb)", b"a\nb"),
        (b"(a\\rb)", b"a\rb"),
        (b"(a\\tb)", b"a\tb"),
        (b"(a\\bb)", b"a\x08b"),
        (b"(a\\fb)", b"a\x0cb"),
        (b"(a\\\\b)", b"a\\b"),
        (b"(Hi \\()", b"Hi ("),
        (b"(\\))", b")"),
        (b"(\\053)", b"+"),
        (b"(\\36)", b"\x1e"),
        (b"(\\3)", b"\x03"),
        (b"(\\qx)", b"qx"),
    ];
    for (input, decoded) in cases {
        assert_eq!(one(input), string(decoded), "{input:?}");
    }
}

/// Verifies: REQ-PDF-15. Technique: boundary value analysis. Oracle:
/// specification (PostScript Language Reference section 3.2.4: at most
/// three octal digits, high-order overflow ignored).
#[test]
fn an_octal_escape_takes_three_digits_and_ignores_its_overflow() {
    assert_eq!(one(b"(\\777\\400)"), string(b"\xff\x00"));
    assert_eq!(one(b"(\\0612)"), string(b"12"));
    assert_eq!(one(b"(\\18)"), string(b"\x018"));
}

/// Verifies: REQ-PDF-15. Technique: decision table. Oracle: specification
/// (PostScript Language Reference section 3.2.4: an end of line after a
/// backslash continues the line; one not escaped, LF, CR or CR LF, is a
/// line feed).
#[test]
fn ends_of_lines_in_literal_strings_become_line_feeds_or_continue() {
    let cases: [(&[u8], &[u8]); 12] = [
        (b"(Hi \\\nthere)", b"Hi there"),
        (b"(Hi \\\rthere)", b"Hi there"),
        (b"(Hi \\\r\nthere)", b"Hi there"),
        (b"(a\nb)", b"a\nb"),
        (b"(a\rb)", b"a\nb"),
        (b"(a\r\nb)", b"a\nb"),
        (b"(a\n\nb)", b"a\n\nb"),
        (b"(a\r\n\r\nb)", b"a\n\nb"),
        (b"(a\r\rb)", b"a\n\nb"),
        (b"(a\n\rb)", b"a\n\nb"),
        (b"(a\\\n\nb)", b"a\nb"),
        (b"(a\\\r\n\r\nb)", b"a\nb"),
    ];
    for (input, decoded) in cases {
        assert_eq!(one(input), string(decoded), "{input:?}");
    }
}

/// Verifies: REQ-PDF-9. Technique: equivalence partitioning. Oracle:
/// specification (PostScript Language Reference section 3.2.4: a string
/// the input ends inside is a syntax error), at the string's offset.
#[test]
fn a_string_the_input_ends_inside_is_unterminated_at_its_start() {
    for (input, offset) in [
        (&b"(abc"[..], 0),
        (b"1 (a(b)", 2),
        (b"(a\\", 0),
        (b"<41", 0),
        (b"x <~abc", 2),
        (b"<~abc~", 0),
    ] {
        assert_eq!(lex(input), Err(Error::Unterminated { offset }), "{input:?}");
    }
}

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.4: pairs of hexadecimal
/// digits of either case, white space ignored, a final digit read as if
/// followed by 0).
#[test]
fn hexadecimal_strings_decode_their_pairs_of_digits() {
    let cases: [(&[u8], &[u8]); 6] = [
        (b"<48656C6C6F>", b"Hello"),
        (b"<48 65 6C\n6C 6F>", b"Hello"),
        (b"<ABC>", b"\xab\xc0"),
        (b"<>", b""),
        (b"<abcd>", b"\xab\xcd"),
        (b"<aB3E>", b"\xab\x3e"),
    ];
    for (input, decoded) in cases {
        assert_eq!(one(input), string(decoded), "{input:?}");
    }
}

/// Verifies: REQ-PDF-9. Technique: equivalence partitioning. Oracle:
/// specification (PostScript Language Reference section 3.2.4: a
/// character other than a hexadecimal digit or white space is a syntax
/// error).
#[test]
fn a_hexadecimal_string_with_another_character_is_malformed() {
    assert_eq!(lex(b"<4G>"), Err(Error::Malformed { offset: 0 }));
    assert_eq!(lex(b"1 <41 (>"), Err(Error::Malformed { offset: 2 }));
}

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.4 and ISO 32000-2 section
/// 7.4.3: groups of five base-85 digits, `z` for four zero bytes, a final
/// group of n digits giving n - 1 bytes); the encoding of `Hello` and of
/// `f` checked with Python's `base64.a85decode(..., adobe=True)`.
#[test]
fn ascii_base_85_strings_decode_their_groups() {
    let cases: [(&[u8], &[u8]); 7] = [
        (b"<~87cURDZ~>", b"Hello"),
        (b"<~87cU RDZ~>", b"Hello"),
        (b"<~~>", b""),
        (b"<~z~>", b"\0\0\0\0"),
        (b"<~z87cURDZ~>", b"\0\0\0\0Hello"),
        (b"<~87~>", b"H"),
        (b"<~s8W-!~>", b"\xff\xff\xff\xff"),
    ];
    for (input, decoded) in cases {
        assert_eq!(one(input), string(decoded), "{input:?}");
    }
}

/// Verifies: REQ-PDF-9. Technique: decision table. Oracle: specification
/// (ISO 32000-2 section 7.4.3: a character outside `!` to `u` and `z`, a
/// `z` inside a group, a group above 2^32 - 1, a final group of one digit,
/// and a `~` not followed by `>` are errors).
#[test]
fn an_ascii_base_85_string_that_breaks_its_encoding_is_malformed() {
    for input in [
        &b"<~v~>"[..],
        b"<~8z~>",
        b"<~uuuuu~>",
        b"<~87cURD~>",
        b"<~87cUR~x",
    ] {
        assert_eq!(lex(input), Err(Error::Malformed { offset: 0 }), "{input:?}");
    }
}

// Section 3.2.5 and 3.12.2: names.

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.5: a literal name is `/`
/// and regular characters, possibly none, `#` among them; section 3.12.2:
/// an immediately evaluated name is `//` and its characters).
#[test]
fn names_are_read_as_literal_immediate_or_executable() {
    assert_eq!(
        lex(b"/Name1 / /lime#20Green /A;Name_With-Various***Characters? //add //(x) beginbfchar"),
        Ok(vec![
            literal(b"Name1"),
            literal(b""),
            literal(b"lime#20Green"),
            literal(b"A;Name_With-Various***Characters?"),
            immediate(b"add"),
            immediate(b""),
            string(b"x"),
            executable(b"beginbfchar"),
        ])
    );
}

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.1: a delimiter ends a name
/// and begins the next token).
#[test]
fn a_delimiter_ends_a_name_and_begins_the_next_token() {
    assert_eq!(
        lex(b"/Name(rest)def/name//add/x{1}endcmap"),
        Ok(vec![
            literal(b"Name"),
            string(b"rest"),
            executable(b"def"),
            literal(b"name"),
            immediate(b"add"),
            literal(b"x"),
            procedure(vec![integer(1)]),
            executable(b"endcmap"),
        ])
    );
}

/// Verifies: REQ-PDF-15. Technique: decision table. Oracle: specification
/// (PostScript Language Reference sections 3.2.5 and 3.12.2: a name is
/// executable, literal or immediately evaluated, one of the three).
#[test]
fn a_name_says_how_it_was_written() {
    let mut lexer = Lexer::new(b"dup /dup //dup", &unlimited());
    let mut kinds = Vec::new();
    while let Some(Token::Name(name)) = lexer.read().expect("names lex") {
        kinds.push((name.as_bytes(), name.is_literal(), name.is_immediate()));
    }
    assert_eq!(
        kinds,
        [
            (&b"dup"[..], false, false),
            (&b"dup"[..], true, false),
            (&b"dup"[..], false, true)
        ]
    );
}

// Sections 3.2.6 and 3.2.8: arrays and dictionaries.

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference sections 3.2.6 and 3.2.8: `[`, `]`,
/// `<<` and `>>` are names of operators, executable).
#[test]
fn the_marks_of_arrays_and_dictionaries_are_executable_names() {
    assert_eq!(
        lex(b"[123 /abc (xyz)]]"),
        Ok(vec![
            executable(b"["),
            integer(123),
            literal(b"abc"),
            string(b"xyz"),
            executable(b"]"),
            executable(b"]"),
        ])
    );
    assert_eq!(
        lex(b"<</Registry (Adobe)>><<<41>>>"),
        Ok(vec![
            executable(b"<<"),
            literal(b"Registry"),
            string(b"Adobe"),
            executable(b">>"),
            executable(b"<<"),
            string(b"A"),
            executable(b">>"),
        ])
    );
}

/// Verifies: REQ-PDF-9. Technique: boundary value analysis. Oracle:
/// invariant (a mark is one token of two bytes: a million marks are a
/// million tokens, read without recursion).
#[test]
fn a_million_dictionary_marks_are_a_million_tokens() {
    let input = b"<<".repeat(1_000_000);
    let mut lexer = Lexer::new(&input, &unlimited());
    let mut count = 0_usize;
    while let Some(token) = lexer.read().expect("marks lex") {
        assert!(matches!(token, Token::Name(name) if name.as_bytes() == b"<<"));
        count += 1;
    }
    assert_eq!(count, 1_000_000);
}

/// Verifies: REQ-PDF-9. Technique: equivalence partitioning. Oracle:
/// specification (PostScript Language Reference section 3.2: a `)`, `>`
/// or `}` that closes nothing is a syntax error), at its offset.
#[test]
fn a_closing_delimiter_that_closes_nothing_is_unexpected() {
    for (input, offset) in [
        (&b"}"[..], 0),
        (b"1 )", 2),
        (b">x", 0),
        (b"{ ) }", 2),
        (b"{1} }", 4),
    ] {
        assert_eq!(lex(input), Err(Error::Unexpected { offset }), "{input:?}");
    }
}

// Section 3.2.7: procedures.

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference section 3.2.7: a procedure is the
/// tokens between braces that balance, procedures among them).
#[test]
fn procedures_hold_their_tokens_and_nest() {
    assert_eq!(
        lex(b"{dup 0 lt {neg} if} {}"),
        Ok(vec![
            procedure(vec![
                executable(b"dup"),
                integer(0),
                executable(b"lt"),
                procedure(vec![executable(b"neg")]),
                executable(b"if"),
            ]),
            procedure(vec![]),
        ])
    );
}

/// Verifies: REQ-PDF-15. Technique: syntax testing. Oracle: specification
/// (PostScript Language Reference sections 3.2.2 and 3.2.4: a brace in a
/// string or a comment is no brace of the procedure; section 3.2.7: the
/// marks of arrays need not balance inside a procedure).
#[test]
fn braces_in_strings_and_comments_do_not_close_a_procedure() {
    assert_eq!(
        one(b"{(}) <7D> <~Ac~> 1 % comment with }\n2}"),
        procedure(vec![
            string(b"}"),
            string(b"}"),
            string(b"f"),
            integer(1),
            integer(2),
        ])
    );
    assert_eq!(
        one(b"{[ 1 2}"),
        procedure(vec![executable(b"["), integer(1), integer(2)])
    );
    assert_eq!(one(b"{] 1}"), procedure(vec![executable(b"]"), integer(1)]));
}

/// Verifies: REQ-PDF-9. Technique: equivalence partitioning. Oracle:
/// specification (PostScript Language Reference section 3.2.7: a
/// procedure the input ends inside is a syntax error), at its brace.
#[test]
fn a_procedure_the_input_ends_inside_is_unterminated_at_its_brace() {
    assert_eq!(lex(b"{1 {2}"), Err(Error::Unterminated { offset: 0 }));
    assert_eq!(lex(b"1 {2 {3}"), Err(Error::Unterminated { offset: 2 }));
}

/// Verifies: REQ-PDF-9. Technique: fault injection. Oracle: invariant (a
/// procedure is lexed whole: an error inside one is found where it is
/// read, at the offset of the token at fault).
#[test]
fn an_error_inside_a_procedure_is_found_where_the_procedure_is_read() {
    assert_eq!(lex(b"{ <zz> }"), Err(Error::Malformed { offset: 2 }));
    assert_eq!(lex(b"{ 1 { 1e400 } }"), Err(Error::Range { offset: 6 }));
}

/// Verifies: REQ-PDF-15. Technique: equivalence partitioning. Oracle:
/// invariant (a procedure's tokens give the offsets of the whole input).
#[test]
fn a_procedure_s_tokens_give_offsets_in_the_whole_input() {
    let input = b"  {dup {neg}} end";
    let mut lexer = Lexer::new(input, &unlimited());
    let Some(Token::Procedure(outer)) = lexer.read().expect("a procedure") else {
        panic!("not a procedure");
    };
    assert_eq!(lexer.offset(), 13);
    let mut tokens = outer.tokens(&unlimited());
    assert_eq!(tokens.offset(), 3);
    assert!(matches!(tokens.read(), Ok(Some(Token::Name(_)))));
    assert_eq!(tokens.offset(), 6);
    let Some(Token::Procedure(inner)) = tokens.read().expect("a procedure") else {
        panic!("not a procedure");
    };
    assert_eq!(tokens.offset(), 12);
    assert_eq!(tokens.read(), Ok(None));
    assert_eq!(tokens.offset(), 12);
    let mut inner = inner.tokens(&unlimited());
    assert_eq!(inner.offset(), 8);
    assert!(matches!(inner.read(), Ok(Some(Token::Name(_)))));
    assert_eq!(inner.offset(), 11);
    assert_eq!(inner.read(), Ok(None));
}

/// Procedures nested `depth` levels deep, the outermost the first.
fn nested(depth: usize) -> Vec<u8> {
    let mut input = b"{".repeat(depth);
    input.extend(b"}".repeat(depth));
    input
}

/// Verifies: REQ-PDF-9. Technique: boundary value analysis. Oracle:
/// specification (the bound on nesting the lexer documents: `NESTING`
/// levels, the outermost the first).
#[test]
fn procedures_nest_to_the_bound_and_not_one_level_more() {
    for depth in [NESTING - 1, NESTING] {
        let mut expected = procedure(vec![]);
        for _ in 1..depth {
            expected = procedure(vec![expected]);
        }
        assert_eq!(lex(&nested(depth)), Ok(vec![expected]), "{depth}");
    }
    assert_eq!(
        lex(&nested(NESTING + 1)),
        Err(Error::Nesting { offset: NESTING })
    );
}

/// Verifies: REQ-PDF-9. Technique: boundary value analysis. Oracle:
/// specification (the bound on nesting: a million braces are refused at
/// the first brace past it, not read to the end).
#[test]
fn a_million_open_braces_are_refused_at_the_bound() {
    let input = b"{".repeat(1_000_000);
    assert_eq!(lex(&input), Err(Error::Nesting { offset: NESTING }));
}

// The lexer's offsets and its end.

/// Verifies: REQ-PDF-15. Technique: state transition. Oracle: invariant
/// (the offset after a token is the first byte not read; trivia after it
/// is read with the next token).
#[test]
fn the_offset_after_each_token_is_its_end() {
    let input = b"/Private 4 dict eexec \x01\x02  ";
    let mut lexer = Lexer::new(input, &unlimited());
    let mut ends = vec![lexer.offset()];
    while let Ok(Some(_)) = lexer.read() {
        ends.push(lexer.offset());
    }
    assert_eq!(ends, [0, 8, 10, 15, 21, 24]);
    assert_eq!(lexer.read(), Ok(None));
    assert_eq!(lexer.offset(), input.len());
}

/// Verifies: REQ-PDF-9. Technique: state transition. Oracle: invariant
/// (an error ends the lexing: the lexer moves to its end and reads no
/// more).
#[test]
fn after_an_error_the_lexer_is_at_its_end() {
    let input = b"1 ) 2";
    let mut lexer = Lexer::new(input, &unlimited());
    assert_eq!(lexer.read(), Ok(Some(Token::Number(Number::Integer(1)))));
    assert_eq!(lexer.read(), Err(Error::Unexpected { offset: 2 }));
    assert_eq!(lexer.offset(), input.len());
    assert_eq!(lexer.read(), Ok(None));
}

// CMaps and Type 4 functions.

/// Verifies: REQ-PDF-15. Technique: golden comparison. Oracle:
/// specification (Adobe Technical Note 5014's `CMap` operators: a code
/// space range and a character mapping of hexadecimal strings).
#[test]
fn a_cmap_fragment_lexes_to_its_ranges_and_mappings() {
    assert_eq!(
        lex(b"1 begincodespacerange <00> <FF> endcodespacerange\n\
              1 beginbfchar <01> <0041> endbfchar"),
        Ok(vec![
            integer(1),
            executable(b"begincodespacerange"),
            string(b"\x00"),
            string(b"\xff"),
            executable(b"endcodespacerange"),
            integer(1),
            executable(b"beginbfchar"),
            string(b"\x01"),
            string(b"\x00\x41"),
            executable(b"endbfchar"),
        ])
    );
}

/// Verifies: REQ-PDF-15. Technique: golden comparison. Oracle:
/// specification (ISO 32000-2 section 9.10.3, its example of a
/// `ToUnicode` `CMap`, lexed by the grammar of the PostScript Language
/// Reference section 3.2).
#[test]
fn the_standard_s_to_unicode_cmap_lexes_to_its_tokens() {
    let input = b"/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CIDSystemInfo
<< /Registry (Adobe)
/Ordering (UCS)
/Supplement 0
>> def
/CMapName /Adobe-Identity-UCS def
/CMapType 2 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
2 beginbfrange
<0000> <005E> <0020>
<005F> <0061> [<00660066> <00660069> <00660066006C>]
endbfrange
1 beginbfchar
<3A51> <D840DC3E>
endbfchar
endcmap
CMapName currentdict /CMap defineresource pop
end
end
";
    let mut expected = vec![literal(b"CIDInit"), literal(b"ProcSet")];
    expected.extend(words("findresource begin"));
    expected.push(integer(12));
    expected.extend(words("dict begin begincmap"));
    expected.extend([
        literal(b"CIDSystemInfo"),
        executable(b"<<"),
        literal(b"Registry"),
        string(b"Adobe"),
        literal(b"Ordering"),
        string(b"UCS"),
        literal(b"Supplement"),
        integer(0),
    ]);
    expected.extend(words(">> def"));
    expected.extend([literal(b"CMapName"), literal(b"Adobe-Identity-UCS")]);
    expected.extend(words("def"));
    expected.extend([literal(b"CMapType"), integer(2)]);
    expected.extend(words("def"));
    expected.push(integer(1));
    expected.extend(words("begincodespacerange"));
    expected.extend([string(b"\x00\x00"), string(b"\xff\xff")]);
    expected.extend(words("endcodespacerange"));
    expected.push(integer(2));
    expected.extend(words("beginbfrange"));
    expected.extend([
        string(b"\x00\x00"),
        string(b"\x00\x5e"),
        string(b"\x00\x20"),
        string(b"\x00\x5f"),
        string(b"\x00\x61"),
        executable(b"["),
        string(b"\x00\x66\x00\x66"),
        string(b"\x00\x66\x00\x69"),
        string(b"\x00\x66\x00\x66\x00\x6c"),
        executable(b"]"),
    ]);
    expected.extend(words("endbfrange"));
    expected.push(integer(1));
    expected.extend(words("beginbfchar"));
    expected.extend([string(b"\x3a\x51"), string(b"\xd8\x40\xdc\x3e")]);
    expected.extend(words("endbfchar endcmap CMapName currentdict"));
    expected.push(literal(b"CMap"));
    expected.extend(words("defineresource pop end end"));
    assert_eq!(lex(input), Ok(expected));
}

/// Verifies: REQ-PDF-15. Technique: golden comparison. Oracle:
/// specification (ISO 32000-2 section 7.10.5: a Type 4 function's body
/// is one procedure of operands and the calculator's operators).
#[test]
fn a_type_4_function_body_lexes_to_its_operators() {
    assert_eq!(
        lex(b"{ 2 copy exch 1 sub mul exch 1 sub mul add }"),
        Ok(vec![procedure(vec![
            integer(2),
            executable(b"copy"),
            executable(b"exch"),
            integer(1),
            executable(b"sub"),
            executable(b"mul"),
            executable(b"exch"),
            integer(1),
            executable(b"sub"),
            executable(b"mul"),
            executable(b"add"),
        ])])
    );
}

/// Verifies: REQ-PDF-15. Technique: golden comparison. Oracle:
/// specification (ISO 32000-2 section 7.10.5.2: `if` and `ifelse` take
/// procedures as operands; section 10.6.2: the spot function `SimpleDot`
/// is `{ dup mul exch dup mul add 1 exch sub }`).
#[test]
fn type_4_bodies_with_conditionals_lex_to_nested_procedures() {
    assert_eq!(
        one(b"{ 0.5 ge { 1 } { 0 } ifelse }"),
        procedure(vec![
            real(0.5),
            executable(b"ge"),
            procedure(vec![integer(1)]),
            procedure(vec![integer(0)]),
            executable(b"ifelse"),
        ])
    );
    let mut simple_dot = words("dup mul exch dup mul add");
    simple_dot.push(integer(1));
    simple_dot.extend(words("exch sub"));
    assert_eq!(
        one(b"{ dup mul exch dup mul add 1 exch sub }"),
        procedure(simple_dot)
    );
}

// Properties.

/// Lexes all of `lexer`, and each procedure's tokens again, asserting at
/// every token that the offset moved forward and that a procedure's
/// tokens lex without error; the number of tokens read.
fn exhaust(mut lexer: Lexer<'_>) -> usize {
    let mut count = 0_usize;
    loop {
        let before = lexer.offset();
        match lexer.read() {
            Ok(Some(token)) => {
                assert!(lexer.offset() > before, "a token moves the offset forward");
                if let Token::Procedure(procedure) = token {
                    let tokens = procedure.tokens(&unlimited());
                    assert!(tokens.offset() > before, "its tokens follow its brace");
                    exhaust_without_error(tokens);
                }
                count += 1;
            }
            Ok(None) => return count,
            Err(_) => {
                assert_eq!(lexer.read(), Ok(None), "an error ends the lexing");
                return count;
            }
        }
    }
}

/// Lexes all of a procedure's `tokens`, which hold no error.
fn exhaust_without_error(tokens: Lexer<'_>) {
    let mut again = tokens.clone();
    while let Some(_token) = again
        .read()
        .expect("a procedure's tokens lex without error")
    {}
    exhaust(tokens);
}

/// Bytes biased towards the lexer's delimiters, digits and escapes.
fn program_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        prop_oneof![
            any::<u8>(),
            prop::sample::select(b"(){}<>[]/%\\~ \n\r0123456789.#eE+-zu!AF".to_vec()),
        ],
        0..256,
    )
}

/// A token as the round trip writes it: a string with the form it is
/// written in.
#[derive(Debug, Clone)]
enum Written {
    Integer(i32),
    Real(f64),
    Executable(Vec<u8>),
    Literal(Vec<u8>),
    Immediate(Vec<u8>),
    String(u8, Vec<u8>),
    Procedure(Vec<Written>),
}

impl Written {
    /// What the token lexes to.
    fn expected(&self) -> Lexed {
        match self {
            Self::Integer(value) => Lexed::Integer(*value),
            Self::Real(value) => Lexed::Real(*value),
            Self::Executable(bytes) => Lexed::Executable(bytes.clone()),
            Self::Literal(bytes) => Lexed::Literal(bytes.clone()),
            Self::Immediate(bytes) => Lexed::Immediate(bytes.clone()),
            Self::String(_, bytes) => Lexed::String(bytes.clone()),
            Self::Procedure(tokens) => {
                Lexed::Procedure(tokens.iter().map(Self::expected).collect())
            }
        }
    }

    /// The token's text, then a space.
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Integer(value) => out.extend(value.to_string().bytes()),
            Self::Real(value) => out.extend(format!("{value:?}").bytes()),
            Self::Executable(bytes) => out.extend(bytes),
            Self::Literal(bytes) => {
                out.push(b'/');
                out.extend(bytes);
            }
            Self::Immediate(bytes) => {
                out.extend(b"//");
                out.extend(bytes);
            }
            Self::String(0, bytes) => write_literal(bytes, out),
            Self::String(1, bytes) => {
                out.push(b'<');
                out.extend(atomos_hexadecimal::encode(bytes).into_bytes());
                out.push(b'>');
            }
            Self::String(_, bytes) => write_ascii_85(bytes, out),
            Self::Procedure(tokens) => {
                out.push(b'{');
                for token in tokens {
                    token.write(out);
                }
                out.push(b'}');
            }
        }
        out.push(b' ');
    }
}

/// `bytes` as a literal string: parentheses and backslashes escaped, and
/// a carriage return, which would read as a line feed.
fn write_literal(bytes: &[u8], out: &mut Vec<u8>) {
    out.push(b'(');
    for &byte in bytes {
        match byte {
            b'(' | b')' | b'\\' => out.extend([b'\\', byte]),
            b'\r' => out.extend(b"\\r"),
            other => out.push(other),
        }
    }
    out.push(b')');
}

/// `bytes` in ASCII base-85 (ISO 32000-2 section 7.4.3), `z` for a whole
/// group of zeros.
fn write_ascii_85(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend(b"<~");
    for group in bytes.chunks(4) {
        if group == [0, 0, 0, 0] {
            out.push(b'z');
            continue;
        }
        let mut padded = [0_u8; 4];
        padded[..group.len()].copy_from_slice(group);
        let mut value = u32::from_be_bytes(padded);
        let mut digits = [0_u8; 5];
        for digit in digits.iter_mut().rev() {
            *digit = u8::try_from(value % 85).expect("a base-85 digit") + b'!';
            value /= 85;
        }
        out.extend(&digits[..=group.len()]);
    }
    out.extend(b"~>");
}

/// Regular characters: neither white space nor a delimiter.
fn regular_bytes(least: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        any::<u8>().prop_filter("a regular character", |byte| {
            !b"\x00\t\n\x0c\r ()<>[]{}/%".contains(byte)
        }),
        least..8,
    )
}

/// Any token, procedures nested a few levels.
fn written() -> impl Strategy<Value = Written> {
    let leaf = prop_oneof![
        any::<i32>().prop_map(Written::Integer),
        any::<f64>()
            .prop_filter("a finite real", |value| value.is_finite())
            .prop_map(Written::Real),
        prop_oneof![
            "[A-Za-z][A-Za-z0-9_.#*-]{0,7}".prop_map(String::into_bytes),
            prop::sample::select(vec![
                b"[".to_vec(),
                b"]".to_vec(),
                b"<<".to_vec(),
                b">>".to_vec()
            ]),
        ]
        .prop_map(Written::Executable),
        regular_bytes(0).prop_map(Written::Literal),
        regular_bytes(0).prop_map(Written::Immediate),
        (0_u8..3, prop::collection::vec(any::<u8>(), 0..16))
            .prop_map(|(form, bytes)| Written::String(form, bytes)),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop::collection::vec(inner, 0..6).prop_map(Written::Procedure)
    })
}

// The budget: the work of reading, and a string's decoded bytes.

/// A program of procedures nested `levels` deep, each holding `items`
/// numbers before the procedure inside it.
fn nested_procedures(levels: usize, items: usize) -> Vec<u8> {
    let level = "100 ".repeat(items);
    format!(
        "{}{}",
        format!("{{{level}").repeat(levels),
        "}".repeat(levels)
    )
    .into_bytes()
}

/// Reads every level of the program's procedure from the outside in with
/// lexers on `budget`; how many levels were read, and the error that
/// ended the reading, if one did.
fn procedure_levels(input: &[u8], budget: &Budget) -> (usize, Option<Error>) {
    let mut lexer = Lexer::new(input, budget);
    let mut levels = 0;
    loop {
        let mut inner = None;
        loop {
            match lexer.read() {
                Ok(Some(Token::Procedure(procedure))) => inner = Some(procedure),
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(error) => return (levels, Some(error)),
            }
        }
        match inner {
            Some(procedure) => {
                levels += 1;
                lexer = procedure.tokens(budget);
            }
            None => return (levels, None),
        }
    }
}

/// Verifies: REQ-PDF-9. Technique: boundary value analysis (nested
/// procedures of levels over a kilobyte and of a few bytes, read level by
/// level with the work their readings take, and with half of it). Oracle:
/// specification of decision 0254 (a lexer spends a work unit for each
/// kilobyte it reads, and each procedure it reads at least one, so the
/// readings of nested procedures, each level read again by the lexer of
/// the level around it, stop at the work limit with the levels before
/// read, however small the levels).
#[test]
fn nested_procedures_are_stopped_by_the_work_limit() {
    // Level m from the inside of the large is about 1,202 m bytes, all
    // read by the lexer of the level around it: at least m units, 528 for
    // the 32; every level of the small costs a unit at least.
    for (items, least) in [(300, 528), (1, 32)] {
        let input = nested_procedures(32, items);
        let whole = unlimited();
        assert_eq!(procedure_levels(&input, &whole), (32, None));
        let spent = whole.drawn(Resource::Work);
        assert!(spent >= least, "{items}: {spent}");
        let half = Budget::new(Limits {
            bytes: u64::MAX,
            work: spent / 2,
        });
        let (levels, error) = procedure_levels(&input, &half);
        assert!(levels > 1 && levels < 32, "{items}: {levels}");
        assert!(matches!(
            error,
            Some(Error::Stopped {
                stop: Stop::Exhausted(_),
                ..
            })
        ));
        assert!(half.drawn(Resource::Work) <= spent / 2);
    }
}

/// Verifies: REQ-PDF-6. Technique: state transition (a program's lexer,
/// of nested procedures large and small, read once its request is
/// stale). Oracle: specification of REQ-PDF-6 (a lexer checks its request
/// when it spends the work of the procedure it read, so a stale request
/// stops the reading there, with an error that says so).
#[test]
fn nested_procedures_are_stopped_by_a_stale_request() {
    for items in [300, 1] {
        let input = nested_procedures(32, items);
        let cancellation = Cancellation::new();
        let budget = unlimited().with_ticket(cancellation.ticket());
        let _ = cancellation.advance();
        let (levels, error) = procedure_levels(&input, &budget);
        assert_eq!(levels, 0);
        assert!(matches!(
            error,
            Some(Error::Stopped {
                offset: 0,
                stop: Stop::Cancelled(_)
            })
        ));
        let said = error.map_or_default(|error| error.to_string());
        assert!(
            said.starts_with(
                "the PostScript input was stopped at byte 0: the request of generation"
            ),
            "{said}"
        );
    }
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (each form of
/// string decoded with exactly the room it needs, and a byte less).
/// Oracle: specification of REQ-PDF-5 (the bytes are reserved before they
/// are allocated: as many as a literal string's body, half a byte a
/// hexadecimal digit, the bytes base 85's groups give; held while the
/// decoded bytes live; refused, nothing is decoded).
#[test]
fn a_string_decoded_holds_its_bytes_of_the_budget() {
    for (input, held, decoded) in [
        (&b"(a\\nb)"[..], 4, &b"a\nb"[..]),
        (b"<4142 4>", 3, b"AB@"),
        (b"<~zz87cURDZ~>", 13, b"\0\0\0\0\0\0\0\0Hello"),
    ] {
        let Ok(Some(Token::String(string))) = Lexer::new(input, &unlimited()).read() else {
            panic!("{input:?} is a string");
        };
        let budget = Budget::new(Limits {
            bytes: held,
            work: 0,
        });
        let less = Budget::new(Limits {
            bytes: held - 1,
            work: 0,
        });
        assert!(string.decode(&less).is_err(), "{input:?}");
        let bytes = string.decode(&budget).expect("within its room");
        assert_eq!((&bytes[..], bytes.bytes()), (decoded, held), "{input:?}");
        assert_eq!(budget.drawn(Resource::Bytes), held);
        drop(bytes);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-9. Technique: property-based (invariant). Oracle:
    /// invariant (any bytes are lexed without a panic; each token moves
    /// the offset forward, so there are at most as many tokens as bytes;
    /// an error ends the lexing; a procedure's tokens lex again without
    /// error).
    #[test]
    fn any_bytes_are_lexed_to_an_end_moving_forward(input in program_bytes()) {
        let count = exhaust(Lexer::new(&input, &unlimited()));
        prop_assert!(count <= input.len());
    }

    /// Verifies: REQ-PDF-15. Technique: property-based (metamorphic).
    /// Oracle: metamorphic relation (tokens written as text, each string
    /// in one of its three forms, lex back to themselves).
    #[test]
    fn tokens_written_as_text_lex_back_to_themselves(
        tokens in prop::collection::vec(written(), 0..8),
    ) {
        let mut text = Vec::new();
        for token in &tokens {
            token.write(&mut text);
        }
        let expected: Vec<Lexed> = tokens.iter().map(Written::expected).collect();
        prop_assert_eq!(lex(&text), Ok(expected));
    }
}
