// SPDX-License-Identifier: GPL-3.0-or-later

//! The reader of Giac's answers: the forms Debian's Giac 1.9.0.93 was
//! measured to print for the allow-list's commands (decision 0204), each
//! read into the tree it means; everything else refused at its byte, and
//! every bound held.

use atomos_calculator_model::algebra::answer::{
    DEEPEST, Error, LARGEST_EXPONENT, LONGEST_ANSWER, MOST_NODES, read,
};
use atomos_calculator_model::algebra::expression::{Constant, Expression, Function};
use atomos_calculator_model::algebra::printing::{Dialect, written};
use atomos_multiprecision::{Integer, Rational};
use proptest::prelude::{any, prop_assert, proptest};

/// The names of the symbols the tests' answers use.
fn symbol_names() -> Vec<String> {
    ["x", "y", "a"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect()
}

/// An answer read with three symbols, and written in the Calculator's
/// language.
fn read_back(answer: &str) -> String {
    let expression =
        read(answer, 3).unwrap_or_else(|error| panic!("{answer}: {}", atomos_error::said(&error)));
    written(&expression, Dialect::Calculator(&symbol_names()))
}

#[test]
fn the_measured_answers_are_read_and_written_in_the_calculator_s_language() {
    for (answer, expected) in [
        ("3*v0^2*exp(-v0)-v0^3*exp(-v0)", "3*x^2*e^(-x)-x^3*e^(-x)"),
        ("(v0-1)*exp(v0)", "(x-1)*e^x"),
        (
            "1/2*ln(abs(v0-1))-1/2*ln(abs(v0+1))",
            "1/2*ln(abs(x-1))-1/2*ln(abs(x+1))",
        ),
        ("[-sqrt(2),sqrt(2)]", "[-sqrt(2); sqrt(2)]"),
        ("list[30,150]", "[30; 150]"),
        ("[]", "[]"),
        ("exp(1)", "e"),
        ("infinity", "\u{221e}"),
        ("+infinity", "+\u{221e}"),
        ("-infinity", "-\u{221e}"),
        ("undef", "undefined"),
        ("7/12", "7/12"),
        (
            "1267650600228229401496703205376",
            "1267650600228229401496703205376",
        ),
        ("2/4*v0*sqrt(v0^2+1)", "1/2*x*sqrt(x^2+1)"),
        ("[[3*2*v0,-3],[-3,3*2*v1]]", "[[6*x; -3]; [-3; 6*y]]"),
        ("-8^(1/3)", "-8^(1/3)"),
        ("(-v0)^2", "(-x)^2"),
        ("v0!", "x!"),
        ("1+v0+1/2*v0^2+v0^3*order_size(v0)", "1+x+1/2*x^2+x^3*O(1)"),
        ("sqrt(pi)/2*erf(v0)", "sqrt(\u{3c0})/2*erf(x)"),
        ("Si(v0)", "Si(x)"),
        ("Ei(ln(v0))", "Ei(ln(x))"),
        ("Gamma(v0)", "Gamma(x)"),
        ("(5+5*i)", "5+5*i"),
        ("surd(v0,3)", "\u{221b}(x)"),
        ("surd(v0,4)", "\u{221c}(x)"),
        ("surd(v0,12)", "\u{b9}\u{b2}\u{221a}(x)"),
        ("surd(v0,v1)", "surd(x; y)"),
        ("comb(v0,2)", "ncr(x; 2)"),
        (
            "atan((v0-sqrt(2)/2)/(sqrt(2)/2))",
            "atan((x-sqrt(2)/2)/(sqrt(2)/2))",
        ),
        ("-1/v0+1/(v0-1)", "-1/x+1/(x-1)"),
        ("-3*v0", "-3*x"),
        ("-1*v0", "-x"),
        ("v0-3*v1-1/2", "x-3*y-1/2"),
        ("v0- -v1", "x+y"),
        ("v0^(-1)", "x^(-1)"),
        ("2^v0^2", "2^(x^2)"),
        ("v0/v1/v2", "x/y/a"),
        ("v0/(v1*v2)", "x/(y*a)"),
        ("(v0+1)!", "(x+1)!"),
        ("exp(v0+1)", "e^(x+1)"),
        ("1*v0", "x"),
        ("2*3", "6"),
        ("0*v0", "0*x"),
        ("v0*1/2", "x/2"),
    ] {
        assert_eq!(read_back(answer), expected, "{answer}");
    }
}

#[test]
fn decimals_are_read_as_the_approximations_they_are() {
    for (answer, value, decimal) in [
        ("7.0", Rational::from(7), "7.0"),
        ("1.5e-07", Rational::fraction(3, 20_000_000), "0.00000015"),
        (
            "1e+30",
            Rational::from(Integer::from(10).power(30).unwrap_or_default()),
            "1e30",
        ),
        (
            "-1.16730397826",
            Rational::fraction(-116_730_397_826_i64, 100_000_000_000_i64),
            "-1.16730397826",
        ),
        ("2E3", Rational::from(2000), "2000.0"),
        ("0.25", Rational::fraction(1, 4), "0.25"),
    ] {
        let expression = read(answer, 0)
            .unwrap_or_else(|error| panic!("{answer}: {}", atomos_error::said(&error)));
        assert_eq!(
            expression,
            Expression::Approximate(value.clone()),
            "{answer}"
        );
        assert_eq!(written(&expression, Dialect::Giac), decimal, "{answer}");
    }
    assert_eq!(
        written(
            &Expression::Approximate(Rational::fraction(1, 3)),
            Dialect::Giac
        ),
        "1/3"
    );
}

/// An answer read, written in Giac's language and read again: the text it
/// is written as.
fn written_again(answer: &str) -> (String, String) {
    let first =
        read(answer, 1).unwrap_or_else(|error| panic!("{answer}: {}", atomos_error::said(&error)));
    let giac = written(&first, Dialect::Giac);
    let again =
        read(&giac, 1).unwrap_or_else(|error| panic!("{giac}: {}", atomos_error::said(&error)));
    (giac, written(&again, Dialect::Giac))
}

#[test]
fn an_answer_written_again_reads_as_it_was_written() {
    // The smallest forms of the 34 crashes QA's fuzzing found in
    // `read_giac_answer` (2026-12-21), and the 3 its fixed target found
    // next, each beside what it is written as:
    // an approximate integer that lost its point and read back exact; a
    // quotient or a product normalised in one place and not another; a
    // minus before a bracketed number, which the reader takes into the
    // number's own sign; a quotient after a `*`, read as dividing the
    // whole product; a minus before a zero, which keeps no sign; a
    // unary minus kept apart from the product it stands in, which the
    // writing then joined to it. Then what the independent review found:
    // a tower of powers written with a bracket per exponent, a minus
    // between terms read as a negation the first reading did not make,
    // and an approximate number of 4097 digits where `1e4096` was read;
    // then the second review's: a minus before a quotient's dividend read
    // into the dividend before a term, not between two.
    for (answer, giac) in [
        ("11*-1.", "11*(-1.0)"),
        ("7/-1.", "7/(-1.0)"),
        ("2611*1.", "2611*1.0"),
        ("--1.*v0^3", "1.0*v0^3"),
        ("-1.*v0^2", "-1.0*v0^2"),
        ("140.*24", "24*140.0"),
        ("-3971/1673039971/1673766", "-3971/2800277420100786"),
        ("-1.16*3/-0", "3*(-1.16)/0"),
        ("3*v0^2*(8*-v0)", "-24*v0^2*v0"),
        ("-1*-1.5", "-1*(-1.5)"),
        ("2-1*-1.5", "2+1.5"),
        ("-1.5/-0/97*-6", "-6*(-1.5/0/97)"),
        ("-11*-1.1!/7*-1", "-1*(11*1.1!/7)"),
        ("-v0*v0", "-v0*v0"),
        ("-(v0*v0)", "-v0*v0"),
        ("2-11*-1.1!/7*-1", "2-11*1.1!/7"),
        ("0/1.1*-1", "-1*(0/1.1)"),
        ("-(0/1.1)", "0/1.1"),
        ("1-0/0*-1*v0", "1+0/0*v0"),
        ("1-1*-1*-0.*2.", "1+0.0*2.0"),
        ("[]*[]*-(8*[])*-11", "88*[]*[]*[]"),
        ("--------v0", "v0"),
        ("v0+-2/v0", "v0-2/v0"),
        ("v0+-2.5/v0", "v0-2.5/v0"),
        ("v0+-1/2/v0", "v0-1/2/v0"),
        ("v0+-2/v0*v0", "v0-2/v0*v0"),
        ("v0-(-v0/2)", "v0+v0/2"),
        ("v0-sqrt(2)/2", "v0-sqrt(2)/2"),
        ("v0+-1*(-2.5)", "v0+(-1*(-2.5))"),
        ("-(1.5*v0)", "-1.5*v0"),
        ("-(2/v0*v0)", "-2/v0*v0"),
        ("-(-(2*v0))", "2*v0"),
        ("v0^v0^v0", "v0^v0^v0"),
        ("v0^(v0^v0)", "v0^v0^v0"),
        ("v0^v0!", "v0^v0!"),
        ("v0^-v0", "v0^(-v0)"),
        ("v0^(2/3)", "v0^(2/3)"),
        ("v0+-2*(v0+-2*v0)", "v0-2*(v0-2*v0)"),
        ("v0-(-v0)", "v0+v0"),
        ("v0-2*v0^2", "v0-2*v0^2"),
        ("1e4096", "1e4096"),
        ("-1e-4096", "-1e-4096"),
        ("1.5e4096", "15e4095"),
        ("100000e4096", "100000e4096"),
        ("0.000000000000000000000000000000000001", "1e-36"),
    ] {
        let (written, again) = written_again(answer);
        assert_eq!(again, written, "{answer} is written again otherwise");
        assert_eq!(written, giac, "{answer}");
    }
}

#[test]
fn every_name_beyond_the_symbols_constants_and_allow_list_is_refused() {
    for name in [
        "system",
        "read",
        "rm",
        "insmod",
        "javascript",
        "e",
        "x",
        "Graphic_object",
        "c_0",
    ] {
        assert_eq!(
            read(name, 3),
            Err(Error::Name {
                name: name.to_owned()
            }),
            "{name}"
        );
    }
    for call in ["read(1)", "system(1)", "purge(v0)", "plot(v0)"] {
        assert!(matches!(read(call, 3), Err(Error::Name { .. })), "{call}");
    }
    for symbol in ["v3", "v01", "v", "v00", "v18446744073709551616"] {
        assert_eq!(
            read(symbol, 3),
            Err(Error::Name {
                name: symbol.to_owned()
            }),
            "{symbol}"
        );
    }
    assert_eq!(
        read("v0", 0),
        Err(Error::Name {
            name: "v0".to_owned()
        })
    );
    assert_eq!(read("v10", 11), Ok(Expression::Symbol(10)));
}

#[test]
fn a_call_with_another_count_of_arguments_is_refused() {
    assert_eq!(
        read("sin(v0,v1)", 3),
        Err(Error::Arguments {
            function: "sin",
            given: 2
        })
    );
    assert_eq!(
        read("surd(v0)", 3),
        Err(Error::Arguments {
            function: "surd",
            given: 1
        })
    );
    assert_eq!(
        read("ln()", 3),
        Err(Error::Arguments {
            function: "ln",
            given: 0
        })
    );
}

#[test]
fn what_is_not_of_the_grammar_is_refused_where_it_stands() {
    for (answer, position) in [
        ("", 0),
        ("1+", 2),
        (")", 0),
        ("(1", 2),
        ("[1,2", 4),
        ("list[1", 6),
        ("list", 0),
        ("1 2", 2),
        ("1e", 2),
        ("1e+", 3),
        ("v0^", 3),
        ("*v0", 0),
        ("sin(v0", 6),
        ("\"abc\"", 0),
        ("1.5.2", 3),
        ("[1;2]", 2),
        ("x>0", 1),
    ] {
        let refused = read(answer, 3);
        if answer == "list" || answer == "x>0" {
            assert!(
                matches!(refused, Err(Error::Name { .. })),
                "{answer}: {refused:?}"
            );
        } else {
            assert_eq!(refused, Err(Error::Grammar { position }), "{answer}");
        }
    }
    assert_eq!(
        read(" 1 + v0 ", 3),
        Ok(Expression::Sum(vec![
            Expression::integer(1),
            Expression::Symbol(0)
        ]))
    );
}

#[test]
fn every_bound_is_held() {
    let long = "1".repeat(LONGEST_ANSWER + 1);
    assert_eq!(
        read(&long, 0),
        Err(Error::TooLong {
            length: LONGEST_ANSWER + 1
        })
    );
    // As deep as the reader goes, on the stack every evaluation has.
    let deep = format!("{}1{}", "(".repeat(DEEPEST), ")".repeat(DEEPEST));
    assert_eq!(
        on_a_large_stack(move || read(&deep, 0)),
        Err(Error::TooLarge)
    );
    let shallow = format!(
        "{}1{}",
        "(".repeat(DEEPEST / 2 - 2),
        ")".repeat(DEEPEST / 2 - 2)
    );
    assert_eq!(
        on_a_large_stack(move || read(&shallow, 0)),
        Ok(Expression::integer(1))
    );
    let negations = "-".repeat(DEEPEST + 1) + "v0";
    assert_eq!(
        on_a_large_stack(move || read(&negations, 1)),
        Err(Error::TooLarge)
    );
    // A sum of as many terms is one node more than a tree has.
    let wide = vec!["v0"; MOST_NODES].join("+");
    assert_eq!(read(&wide, 1), Err(Error::TooLarge));
    let widest = vec!["v0"; MOST_NODES - 1].join("+");
    assert!(read(&widest, 1).is_ok());
    // A tree within its bounds written back longer than an answer is read:
    // a negative exponent is bracketed, two bytes more each.
    let lengthened = format!("v0^-{}{}", "1".repeat(60_000), "+2^-3".repeat(1100));
    assert!(lengthened.len() <= LONGEST_ANSWER);
    assert_eq!(read(&lengthened, 1), Err(Error::TooLarge));
    let unchanged = format!("v0^-{}{}", "1".repeat(60_000), "+2^-3".repeat(10));
    assert!(read(&unchanged, 1).is_ok());
    // As many factorials are refused by the tree's height, one more by the
    // links a reading may have.
    let factorials = format!("v0{}", "!".repeat(MOST_NODES));
    assert_eq!(read(&factorials, 1), Err(Error::TooLarge));
    let links = format!("v0{}", "!".repeat(MOST_NODES + 1));
    assert_eq!(read(&links, 1), Err(Error::TooLarge));
    // A chain read in a loop deepens the tree, not the reading: the tree
    // is measured too (QA's fuzzing: 9596 factorials overflowed the stack
    // of the pass that wrote them).
    for chain in ["!", "/v0"] {
        let deepest = format!("v0{}", chain.repeat(DEEPEST - 1));
        assert!(
            on_a_large_stack(move || read(&deepest, 1)).is_ok(),
            "{chain}"
        );
        let deeper = format!("v0{}", chain.repeat(DEEPEST));
        assert_eq!(
            on_a_large_stack(move || read(&deeper, 1)),
            Err(Error::TooLarge),
            "{chain}"
        );
    }
    // What is read as deep or as long as it may be is written so that it
    // reads back within the bounds (the independent review's three).
    for (answer, symbols) in [
        (vec!["v0"; DEEPEST - 2].join("^"), 1),
        (
            (0..DEEPEST / 3).fold("v0".to_owned(), |inner, _| format!("v0+-2*({inner})")),
            1,
        ),
        (vec!["1e4096"; MOST_NODES / 2 - 2].join("+"), 0),
        (format!("v0+-2/v0{}", "!".repeat(DEEPEST - 3)), 1),
        (format!("v0+-2/v0{}", "+v0".repeat(MOST_NODES - 5)), 1),
    ] {
        let again = on_a_large_stack(move || {
            let first = read(&answer, symbols)
                .map_err(|error| format!("{answer:.40}: {}", atomos_error::said(&error)))?;
            let giac = written(&first, Dialect::Giac);
            read(&giac, symbols)
                .map(|again| again == first)
                .map_err(|error| format!("{giac:.40}: {}", atomos_error::said(&error)))
        });
        assert_eq!(again, Ok(true));
    }
    // Chains in brackets add up, though each is read at a shallow level.
    let stacked = format!(
        "{}v0{}",
        "(".repeat(3),
        format!("{})", "!".repeat(DEEPEST / 2)).repeat(3)
    );
    assert_eq!(
        on_a_large_stack(move || read(&stacked, 1)),
        Err(Error::TooLarge)
    );
    for exponent in [
        format!("1e{}", LARGEST_EXPONENT + 1),
        "1e99999999999999999999".to_owned(),
    ] {
        assert_eq!(read(&exponent, 0), Err(Error::Exponent), "{exponent}");
    }
    let digits = format!(
        "0.{}1",
        "0".repeat(usize::try_from(LARGEST_EXPONENT).unwrap_or(0))
    );
    assert_eq!(read(&digits, 0), Err(Error::Exponent));
    assert!(read(&format!("1e{LARGEST_EXPONENT}"), 0).is_ok());
    assert!(read(&format!("1e-{LARGEST_EXPONENT}"), 0).is_ok());
}

#[test]
fn an_answer_as_deep_as_a_question_the_calculator_takes_is_read() {
    // The Calculator's parser takes 600 levels of calls; the reader reads
    // the answer of as many, on the stack every evaluation has.
    let nesting = atomos_calculator_model::budget::Limits::interactive().nesting;
    let answer = format!("{}v0{}", "sin(".repeat(nesting), ")".repeat(nesting));
    let read_deep =
        on_a_large_stack(move || read(&answer, 1).map(|expression| deepest_call(&expression)));
    assert_eq!(read_deep, Ok(nesting));
}

/// What `act` returns on a thread of the stack every evaluation has.
fn on_a_large_stack<T: Send + 'static>(act: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(atomos_calculator_model::budget::STACK_BYTES)
        .spawn(act)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .join()
        .unwrap_or_else(|_| panic!("the reader panicked"))
}

/// How many calls an expression nests, down its first arguments.
fn deepest_call(expression: &Expression) -> usize {
    let mut depth = 0;
    let mut here = expression;
    while let Expression::Call(_, arguments) = here {
        depth += 1;
        let Some(first) = arguments.first() else {
            break;
        };
        here = first;
    }
    depth
}

#[test]
fn every_refusal_says_what_was_refused() {
    for (error, said) in [
        (
            Error::TooLong { length: 70_000 },
            "Giac's answer is 70000 bytes long, more than the 65536 read",
        ),
        (
            Error::TooLarge,
            "Giac's answer is larger than an answer is read",
        ),
        (
            Error::Exponent,
            "Giac's answer writes a number with an exponent beyond 4096",
        ),
        (
            Error::Name {
                name: "rm".to_owned(),
            },
            "Giac's answer names \"rm\", which the Calculator does not take",
        ),
        (
            Error::Arguments {
                function: "sin",
                given: 2,
            },
            "Giac's answer calls sin with 2 argument(s)",
        ),
        (
            Error::Grammar { position: 3 },
            "Giac's answer is not of the grammar read, at byte 3",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
}

#[test]
fn the_constants_and_the_functions_are_read_as_named() {
    assert_eq!(read("pi", 0), Ok(Expression::Constant(Constant::Pi)));
    assert_eq!(
        read("i", 0),
        Ok(Expression::Constant(Constant::ImaginaryUnit))
    );
    assert_eq!(
        read("exp(2)", 0),
        Ok(Expression::Call(
            Function::Exponential,
            vec![Expression::integer(2)]
        ))
    );
    assert_eq!(
        read("+v0", 1),
        Ok(Expression::Symbol(0)),
        "a plus sign before anything but infinity changes nothing"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_text_is_read_or_refused_and_never_ends_the_reader(answer in any::<String>()) {
        let _ = read(&answer, 4);
    }

    #[test]
    fn any_text_of_the_grammar_s_bytes_is_read_or_refused(
        answer in "[v0-9+*/^!(),.e\\[\\]a-z -]{0,64}"
    ) {
        if let Ok(expression) = read(&answer, 10) {
            let again = written(&expression, Dialect::Giac);
            prop_assert!(read(&again, 10).is_ok(), "{answer} -> {again}");
        }
    }
}
