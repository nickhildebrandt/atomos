// SPDX-License-Identifier: GPL-3.0-or-later

//! The port against the program it ports: expressions on which GNOME
//! Calculator's `--solve` (src/gnome-calculator.vala) and the port agree,
//! where neither upstream's later fixes nor the port's (the porting
//! specification, 13) change the answer. `--solve` evaluates at the base 10,
//! a word of 32 bits, `Number.precision`'s 1000 bits and the angle unit of
//! the settings, whose default is degrees, and writes the result in the
//! automatic format with nine trailing digits.

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Environment, Settings};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::AngleUnit;
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;

/// Expressions both answer alike: arithmetic, powers and roots, the
/// functions, complex numbers, bases, the automatic format's switch to
/// scientific notation, and failures. Left out: conversions, whose spaces
/// `--solve` strips as the C locale's thousands separator; `ncr` and `npr`,
/// which 48.1 lacks; and a magnitude below the trailing digits, which 48.1
/// writes as 0 and the upstream followed in scientific notation.
const ORACLE_EXPRESSIONS: &[&str] = &[
    "2+3\u{d7}4",
    "1\u{f7}3",
    "2^100",
    "2\u{b9}\u{2070}\u{2070}",
    "\u{221a}2",
    "\u{221b}27",
    "sqrt(16)",
    "sin(30)",
    "cos(60)",
    "tan(45)",
    "asin(1)",
    "10!",
    "ln(e)",
    "log(1000)",
    "7 mod 3",
    "\u{2212}7 mod 3",
    "50+10%",
    "|\u{2212}5|",
    "abs(\u{2212}3)",
    "int(3.7)",
    "frac(3.75)",
    "round(2.5)",
    "floor(\u{2212}2.5)",
    "ceil(2.1)",
    "sinh(1)",
    "i^2",
    "(1+i)\u{d7}(1\u{2212}i)",
    "re(3+4i)",
    "conj(2+3i)",
    "2\u{207b}\u{b9}",
    "0x1F+1",
    "5 xor 3",
    "12345678901234567890",
    "0.0000001234",
    "\u{3c0}",
    "e^2",
    "1\u{f7}0",
    "x+1",
    "foo(2)",
    "2+",
];

/// What the port answers for an expression as `--solve` does: the
/// result's text, or `None` for a failure.
fn port_answer(expression: &str) -> Option<String> {
    let functions = Functions::new();
    let variables = Variables::new();
    let units = Units::english();
    let environment = Environment {
        settings: Settings {
            base: 10,
            word_size: 32,
            angle: AngleUnit::Degrees,
            precision: 1000,
        },
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut budget = Budget::new(Limits::interactive());
    let evaluation = equation::evaluate(expression, &environment, None, &mut budget).ok()?;
    let mut serialiser = Serialiser::new(Format::Automatic, 10, 9);
    serialiser.representation_base = evaluation.representation_base;
    serialiser.write(&evaluation.value, &mut budget).ok()
}

/// What `gnome-calculator --solve` answers, with the settings' defaults
/// and the C locale's radix point: the result's text, or `None` for a
/// failure.
fn upstream_answer(expression: &str) -> Option<String> {
    let output = atomos_testkit::run::command("gnome-calculator")
        .args(["--solve", expression])
        .env("LC_ALL", "C.UTF-8")
        .env("GSETTINGS_BACKEND", "memory")
        .output()
        .unwrap_or_else(|error| panic!("gnome-calculator runs: {}", atomos_error::said(&error)));
    output.status.success().then(|| {
        String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_owned()
    })
}

#[test]
#[ignore = "an oracle: needs gnome-calculator, and the mechanism stage runs it"]
fn the_port_answers_as_gnome_calculator_solves() {
    let differences: Vec<String> = ORACLE_EXPRESSIONS
        .iter()
        .filter_map(|expression| {
            let (port, upstream) = (port_answer(expression), upstream_answer(expression));
            (port != upstream)
                .then(|| format!("{expression}: port {port:?}, upstream {upstream:?}"))
        })
        .collect();
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
