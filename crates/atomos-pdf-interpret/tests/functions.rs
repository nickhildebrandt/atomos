// SPDX-License-Identifier: Apache-2.0

//! The functions of ISO 32000-2 section 7.10: each type read and evaluated
//! at inputs whose outputs are worked out by hand from the clause, the
//! operators of a PostScript calculator function (Table 42) by their
//! classes as the PostScript Language Reference (third edition) defines
//! them, the bounds -- the operand stack of 100, the fuel, the inputs, the
//! nesting of stitching functions -- at and past them, every refusal by the
//! rule it names, the work each evaluation spends, and a property: random
//! calculator programs give what a reference evaluator written here from
//! the Reference gives, or fail with the same PostScript error.

use atomos_budget::{Budget, Cancellation, Limits, Resource, Stop};
use atomos_pdf_interpret::function::{
    self, Error, FUEL, Failure, Function, INPUTS, NESTING, OUTPUTS, SAMPLED_INPUTS, STACK,
};
use atomos_pdf_syntax::context::{self, Context};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{self, Object, ObjectIdentifier};
use atomos_pdf_syntax::postscript;
use proptest::prelude::*;

// Reading and evaluating.

/// A budget with no limits: work and bytes counted, never refused.
fn ample() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// A context of the syntax's default limits drawing on `budget`.
fn syntax_context(budget: &Budget) -> Context {
    Context::new(budget.clone(), context::Limits::DEFAULT)
}

/// The function `bytes` hold, read on an ample budget; or why not.
fn read_bytes(bytes: &[u8], budget: &Budget) -> Result<Function, Error> {
    let object =
        object::read(bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    function::read(&object, &syntax_context(budget))
}

/// The function `bytes` hold, which reads.
fn function_from(bytes: &[u8]) -> Function {
    read_bytes(bytes, &ample()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Why the function `bytes` hold is refused.
fn refusal_from(bytes: &[u8]) -> Error {
    match read_bytes(bytes, &ample()) {
        Ok(function) => panic!("{function:?} was read"),
        Err(error) => error,
    }
}

/// `function` evaluated at `input` on an ample budget.
fn evaluate_once(function: &Function, input: &[f32]) -> Result<Vec<f32>, Failure> {
    let mut output = vec![0.0; function.outputs()];
    function.evaluate(input, &mut output, &ample())?;
    Ok(output)
}

/// A stream of `dictionary`'s entries and `data`, its `/Length` given.
fn stream_bytes(dictionary: &str, data: &[u8]) -> Vec<u8> {
    let mut bytes = format!("<< {dictionary} /Length {} >>\nstream\n", data.len()).into_bytes();
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(b"\nendstream");
    bytes
}

/// `count` intervals from `min` to `max`, as an array's items.
fn intervals_text(count: usize, min: &str, max: &str) -> String {
    vec![format!("{min} {max}"); count].join(" ")
}

/// Ten to the thirtieth, as a PDF number (which has no exponent).
fn huge() -> String {
    format!("1{}", "0".repeat(30))
}

/// A calculator function of `program`, `inputs` inputs in [-1000, 1000]
/// and `outputs` outputs in [-10^30, 10^30].
fn calculator_bytes(program: &str, inputs: usize, outputs: usize) -> Vec<u8> {
    let huge = huge();
    stream_bytes(
        &format!(
            "/FunctionType 4 /Domain [{}] /Range [{}]",
            intervals_text(inputs, "-1000", "1000"),
            intervals_text(outputs, &format!("-{huge}"), &huge)
        ),
        program.as_bytes(),
    )
}

/// The `outputs` values `body` leaves, run after the one input, 0, is
/// popped.
fn stack_after(body: &str, outputs: usize) -> Result<Vec<f32>, Failure> {
    let function = function_from(&calculator_bytes(&format!("{{ pop {body} }}"), 1, outputs));
    evaluate_once(&function, &[0.0])
}

/// The truth `body` leaves, as `stack_after` runs it.
fn truth_of(body: &str) -> Result<bool, Failure> {
    let ones = stack_after(&format!("{body} {{ 1 }} {{ 0 }} ifelse"), 1)?;
    Ok(ones.first().is_some_and(|one| *one > 0.5))
}

/// The offset of the first `needle` in `program`.
fn offset_of(program: &str, needle: &str) -> usize {
    program.find(needle).expect("the needle is in the program")
}

/// Why `program`, of one input and one output, fails at the input 0.
fn failure_of(program: &str) -> Failure {
    match evaluate_once(&function_from(&calculator_bytes(program, 1, 1)), &[0.0]) {
        Ok(output) => panic!("{program} gave {output:?}"),
        Err(failure) => failure,
    }
}

/// Why `program`, of one input and one output, is refused.
fn program_refusal(program: &str) -> Error {
    refusal_from(&calculator_bytes(program, 1, 1))
}

/// Whether `T` is shared between threads.
fn shared_between_threads<T: Send + Sync>() {}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (an array, a
/// number, a name, a dictionary). Oracle: specification (ISO 32000-2
/// section 7.10.1: a function is a dictionary or a stream).
#[test]
fn a_function_is_a_dictionary_or_a_stream() {
    for bytes in [&b"[0 1]"[..], b"5", b"/FunctionType"] {
        assert_eq!(refusal_from(bytes), Error::NoFunction, "{bytes:?}");
    }
    assert!(read_bytes(b"<< /FunctionType 2 /Domain [0 1] /N 1 >>", &ample()).is_ok());
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (types 1 and
/// 5, a real 2.0, a name, none). Oracle: specification (ISO 32000-2
/// section 7.10.1: the function type is the integer 0, 2, 3 or 4).
#[test]
fn a_function_type_other_than_0_2_3_or_4_is_refused() {
    for entry in [
        "/FunctionType 1",
        "/FunctionType 5",
        "/FunctionType 2.0",
        "/FunctionType /Two",
        "",
    ] {
        let bytes = format!("<< {entry} /Domain [0 1] /N 1 >>");
        assert_eq!(
            refusal_from(bytes.as_bytes()),
            Error::FunctionType,
            "{entry}"
        );
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (types 0 and
/// 4 as dictionaries, types 2 and 3 as streams). Oracle: specification
/// (ISO 32000-2 section 7.10.1: the samples of Type 0 and the program of
/// Type 4 are a stream's data; a stream also has the dictionary Types 2
/// and 3 are read from).
#[test]
fn sampled_and_calculator_functions_are_streams() {
    assert_eq!(
        refusal_from(
            b"<< /FunctionType 0 /Domain [0 1] /Range [0 1] /Size [2] /BitsPerSample 8 >>"
        ),
        Error::NoStream { function_type: 0 }
    );
    assert_eq!(
        refusal_from(b"<< /FunctionType 4 /Domain [0 1] /Range [0 1] >>"),
        Error::NoStream { function_type: 4 }
    );
    let exponential = function_from(&stream_bytes("/FunctionType 2 /Domain [0 1] /N 1", b""));
    assert_eq!(evaluate_once(&exponential, &[0.25]), Ok(vec![0.25]));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (missing,
/// null, no array, empty, odd, falling, an item no number, a number past
/// a real's range). Oracle: specification (ISO 32000-2 section 7.10.1:
/// `/Domain` is required, 2 x m numbers, each minimum no greater than its
/// maximum).
#[test]
fn a_domain_is_required_and_ordered() {
    let broken = Error::Entry {
        key: "Domain",
        section: "7.10.1",
        rule: "an array of 2 x m numbers, m at least one, each minimum no greater than its maximum",
    };
    let huge = huge();
    for domain in [
        String::new(),
        "/Domain null".to_owned(),
        "/Domain 1".to_owned(),
        "/Domain []".to_owned(),
        "/Domain [0]".to_owned(),
        "/Domain [1 0]".to_owned(),
        "/Domain [0 /One]".to_owned(),
        format!("/Domain [0 {huge}{huge}]"),
    ] {
        let bytes = format!("<< /FunctionType 2 {domain} /N 1 >>");
        assert_eq!(refusal_from(bytes.as_bytes()), broken, "{domain}");
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (no array,
/// falling, as long as the outputs or not; required where absent).
/// Oracle: specification (ISO 32000-2 section 7.10.1: `/Range` is 2 x n
/// numbers, required for Types 0 and 4).
#[test]
fn a_range_is_ordered_and_required_for_sampled_and_calculator_functions() {
    let range = |rule| Error::Entry {
        key: "Range",
        section: "7.10.1",
        rule,
    };
    let ordered = range(
        "an array of 2 x n numbers, n at least one, each minimum no greater than its maximum",
    );
    assert_eq!(
        refusal_from(b"<< /FunctionType 2 /Domain [0 1] /N 1 /Range [1 0] >>"),
        ordered
    );
    assert_eq!(
        refusal_from(b"<< /FunctionType 2 /Domain [0 1] /N 1 /Range 1 >>"),
        ordered
    );
    assert_eq!(
        refusal_from(b"<< /FunctionType 2 /Domain [0 1] /N 1 /Range [0 1 0 1] >>"),
        range("an interval for each output of the function")
    );
    let required = range("a sampled or PostScript calculator function has a range");
    assert_eq!(
        refusal_from(&stream_bytes("/FunctionType 4 /Domain [0 1]", b"{ }")),
        required
    );
    assert_eq!(
        refusal_from(&stream_bytes(
            "/FunctionType 0 /Domain [0 1] /Size [1] /BitsPerSample 8",
            b"\0"
        )),
        required
    );
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (32 inputs
/// and outputs, and 33). Oracle: specification of the crate's bounds
/// (`INPUTS` and `OUTPUTS`: as many as a `DeviceN` space has colourants).
#[test]
fn inputs_and_outputs_are_bounded() {
    assert_eq!((INPUTS, OUTPUTS), (32, 32));
    let most = function_from(&calculator_bytes("{ }", INPUTS, OUTPUTS));
    let input: Vec<f32> = (0..INPUTS)
        .map(|index| f32::from(u8::try_from(index).expect("small")))
        .collect();
    assert_eq!(evaluate_once(&most, &input), Ok(input.clone()));
    assert_eq!(
        refusal_from(&calculator_bytes("{ }", INPUTS + 1, 1)),
        Error::Inputs {
            count: 33,
            most: 32
        }
    );
    assert_eq!(
        refusal_from(&calculator_bytes("{ }", 1, OUTPUTS + 1)),
        Error::Outputs {
            count: 33,
            most: 32
        }
    );
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (below, at
/// and above the domain's ends, and no number). Oracle: specification
/// (ISO 32000-2 section 7.10.1: an input outside its domain is clipped to
/// the nearest end; a value that is no number taken as the minimum is the
/// crate's documented choice).
#[test]
fn inputs_outside_the_domain_are_clipped() {
    let identity = function_from(b"<< /FunctionType 2 /Domain [0.2 0.8] /N 1 >>");
    for (input, expected) in [
        (-10.0, 0.2),
        (0.2, 0.2),
        (0.5, 0.5),
        (0.8, 0.8),
        (1.2, 0.8),
        (f32::NAN, 0.2),
    ] {
        assert_eq!(
            evaluate_once(&identity, &[input]),
            Ok(vec![expected]),
            "{input}"
        );
    }
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (outputs
/// below, within and above the range). Oracle: specification (ISO
/// 32000-2 section 7.10.1: an output is clipped to its range).
#[test]
fn outputs_are_clipped_to_the_range() {
    let identity = function_from(b"<< /FunctionType 2 /Domain [0 1] /Range [0.25 0.5] /N 1 >>");
    for (input, expected) in [(0.0, 0.25), (0.4, 0.4), (1.0, 0.5)] {
        assert_eq!(
            evaluate_once(&identity, &[input]),
            Ok(vec![expected]),
            "{input}"
        );
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (an input
/// too long, an output too short). Oracle: specification of
/// `Function::evaluate` (the lengths must be the function's inputs and
/// outputs, and nothing is evaluated or spent where they are not).
#[test]
fn an_evaluation_needs_an_input_and_an_output_of_the_function_s_lengths() {
    let function = function_from(b"<< /FunctionType 2 /Domain [0 1] /C0 [0 0] /C1 [1 1] /N 1 >>");
    let budget = ample();
    let mut two = [0.0; 2];
    assert_eq!(
        function.evaluate(&[0.0, 1.0], &mut two, &budget),
        Err(Failure::Inputs {
            expected: 1,
            given: 2
        })
    );
    assert_eq!(
        function.evaluate(&[0.0], &mut two[..1], &budget),
        Err(Failure::Outputs {
            expected: 2,
            given: 1
        })
    );
    assert_eq!(budget.drawn(Resource::Work), 0);
}

/// Verifies: REQ-PDF-242. Technique: equivalence partitioning (each type,
/// and a failing program). Oracle: specification of the crate's work (an
/// evaluation spends a unit, and one for each sample interpolated, each
/// exponential output and each instruction run; a stitching function its
/// subfunction's; a failing program what it ran).
#[test]
fn an_evaluation_spends_the_work_it_did_once() {
    let cases: [(Vec<u8>, f32, u64); 6] = [
        (b"<< /FunctionType 2 /Domain [0 1] /C0 [0 0] /C1 [1 1] /N 1 >>".to_vec(), 0.5, 3),
        (calculator_bytes("{ 1 add }", 1, 1), 0.5, 3),
        (sampled_bytes("/Domain [0 1] /Range [0 1] /Size [2] /BitsPerSample 8", &[0, 255]), 0.5, 3),
        (sampled_bytes("/Domain [0 1] /Range [0 1] /Size [2] /BitsPerSample 8", &[0, 255]), 1.0, 2),
        (
            b"<< /FunctionType 3 /Domain [0 1] /Functions [<< /FunctionType 2 /Domain [0 1] /N 1 >>] /Encode [0 1] >>"
                .to_vec(),
            0.5,
            3,
        ),
        (calculator_bytes("{ 1 0 idiv }", 1, 1), 0.5, 4),
    ];
    for (bytes, input, work) in cases {
        let function = function_from(&bytes);
        let budget = ample();
        let mut output = vec![0.0; function.outputs()];
        let _ = function.evaluate(&[input], &mut output, &budget);
        assert_eq!(
            budget.drawn(Resource::Work),
            work,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
    }
}

/// Verifies: REQ-PDF-242. Technique: state transition (a budget whose
/// work is spent, a request gone stale, a failing program on a spent
/// budget). Oracle: specification of `Function::evaluate` (the budget's
/// stop is the evaluation's failure, whatever the program did).
#[test]
fn a_budget_that_refuses_the_work_stops_the_evaluation() {
    let spent = Budget::new(Limits {
        bytes: u64::MAX,
        work: 2,
    });
    let mut output = [0.0];
    for program in ["{ 1 add }", "{ 1 0 idiv }"] {
        let function = function_from(&calculator_bytes(program, 1, 1));
        assert!(matches!(
            function.evaluate(&[0.5], &mut output, &spent),
            Err(Failure::Stopped(Stop::Exhausted(_)))
        ));
    }
    assert_eq!(spent.drawn(Resource::Work), 0);
    let cancellation = Cancellation::new();
    let stale = ample().with_ticket(cancellation.ticket());
    let _ = cancellation.advance();
    let function = function_from(&calculator_bytes("{ }", 1, 1));
    assert!(matches!(
        function.evaluate(&[0.5], &mut output, &stale),
        Err(Failure::Stopped(Stop::Cancelled(_)))
    ));
}

/// Verifies: REQ-PDF-242. Technique: state transition (a function read,
/// evaluated on clones in two threads, dropped). Oracle: specification
/// of the crate (a function is shared between threads, cheap to clone,
/// and holds its bytes of the budget until the last clone is dropped).
#[test]
fn a_function_is_shared_and_holds_its_bytes_while_it_lives() {
    shared_between_threads::<Function>();
    let budget = ample();
    let function = read_bytes(&calculator_bytes("{ 2 mul }", 1, 1), &budget).expect("a program");
    assert!(budget.drawn(Resource::Bytes) > 0);
    assert!(budget.drawn(Resource::Work) >= 1);
    let clone = function.clone();
    let doubled = std::thread::spawn(move || evaluate_once(&clone, &[3.0]))
        .join()
        .expect("the thread ends");
    assert_eq!(doubled, Ok(vec![6.0]));
    assert_eq!(evaluate_once(&function, &[4.0]), Ok(vec![8.0]));
    drop(function);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-242. Technique: boundary value analysis (the work a
/// reading takes, and a unit less; a stale request). Oracle:
/// specification of the crate (every function read spends a unit and its
/// program's lexer a unit a kilobyte, and the budget's stop is the
/// reading's refusal).
#[test]
fn reading_is_stopped_by_the_budget() {
    let program = format!("{{ {} }}", "1 pop ".repeat(1000));
    let bytes = calculator_bytes(&program, 1, 1);
    let whole = ample();
    assert!(read_bytes(&bytes, &whole).is_ok());
    let work = whole.drawn(Resource::Work);
    assert!(work > 5, "{work}");
    for limit in [0, 1, work - 1] {
        let short = Budget::new(Limits {
            bytes: u64::MAX,
            work: limit,
        });
        assert!(
            matches!(
                read_bytes(&bytes, &short),
                Err(Error::Stopped(Stop::Exhausted(_)))
            ),
            "{limit}"
        );
    }
    let cancellation = Cancellation::new();
    let stale = ample().with_ticket(cancellation.ticket());
    let _ = cancellation.advance();
    assert!(matches!(
        read_bytes(&bytes, &stale),
        Err(Error::Stopped(Stop::Cancelled(_)))
    ));
    let no_bytes = Budget::new(Limits {
        bytes: 0,
        work: u64::MAX,
    });
    let stitching = b"<< /FunctionType 3 /Domain [0 1] /Functions [<< /FunctionType 2 /Domain [0 1] /N 1 >>] /Encode [0 1] >>";
    assert!(matches!(
        read_bytes(stitching, &no_bytes),
        Err(Error::Stopped(Stop::Exhausted(_)))
    ));
}

// Exponential interpolation functions (Type 2).

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (N 1, 2,
/// 0.5 and 3; the defaults of C0 and C1; two outputs). Oracle:
/// specification (ISO 32000-2 section 7.10.3: y = C0 + x^N (C1 - C0),
/// C0 [0.0] and C1 [1.0] by default), values worked out by hand.
#[test]
fn exponential_functions_interpolate_by_their_exponent() {
    let linear = function_from(b"<< /FunctionType 2 /Domain [0 1] /C0 [0 20] /C1 [30 -50] /N 1 >>");
    assert_eq!(evaluate_once(&linear, &[0.0]), Ok(vec![0.0, 20.0]));
    assert_eq!(evaluate_once(&linear, &[0.5]), Ok(vec![15.0, -15.0]));
    assert_eq!(evaluate_once(&linear, &[1.0]), Ok(vec![30.0, -50.0]));
    let square = function_from(b"<< /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [30] /N 2 >>");
    assert_eq!(evaluate_once(&square, &[0.5]), Ok(vec![7.5]));
    let root = function_from(b"<< /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [30] /N 0.5 >>");
    assert_eq!(evaluate_once(&root, &[0.25]), Ok(vec![15.0]));
    let cube = function_from(b"<< /FunctionType 2 /Domain [0 1] /N 3 >>");
    assert_eq!(evaluate_once(&cube, &[0.5]), Ok(vec![0.125]));
    let even = function_from(b"<< /FunctionType 2 /Domain [-1 1] /N 2 >>");
    assert_eq!(evaluate_once(&even, &[-0.5]), Ok(vec![0.25]));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a negative
/// input to a power that is no integer, zero to a negative power, an
/// output past a real's range). Oracle: specification (ISO 32000-2
/// section 7.10.3: x^N has no real value there; the failure is the
/// crate's documented choice).
#[test]
fn an_exponential_function_with_no_finite_value_fails() {
    let root = function_from(b"<< /FunctionType 2 /Domain [-1 1] /N 0.5 >>");
    assert_eq!(evaluate_once(&root, &[-0.25]), Err(Failure::Exponential));
    assert_eq!(evaluate_once(&root, &[0.25]), Ok(vec![0.5]));
    let reciprocal = function_from(b"<< /FunctionType 2 /Domain [0 1] /N -1 >>");
    assert_eq!(
        evaluate_once(&reciprocal, &[0.0]),
        Err(Failure::Exponential)
    );
    assert_eq!(evaluate_once(&reciprocal, &[0.5]), Ok(vec![2.0]));
    let bytes = format!("<< /FunctionType 2 /Domain [0 {}] /N 2 >>", huge());
    let square = function_from(bytes.as_bytes());
    assert_eq!(evaluate_once(&square, &[1e30]), Err(Failure::Exponential));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (two
/// inputs; C0 empty, no array, 33 long; C1 of another length; N missing,
/// a name, past a real). Oracle: specification (ISO 32000-2 section
/// 7.10.3, Table 40).
#[test]
fn exponential_entries_are_checked() {
    let entry = |key, rule| Error::Entry {
        key,
        section: "7.10.3",
        rule,
    };
    let c0 = entry("C0", "an array of n numbers, n from 1 to 32");
    let c1 = entry("C1", "an array of as many numbers as /C0, n from 1 to 32");
    let n = entry("N", "the exponent, a number, is required");
    let many = vec!["0"; 33].join(" ");
    for (entries, expected) in [
        (
            "/Domain [0 1 0 1] /N 1".to_owned(),
            entry(
                "Domain",
                "an exponential interpolation function has one input",
            ),
        ),
        ("/Domain [0 1] /C0 [] /C1 [] /N 1".to_owned(), c0.clone()),
        ("/Domain [0 1] /C0 0 /N 1".to_owned(), c0.clone()),
        (format!("/Domain [0 1] /C0 [{many}] /N 1"), c0),
        ("/Domain [0 1] /C0 [0 0] /N 1".to_owned(), c1.clone()),
        ("/Domain [0 1] /C1 [0 /One] /N 1".to_owned(), c1),
        ("/Domain [0 1]".to_owned(), n.clone()),
        ("/Domain [0 1] /N /One".to_owned(), n),
    ] {
        let bytes = format!("<< /FunctionType 2 {entries} >>");
        assert_eq!(refusal_from(bytes.as_bytes()), expected, "{entries}");
    }
}

// Stitching functions (Type 3).

/// An exponential function of one input in [0, 1] whose one output is
/// `value` everywhere.
fn constant(value: &str) -> String {
    format!("<< /FunctionType 2 /Domain [0 1] /C0 [{value}] /C1 [{value}] /N 1 >>")
}

/// The identity on [0, 1], an exponential function.
const IDENTITY: &str = "<< /FunctionType 2 /Domain [0 1] /N 1 >>";

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (each
/// interval, its lower bound, the domain's upper end; Encode mapping onto
/// rising and falling pairs). Oracle: specification (ISO 32000-2 section
/// 7.10.4: interval i is Bounds(i-1) <= x < Bounds(i), the last closed,
/// mapped linearly onto Encode's pair i), values worked out by hand.
#[test]
fn stitching_functions_choose_their_subfunction_by_the_bounds() {
    let bytes = format!(
        "<< /FunctionType 3 /Domain [-7 7] /Functions [{} {}] /Bounds [0] /Encode [0 1 0 1] >>",
        constant("0.5"),
        constant("0.7")
    );
    let halves = function_from(bytes.as_bytes());
    for (input, expected) in [
        (-7.0, 0.5),
        (-3.0, 0.5),
        (-0.5, 0.5),
        (0.0, 0.7),
        (7.0, 0.7),
    ] {
        assert_eq!(
            evaluate_once(&halves, &[input]),
            Ok(vec![expected]),
            "{input}"
        );
    }
    let bytes = format!(
        "<< /FunctionType 3 /Domain [0 1] /Functions [{IDENTITY} {IDENTITY}] /Bounds [0.5] /Encode [0 1 1 0] >>"
    );
    let tent = function_from(bytes.as_bytes());
    for (input, expected) in [(0.0, 0.0), (0.25, 0.5), (0.5, 1.0), (0.75, 0.5), (1.0, 0.0)] {
        assert_eq!(
            evaluate_once(&tent, &[input]),
            Ok(vec![expected]),
            "{input}"
        );
    }
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (Domain0
/// equal to Bounds0, at and just past it; two equal bounds). Oracle:
/// specification (ISO 32000-2 section 7.10.4: where Domain0 = Bounds0 the
/// first function is for Domain0 alone, mapped onto Encode's first number;
/// an empty interval chosen by no input is the crate's documented
/// reading of equal bounds).
#[test]
fn a_point_interval_belongs_to_its_function_alone() {
    let bytes = format!(
        "<< /FunctionType 3 /Domain [0 1] /Functions [{IDENTITY} {IDENTITY}] /Bounds [0] /Encode [0.25 1 0 1] >>"
    );
    let pointed = function_from(bytes.as_bytes());
    assert_eq!(evaluate_once(&pointed, &[0.0]), Ok(vec![0.25]));
    assert_eq!(evaluate_once(&pointed, &[0.5]), Ok(vec![0.5]));
    let bytes = format!(
        "<< /FunctionType 3 /Domain [0 1] /Functions [{} {} {}] /Bounds [0.5 0.5] /Encode [0 1 0 1 0 1] >>",
        constant("0.1"),
        constant("0.2"),
        constant("0.3")
    );
    let edged = function_from(bytes.as_bytes());
    assert_eq!(evaluate_once(&edged, &[0.4]), Ok(vec![0.1]));
    assert_eq!(evaluate_once(&edged, &[0.5]), Ok(vec![0.3]));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (each entry
/// missing, of the wrong length or order; a subfunction of two inputs, of
/// other outputs, unreadable). Oracle: specification (ISO 32000-2
/// section 7.10.4, Table 41).
#[test]
fn stitching_entries_are_checked() {
    let entry = |key, rule| Error::Entry {
        key,
        section: "7.10.4",
        rule,
    };
    let functions = entry(
        "Functions",
        "an array of k functions, k at least one, each of one input, all with as many outputs",
    );
    let bounds = entry(
        "Bounds",
        "an array of k - 1 numbers in increasing order, each within the domain",
    );
    let encode = entry(
        "Encode",
        "an array of 2 x k numbers, one pair for each subfunction",
    );
    let two = format!("{IDENTITY} {IDENTITY}");
    for (entries, expected) in [
        (
            "/Domain [0 1 0 1]".to_owned(),
            entry("Domain", "a stitching function has one input"),
        ),
        ("/Domain [0 1] /Encode [0 1]".to_owned(), functions.clone()),
        (
            "/Domain [0 1] /Functions [] /Encode []".to_owned(),
            functions.clone(),
        ),
        (
            format!("/Domain [0 1] /Functions [{two}] /Encode [0 1 0 1]"),
            bounds.clone(),
        ),
        (
            format!("/Domain [0 1] /Functions [{two}] /Bounds [0.2 0.4] /Encode [0 1 0 1]"),
            bounds.clone(),
        ),
        (
            format!(
                "/Domain [0 1] /Functions [{two} {IDENTITY}] /Bounds [0.6 0.4] /Encode [0 1 0 1 0 1]"
            ),
            bounds.clone(),
        ),
        (
            format!("/Domain [0 1] /Functions [{two}] /Bounds [1.5] /Encode [0 1 0 1]"),
            bounds.clone(),
        ),
        (
            format!("/Domain [0 1] /Functions [{two}] /Bounds [-0.5] /Encode [0 1 0 1]"),
            bounds,
        ),
        (
            format!("/Domain [0 1] /Functions [{two}] /Bounds [0.5]"),
            encode.clone(),
        ),
        (
            format!("/Domain [0 1] /Functions [{two}] /Bounds [0.5] /Encode [0 1 0]"),
            encode.clone(),
        ),
        (
            format!("/Domain [0 1] /Functions [{two}] /Bounds [0.5] /Encode [0 1 0 1 0 1]"),
            encode,
        ),
        (
            format!(
                "/Domain [0 1] /Functions [{IDENTITY} << /FunctionType 2 /Domain [0 1] /C0 [0 0] /C1 [1 1] /N 1 >>] /Bounds [0.5] /Encode [0 1 0 1]"
            ),
            functions,
        ),
        (
            format!(
                "/Domain [0 1] /Functions [{IDENTITY} << /Domain [0 1] >>] /Bounds [0.5] /Encode [0 1 0 1]"
            ),
            Error::Subfunction {
                index: 1,
                cause: Box::new(Error::FunctionType),
            },
        ),
    ] {
        let bytes = format!("<< /FunctionType 3 {entries} >>");
        assert_eq!(refusal_from(bytes.as_bytes()), expected, "{entries}");
    }
}

/// Verifies: REQ-PDF-242. Technique: state transition (a budget's work
/// spent by the second of two subfunctions). Oracle: specification of the
/// crate (the budget's stop is the reading's, not wrapped as a
/// subfunction's refusal).
#[test]
fn a_subfunction_stopped_by_the_budget_stops_the_reading() {
    let bytes = format!(
        "<< /FunctionType 3 /Domain [0 1] /Functions [{IDENTITY} {IDENTITY}] /Bounds [0.5] /Encode [0 1 0 1] >>"
    );
    let two_units = Budget::new(Limits {
        bytes: u64::MAX,
        work: 2,
    });
    assert!(matches!(
        read_bytes(bytes.as_bytes(), &two_units),
        Err(Error::Stopped(Stop::Exhausted(_)))
    ));
    assert!(read_bytes(bytes.as_bytes(), &ample()).is_ok());
}

/// A file whose objects 3 on are `bodies`, after a catalogue (1) and an
/// empty page tree (2), with its cross-reference table.
fn file_of(bodies: &[String]) -> Vec<u8> {
    let mut file = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    let all = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        "<< /Type /Pages /Kids [] /Count 0 >>".to_owned(),
    ];
    for (number, body) in all.iter().chain(bodies).enumerate() {
        offsets.push(file.len());
        file.extend(format!("{} 0 obj\n{body}\nendobj\n", number + 1).bytes());
    }
    let table = file.len();
    file.extend(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).bytes());
    for offset in offsets {
        file.extend(format!("{offset:010} 00000 n \n").bytes());
    }
    file.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n",
            all.len() + bodies.len() + 1
        )
        .bytes(),
    );
    file
}

/// The function that object 3 of `file` is, read with the file.
fn function_of_file(file: Vec<u8>) -> Result<Function, Error> {
    let document = Document::read(file, syntax_context(&ample()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let object = document
        .cross_reference()
        .get::<Object<'_>>(ObjectIdentifier {
            number: 3,
            generation: 0,
        })
        .expect("object 3");
    function::read(&object, document.context())
}

/// A chain of `length` functions, objects 3 on: stitching functions, each
/// of the next, and last the identity.
fn stitching_chain(length: usize) -> Vec<String> {
    (0..length)
        .map(|index| {
            if index + 1 == length {
                IDENTITY.to_owned()
            } else {
                format!(
                    "<< /FunctionType 3 /Domain [0 1] /Functions [{} 0 R] /Encode [0 1] >>",
                    index + 4
                )
            }
        })
        .collect()
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (stitching
/// functions nested 32 deep, and 33). Oracle: specification of the
/// crate's bound (`NESTING`: the deepest stitching functions nest, the
/// outermost the first; past it the innermost refusal says so, under one
/// subfunction's refusal for each level).
#[test]
fn stitching_functions_nest_at_most_nesting_levels_deep() {
    assert_eq!(NESTING, 32);
    let deepest = function_of_file(file_of(&stitching_chain(NESTING)))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(evaluate_once(&deepest, &[0.25]), Ok(vec![0.25]));
    let mut refusal =
        function_of_file(file_of(&stitching_chain(NESTING + 1))).expect_err("too deep");
    let mut levels = 0;
    while let Error::Subfunction { index: 0, cause } = refusal {
        refusal = *cause;
        levels += 1;
    }
    assert_eq!(
        (levels, refusal),
        (NESTING, Error::Nesting { most: NESTING })
    );
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a
/// subfunction of two inputs, a calculator function's stream). Oracle:
/// specification (ISO 32000-2 section 7.10.4: each subfunction has one
/// input).
#[test]
fn a_subfunction_of_two_inputs_is_refused() {
    let two_inputs = String::from_utf8(calculator_bytes("{ add }", 2, 1)).expect("text");
    assert_eq!(
        function_of_file(file_of(&[
            "<< /FunctionType 3 /Domain [0 1] /Functions [4 0 R] /Encode [0 1] >>".to_owned(),
            two_inputs,
        ]))
        .err(),
        Some(Error::Entry {
            key: "Functions",
            section: "7.10.4",
            rule: "an array of k functions, k at least one, each of one input, all with as many outputs",
        })
    );
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a
/// reference to a missing object among the domain's numbers and among the
/// subfunctions). Oracle: specification (ISO 32000-2 section 7.3.10: a
/// reference to a missing object is the null object, which is no number
/// and no function).
#[test]
fn a_reference_to_a_missing_object_breaks_its_entry() {
    assert_eq!(
        function_of_file(file_of(&[
            "<< /FunctionType 2 /Domain [0 9 0 R] /N 1 >>".to_owned()
        ]))
        .err(),
        Some(Error::Entry {
            key: "Domain",
            section: "7.10.1",
            rule: "an array of 2 x m numbers, m at least one, each minimum no greater than its maximum",
        })
    );
    assert_eq!(
        function_of_file(file_of(&[
            "<< /FunctionType 3 /Domain [0 1] /Functions [9 0 R] /Encode [0 1] >>".to_owned()
        ]))
        .err(),
        Some(Error::Entry {
            key: "Functions",
            section: "7.10.4",
            rule: "an array of k functions, k at least one, each of one input, all with as many outputs",
        })
    );
}

// Sampled functions (Type 0).

/// A sampled function of `entries` whose table is `data`.
fn sampled_bytes(entries: &str, data: &[u8]) -> Vec<u8> {
    stream_bytes(&format!("/FunctionType 0 {entries}"), data)
}

/// `samples`, `bits` each, packed most significant first.
fn packed(bits: u32, samples: &[u32]) -> Vec<u8> {
    let mut packed = Vec::new();
    let mut held = 0_u64;
    let mut count = 0;
    for sample in samples {
        held = (held << bits) | u64::from(*sample);
        count += bits;
        while count >= 8 {
            count -= 8;
            packed.push(u8::try_from((held >> count) & 0xff).expect("a byte"));
        }
    }
    if count > 0 {
        packed.push(u8::try_from((held << (8 - count)) & 0xff).expect("a byte"));
    }
    packed
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (at a
/// sample, between two, at the last; two inputs interpolated bilinearly;
/// two outputs; a falling Encode and Decode; order 3). Oracle:
/// specification (ISO 32000-2 section 7.10.2: Encode maps the input
/// onto the sample's index, the samples are interpolated linearly in each
/// input, the first varying fastest, and Decode maps the result from
/// [0, 2^bits - 1]; order 3 evaluated as order 1 is the crate's
/// documented choice), values worked out by hand.
#[test]
fn sampled_functions_interpolate_their_table() {
    let three = function_from(&sampled_bytes(
        "/Domain [0 1] /Range [0 1] /Size [3] /BitsPerSample 8",
        &[0, 128, 255],
    ));
    for (input, expected) in [
        (0.0, 0.0),
        (0.25, 64.0 / 255.0),
        (0.5, 128.0 / 255.0),
        (1.0, 1.0),
    ] {
        assert_eq!(
            evaluate_once(&three, &[input]),
            Ok(vec![real_of(expected)]),
            "{input}"
        );
    }
    let square = function_from(&sampled_bytes(
        "/Domain [0 1 0 1] /Range [0 255] /Size [2 2] /BitsPerSample 8",
        &[0, 100, 200, 255],
    ));
    for (input, expected) in [
        ([0.5, 0.5], 138.75),
        ([1.0, 0.0], 100.0),
        ([0.25, 1.0], 213.75),
    ] {
        assert_eq!(
            evaluate_once(&square, &input),
            Ok(vec![expected]),
            "{input:?}"
        );
    }
    let pairs = function_from(&sampled_bytes(
        "/Domain [0 1] /Range [0 1 0 1] /Size [2] /BitsPerSample 8 /Order 3",
        &[0, 255, 255, 0],
    ));
    assert_eq!(evaluate_once(&pairs, &[0.5]), Ok(vec![0.5, 0.5]));
    assert_eq!(evaluate_once(&pairs, &[0.0]), Ok(vec![0.0, 1.0]));
    let reversed = function_from(&sampled_bytes(
        "/Domain [0 1] /Range [0 1] /Size [3] /BitsPerSample 8 /Encode [2 0] /Decode [1 0] /Order 1",
        &[0, 51, 255],
    ));
    assert_eq!(evaluate_once(&reversed, &[0.0]), Ok(vec![0.0]));
    assert_eq!(evaluate_once(&reversed, &[0.5]), Ok(vec![0.8]));
    let pointed = function_from(&sampled_bytes(
        "/Domain [0.5 0.5] /Range [0 1] /Size [2] /BitsPerSample 8 /Encode [1 0]",
        &[0, 255],
    ));
    assert_eq!(evaluate_once(&pointed, &[0.7]), Ok(vec![1.0]));
}

/// `value` as the nearest real, as the crate rounds its double-precision
/// results.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the expected value is the nearest real"
)]
fn real_of(value: f64) -> f32 {
    value as f32
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (every bit
/// depth, its least and greatest sample; samples across byte boundaries
/// at 1, 2, 4 and 12 bits). Oracle: specification (ISO 32000-2 section
/// 7.10.2: `/BitsPerSample` is 1, 2, 4, 8, 12, 16, 24 or 32, the
/// samples packed most significant bit first, `/Decode` mapping
/// [0, 2^bits - 1]).
#[test]
fn every_bit_depth_is_read_by_its_offset() {
    for bits in [1, 2, 4, 8, 12, 16, 24, 32] {
        let greatest = u32::MAX >> (32 - bits);
        let function = function_from(&sampled_bytes(
            &format!("/Domain [0 1] /Range [0 1] /Size [3] /BitsPerSample {bits}"),
            &packed(bits, &[greatest, 0, greatest]),
        ));
        for (input, expected) in [(0.0, 1.0), (0.25, 0.5), (0.5, 0.0), (1.0, 1.0)] {
            assert_eq!(
                evaluate_once(&function, &[input]),
                Ok(vec![expected]),
                "{bits} at {input}"
            );
        }
    }
    let twelve = function_from(&sampled_bytes(
        "/Domain [0 2] /Range [0 4095] /Size [3] /BitsPerSample 12",
        &packed(12, &[0xABC, 0x123, 0xFFF]),
    ));
    for (input, expected) in [(0.0, 2748.0), (1.0, 291.0), (1.5, 2193.0), (2.0, 4095.0)] {
        assert_eq!(
            evaluate_once(&twelve, &[input]),
            Ok(vec![expected]),
            "{input}"
        );
    }
    let bits = function_from(&sampled_bytes(
        "/Domain [0 7] /Range [0 1] /Size [8] /BitsPerSample 1",
        &[0b1011_0010],
    ));
    for (index, expected) in [1.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 0.0]
        .into_iter()
        .enumerate()
    {
        let input = f32::from(u8::try_from(index).expect("small"));
        assert_eq!(
            evaluate_once(&bits, &[input]),
            Ok(vec![expected]),
            "{index}"
        );
    }
    let twos = function_from(&sampled_bytes(
        "/Domain [0 3] /Range [0 3] /Size [4] /BitsPerSample 2",
        &[0b0001_1011],
    ));
    let fours = function_from(&sampled_bytes(
        "/Domain [0 1] /Range [0 15] /Size [2] /BitsPerSample 4",
        &[0x5A],
    ));
    assert_eq!(evaluate_once(&twos, &[2.0]), Ok(vec![2.0]));
    assert_eq!(evaluate_once(&fours, &[1.0]), Ok(vec![10.0]));
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (16 inputs,
/// each between its two samples, and 17). Oracle: specification of the
/// crate's bound (`SAMPLED_INPUTS`: an evaluation interpolates at most
/// 2^16 corners, a unit of work each).
#[test]
fn sampled_inputs_are_bounded() {
    assert_eq!(SAMPLED_INPUTS, 16);
    let entries = |inputs: usize| {
        format!(
            "/Domain [{}] /Range [0 1] /Size [{}] /BitsPerSample 1",
            intervals_text(inputs, "0", "1"),
            vec!["2"; inputs].join(" ")
        )
    };
    let most = function_from(&sampled_bytes(
        &entries(SAMPLED_INPUTS),
        &vec![0xff; 1 << 13],
    ));
    let budget = ample();
    let mut output = [0.0];
    assert_eq!(
        most.evaluate(&[0.5; SAMPLED_INPUTS], &mut output, &budget),
        Ok(())
    );
    assert_eq!(
        (output, budget.drawn(Resource::Work)),
        ([1.0], 1 + (1 << 16))
    );
    assert_eq!(
        refusal_from(&sampled_bytes(
            &entries(SAMPLED_INPUTS + 1),
            &vec![0xff; 1 << 14]
        )),
        Error::Inputs {
            count: 17,
            most: 16
        }
    );
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (each entry
/// missing, of the wrong value or length; a table a bit short, and one
/// past 64 bits). Oracle: specification (ISO 32000-2 section 7.10.2,
/// Table 39: the table needs the product of `/Size`, n and
/// `/BitsPerSample` bits).
#[test]
fn sampled_entries_are_checked() {
    let entry = |key, rule| Error::Entry {
        key,
        section: "7.10.2",
        rule,
    };
    let bits = entry("BitsPerSample", "1, 2, 4, 8, 12, 16, 24 or 32");
    let size = entry(
        "Size",
        "an array of m positive integers, one for each input",
    );
    let order = entry("Order", "1 or 3");
    let encode = entry(
        "Encode",
        "an array of 2 x m numbers, one pair for each input",
    );
    let decode = entry(
        "Decode",
        "an array of 2 x n numbers, one pair for each output",
    );
    for (entries, expected) in [
        ("/Size [2]", bits.clone()),
        ("/Size [2] /BitsPerSample 3", bits.clone()),
        ("/Size [2] /BitsPerSample 8.0", bits),
        ("/BitsPerSample 8", size.clone()),
        ("/Size [2 2] /BitsPerSample 8", size.clone()),
        ("/Size [0] /BitsPerSample 8", size.clone()),
        ("/Size [1.5] /BitsPerSample 8", size),
        ("/Size [2] /BitsPerSample 8 /Order 2", order.clone()),
        ("/Size [2] /BitsPerSample 8 /Order /Cubic", order),
        (
            "/Size [2] /BitsPerSample 8 /Encode [0 1 0 1]",
            encode.clone(),
        ),
        ("/Size [2] /BitsPerSample 8 /Encode [0]", encode),
        ("/Size [2] /BitsPerSample 8 /Decode [0 1 0 1]", decode),
        (
            "/Size [3] /BitsPerSample 8",
            Error::Samples {
                needed: 24,
                available: 16,
            },
        ),
        (
            "/Size [65536 65536 65536 65536 65536] /BitsPerSample 8 /Domain [0 1 0 1 0 1 0 1 0 1]",
            Error::Samples {
                needed: u64::MAX,
                available: 16,
            },
        ),
    ] {
        let dictionary = if entries.contains("/Domain") {
            format!("{entries} /Range [0 1]")
        } else {
            format!("/Domain [0 1] /Range [0 1] {entries}")
        };
        assert_eq!(
            refusal_from(&sampled_bytes(&dictionary, &[0, 255])),
            expected,
            "{entries}"
        );
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a Flate
/// stream that is no Flate data, an image filter left undecoded, for both
/// types of stream). Oracle: specification (ISO 32000-2 section 7.4: a
/// function's data is its stream decoded by all its filters).
#[test]
fn a_stream_that_does_not_decode_whole_is_refused() {
    for filter in ["/FlateDecode", "/DCTDecode"] {
        assert_eq!(
            refusal_from(&sampled_bytes(
                &format!("/Domain [0 1] /Range [0 1] /Size [2] /BitsPerSample 8 /Filter {filter}"),
                b"no data of the filter's"
            )),
            Error::Undecoded,
            "{filter}"
        );
        assert_eq!(
            refusal_from(&stream_bytes(
                &format!("/FunctionType 4 /Domain [0 1] /Range [0 1] /Filter {filter}"),
                b"no data of the filter's"
            )),
            Error::Undecoded,
            "{filter}"
        );
    }
}

// PostScript calculator functions (Type 4): reading.

/// Verifies: REQ-PDF-242. Technique: syntax testing (nothing, a number,
/// a procedure followed by a token, two procedures; comments and white
/// space before). Oracle: specification (ISO 32000-2 section 7.10.5.1:
/// the program is one procedure), offsets counted in the text.
#[test]
fn a_program_is_one_procedure() {
    for (program, offset) in [
        ("", 0),
        ("  % none\n", 9),
        ("  1 2", 2),
        ("{ 1 } 2", 6),
        ("{1}{2}", 3),
    ] {
        assert_eq!(
            program_refusal(program),
            Error::Procedure { offset },
            "{program:?}"
        );
    }
    let commented = function_from(&calculator_bytes("% a comment\n{ 2 mul } % another", 1, 1));
    assert_eq!(evaluate_once(&commented, &[1.5]), Ok(vec![3.0]));
}

/// Verifies: REQ-PDF-242. Technique: syntax testing (an operator of
/// PostScript outside Table 42, after a comment; a string, a literal and
/// an immediately evaluated name, each mark; a real past single
/// precision). Oracle: specification (ISO 32000-2 section 7.10.5.1 and
/// Table 42; PostScript Language Reference Appendix B: a real's range),
/// offsets counted in the text.
#[test]
fn only_numbers_operators_and_procedures_are_read() {
    for (program, needle) in [
        ("{ pop 1 dict }", "dict"),
        ("{ pop % exec\n exec }", "exec "),
        ("{ pop 1 2 Add }", "Add"),
    ] {
        assert_eq!(
            program_refusal(program),
            Error::Operator {
                offset: offset_of(program, needle)
            },
            "{program:?}"
        );
    }
    for (program, needle) in [
        ("{ (a) }", "("),
        ("{ <61> }", "<"),
        ("{ /add }", "/"),
        ("{ //add }", "/"),
        ("{ [ }", "["),
        ("{ ] }", "]"),
        ("{ << }", "<"),
        ("{ >> }", ">"),
    ] {
        assert_eq!(
            program_refusal(program),
            Error::Token {
                offset: offset_of(program, needle)
            },
            "{program:?}"
        );
    }
    assert_eq!(program_refusal("{ pop 1e39 }"), Error::Number { offset: 6 });
    assert_eq!(stack_after("1e29", 1), Ok(vec![1e29]));
}

/// Verifies: REQ-PDF-242. Technique: syntax testing (a procedure alone,
/// before a number, at the end; a conditional without its procedures,
/// with one too many, three procedures). Oracle: specification (ISO
/// 32000-2 section 7.10.5.1: braces enclose a procedure only as an operand
/// of the if or ifelse right after it), offsets counted in the text.
#[test]
fn procedures_are_the_operands_of_conditionals() {
    for (program, needle) in [
        ("{ { 1 } }", "{ 1"),
        ("{ true { 1 } 2 if }", "{ 1"),
        ("{ if }", "if"),
        ("{ true { 1 } { 2 } if }", "if"),
        ("{ true { 1 } ifelse }", "ifelse"),
        ("{ true { 1 } { 2 } { 3 } ifelse }", "{ 1"),
        ("{ true { 1 } { 2 } }", "{ 1"),
        ("{ true { 1 } true }", "{ 1"),
        ("{ true { 1 } add }", "{ 1"),
    ] {
        assert_eq!(
            program_refusal(program),
            Error::Conditional {
                offset: offset_of(program, needle)
            },
            "{program}"
        );
    }
}

/// Verifies: REQ-PDF-242. Technique: syntax testing (a closing
/// parenthesis, a procedure not closed). Oracle: specification of the
/// lexer (PostScript Language Reference section 3.2: its errors refuse
/// the program, with their offsets).
#[test]
fn the_lexer_s_refusals_refuse_the_program() {
    assert_eq!(
        program_refusal("{ 1 ) }"),
        Error::Program(postscript::Error::Unexpected { offset: 4 })
    );
    assert_eq!(
        program_refusal("{ 1 "),
        Error::Program(postscript::Error::Unterminated { offset: 0 })
    );
}

/// `depth` procedures nested, the outermost the program's own, each but
/// the innermost holding `true`, the next and `if`.
fn nested_program(depth: usize) -> String {
    format!(
        "{{ pop {}1{} }}",
        "true { ".repeat(depth - 1),
        " } if".repeat(depth - 1)
    )
}

/// Verifies: REQ-PDF-242. Technique: boundary value analysis (procedures
/// nested as deep as the lexer allows, and a level deeper). Oracle:
/// specification of the lexer (`postscript::NESTING`: the deepest that
/// procedures nest, the outermost the first).
#[test]
fn procedures_nest_as_deep_as_the_lexer_allows() {
    let deepest = function_from(&calculator_bytes(
        &nested_program(postscript::NESTING),
        1,
        1,
    ));
    assert_eq!(evaluate_once(&deepest, &[0.0]), Ok(vec![1.0]));
    assert!(matches!(
        program_refusal(&nested_program(postscript::NESTING + 1)),
        Error::Program(postscript::Error::Nesting { .. })
    ));
}

// PostScript calculator functions (Type 4): the operators.

/// Verifies: REQ-PDF-242. Technique: equivalence partitioning (each
/// arithmetic operator on integers, on reals, on a boolean; the
/// integers' overflow into reals, told by `idiv`'s typecheck on a real).
/// Oracle: specification (PostScript Language Reference chapter 8, each
/// operator's entry), values worked out by hand.
#[test]
fn arithmetic_operators_compute_as_the_reference_defines() {
    for (body, expected) in [
        ("3 4 add", 7.0),
        ("1.5 2 add", 3.5),
        ("2147483647 1 add", 2_147_483_648.0),
        ("5 3 sub", 2.0),
        ("6 7 mul", 42.0),
        ("65536 65536 mul", 4_294_967_296.0),
        ("3 2 div", 1.5),
        ("7 2 idiv", 3.0),
        ("-7 2 idiv", -3.0),
        ("5 3 mod", 2.0),
        ("-5 3 mod", -2.0),
        ("5 -3 mod", 2.0),
        ("-2147483648 -1 mod", 0.0),
        ("-3 abs", 3.0),
        ("-4.5 abs", 4.5),
        ("-2147483648 abs", 2_147_483_648.0),
        ("4.5 neg", -4.5),
        ("-3 neg", 3.0),
        ("-2147483648 neg", 2_147_483_648.0),
        ("3.2 ceiling", 4.0),
        ("-4.8 ceiling", -4.0),
        ("99 ceiling", 99.0),
        ("3.2 floor", 3.0),
        ("-4.8 floor", -5.0),
        ("3.2 round", 3.0),
        ("6.5 round", 7.0),
        ("-4.8 round", -5.0),
        ("-6.5 round", -6.0),
        ("0.49999997 round", 0.0),
        ("3.2 truncate", 3.0),
        ("-4.8 truncate", -4.0),
        ("-47.8 cvi", -47.0),
        ("520.9 cvi", 520.0),
        ("-7 cvi", -7.0),
        ("2147483520.0 cvi", 2_147_483_520.0),
        ("520 cvr", 520.0),
        ("100 sqrt", 10.0),
        ("1 ln", 0.0),
        ("1000 log", 3.0),
        ("90 sin", 1.0),
        ("0 cos", 1.0),
        ("0 1 atan", 0.0),
        ("1 0 atan", 90.0),
        ("-100 0 atan", 270.0),
        ("4 4 atan", 45.0),
        ("-1 -1 atan", 225.0),
        ("-1e-30 1 atan", 0.0),
        ("9 0.5 exp", 3.0),
        ("2 10 exp", 1024.0),
        ("-2 3 exp", -8.0),
    ] {
        assert_eq!(stack_after(body, 1), Ok(vec![expected]), "{body}");
    }
    for (body, expected) in [
        ("2 sqrt", 2.0_f64.sqrt()),
        ("30 sin", 30.0_f64.to_radians().sin()),
        ("90 cos", 90.0_f64.to_radians().cos()),
    ] {
        assert_eq!(stack_after(body, 1), Ok(vec![real_of(expected)]), "{body}");
    }
    // An integer stays one, and a result that overflows or any real is a
    // real, which `idiv` refuses.
    for body in [
        "3 4 add",
        "99 ceiling",
        "-47.8 cvi",
        "-7 cvi",
        "7 2 idiv",
        "-3 abs",
    ] {
        assert_eq!(
            stack_after(&format!("{body} 1 idiv"), 1).map(|_| ()),
            Ok(()),
            "{body}"
        );
    }
    for body in [
        "2147483647 1 add",
        "-2147483648 1 sub",
        "65536 65536 mul",
        "4 2 div",
        "-2147483648 abs",
        "-2147483648 neg",
        "3.2 floor",
        "520 cvr",
        "1.5 1 add",
    ] {
        let failure = stack_after(&format!("{body} 1 idiv"), 1);
        assert!(
            matches!(failure, Err(Failure::TypeCheck { .. })),
            "{body}: {failure:?}"
        );
    }
}

/// Why `body` fails, as `stack_after` runs it, and the offset of the
/// last `operator` in the program it runs.
fn failure_at(body: &str, operator: &str) -> (Failure, usize) {
    let program = format!("{{ pop {body} }}");
    let offset = program
        .rfind(operator)
        .expect("the operator is in the program");
    (failure_of(&program), offset)
}

/// Verifies: REQ-PDF-242. Technique: equivalence partitioning (each
/// error each arithmetic operator lists: a boolean, a real where an
/// integer is wanted, division by zero, a quotient past 32 bits, a
/// negative root or logarithm, cvi past 32 bits, atan of 0 over 0, a
/// power with no real value, a real past single precision). Oracle:
/// specification (PostScript Language Reference chapter 8 and section
/// 3.11), each failure at its operator's offset.
#[test]
fn arithmetic_operators_fail_with_the_reference_s_errors() {
    let type_check = |offset| Failure::TypeCheck { offset };
    let range_check = |offset| Failure::RangeCheck { offset };
    let undefined = |offset| Failure::UndefinedResult { offset };
    for (body, operator, kind) in [
        ("true 1 add", "add", type_check as fn(usize) -> Failure),
        ("true abs", "abs", type_check),
        ("true neg", "neg", type_check),
        ("true floor", "floor", type_check),
        ("true cvi", "cvi", type_check),
        ("true cvr", "cvr", type_check),
        ("true sin", "sin", type_check),
        ("1 true div", "div", type_check),
        ("7.0 2 idiv", "idiv", type_check),
        ("5.5 3 mod", "mod", type_check),
        ("1 0 div", "div", undefined),
        ("1 0 idiv", "idiv", undefined),
        ("-2147483648 -1 idiv", "idiv", undefined),
        ("5 0 mod", "mod", undefined),
        ("0 0 atan", "atan", undefined),
        ("-8 0.5 exp", "exp", undefined),
        ("0 -1 exp", "exp", undefined),
        ("3e38 10 mul", "mul", undefined),
        ("-1 sqrt", "sqrt", range_check),
        ("0 ln", "ln", range_check),
        ("-1 log", "log", range_check),
        ("3e9 cvi", "cvi", range_check),
    ] {
        let (failure, offset) = failure_at(body, operator);
        assert_eq!(failure, kind(offset), "{body}");
    }
}

/// Verifies: REQ-PDF-242. Technique: equivalence partitioning (numbers
/// equal and not, of both types; booleans; a boolean and a number; each
/// ordering at, above and below; booleans and integers for each logical
/// operator; shifts left, right, past 31). Oracle: specification
/// (PostScript Language Reference chapter 8: eq, ne, ge, gt, le, lt, and,
/// or, xor, not, bitshift, true, false), values worked out by hand.
#[test]
fn relational_boolean_and_bitwise_operators_compute_as_the_reference_defines() {
    for (body, expected) in [
        ("4.0 4 eq", true),
        ("-2.0 -3 eq", false),
        ("16777217 16777216.0 eq", false),
        ("true true eq", true),
        ("true false eq", false),
        ("true 1 eq", false),
        ("1 true eq", false),
        ("true 1 ne", true),
        ("3.0 3 ne", false),
        ("4.2 4 ge", true),
        ("4.2 4.2 ge", true),
        ("4 4.2 ge", false),
        ("4.2 4 gt", true),
        ("4.2 4.2 gt", false),
        ("4.2 4 le", false),
        ("4.2 4.2 le", true),
        ("4.2 6 lt", true),
        ("4.2 4.2 lt", false),
        ("true false and", false),
        ("true true and", true),
        ("false true or", true),
        ("false false or", false),
        ("true true xor", false),
        ("true false xor", true),
        ("true not", false),
        ("false not", true),
        ("true", true),
        ("false", false),
    ] {
        assert_eq!(truth_of(body), Ok(expected), "{body}");
    }
    for (body, expected) in [
        ("52 7 and", 4.0),
        ("17 5 or", 21.0),
        ("7 3 xor", 4.0),
        ("52 not", -53.0),
        ("7 3 bitshift", 56.0),
        ("142 -3 bitshift", 17.0),
        ("-1 -24 bitshift", 255.0),
        ("1 31 bitshift", -2_147_483_648.0),
        ("1 32 bitshift", 0.0),
        ("1 -32 bitshift", 0.0),
        ("-1 -31 bitshift", 1.0),
    ] {
        assert_eq!(stack_after(body, 1), Ok(vec![expected]), "{body}");
    }
    let type_check = |offset| Failure::TypeCheck { offset };
    for (body, operator) in [
        ("true 1 gt", "gt"),
        ("1 true lt", "lt"),
        ("true 1 and", "and"),
        ("1.0 1 or", "or"),
        ("1.5 not", "not"),
        ("1.0 1 bitshift", "bitshift"),
        ("1 true bitshift", "bitshift"),
    ] {
        let (failure, offset) = failure_at(body, operator);
        assert_eq!(failure, type_check(offset), "{body}");
    }
}

/// Verifies: REQ-PDF-242. Technique: decision table (if and ifelse on
/// true and false, nested; a condition that is no boolean; no condition).
/// Oracle: specification (PostScript Language Reference chapter 8: if
/// runs its procedure where its boolean is true, ifelse its first or its
/// second; a typecheck or a stackunderflow otherwise, at the procedure's
/// brace, where its jump stands).
#[test]
fn conditionals_run_the_procedure_their_boolean_chooses() {
    for (body, expected) in [
        ("5 true { 1 } if", 1.0),
        ("5 false { 1 } if", 5.0),
        ("true { 1 } { 2 } ifelse", 1.0),
        ("false { 1 } { 2 } ifelse", 2.0),
        ("1 2 lt { 3 4 gt { 10 } { 20 } ifelse } { 30 } ifelse", 20.0),
        ("2 1 lt { 10 } { false { 20 } { 30 } ifelse } ifelse", 30.0),
    ] {
        assert_eq!(stack_after(body, 1), Ok(vec![expected]), "{body}");
    }
    assert_eq!(
        failure_of("{ pop 1 { 2 } if }"),
        Failure::TypeCheck { offset: 8 }
    );
    assert_eq!(
        failure_of("{ pop { 2 } if }"),
        Failure::StackUnderflow { offset: 6 }
    );
}

/// Verifies: REQ-PDF-242. Technique: equivalence partitioning (each stack
/// operator, with a count of zero, within the stack and past it,
/// negative, a real; roll each way and past a turn). Oracle:
/// specification (PostScript Language Reference chapter 8: copy, dup,
/// exch, index, pop, roll; a negative count a rangecheck and one deeper
/// than the stack a stackunderflow, as Ghostscript has them), values
/// worked out by hand.
#[test]
fn stack_operators_move_values_as_the_reference_defines() {
    for (body, expected) in [
        ("1 2 3 2 copy", &[1.0, 2.0, 3.0, 2.0, 3.0][..]),
        ("1 2 3 0 copy", &[1.0, 2.0, 3.0][..]),
        ("1 2 dup", &[1.0, 2.0, 2.0][..]),
        ("1 2 3 exch", &[1.0, 3.0, 2.0][..]),
        ("1 2 3 4 0 index", &[1.0, 2.0, 3.0, 4.0, 4.0][..]),
        ("1 2 3 4 3 index", &[1.0, 2.0, 3.0, 4.0, 1.0][..]),
        ("1 2 pop", &[1.0][..]),
        ("1 2 3 3 -1 roll", &[2.0, 3.0, 1.0][..]),
        ("1 2 3 3 1 roll", &[3.0, 1.0, 2.0][..]),
        ("1 2 3 3 0 roll", &[1.0, 2.0, 3.0][..]),
        ("1 2 3 3 5 roll", &[2.0, 3.0, 1.0][..]),
        (
            "1 2 3 4 5 6 7 5 2 roll",
            &[1.0, 2.0, 6.0, 7.0, 3.0, 4.0, 5.0][..],
        ),
        ("9 0 2 roll", &[9.0][..]),
    ] {
        assert_eq!(
            stack_after(body, expected.len()).as_deref(),
            Ok(expected),
            "{body}"
        );
    }
    let underflow = |offset| Failure::StackUnderflow { offset };
    let range_check = |offset| Failure::RangeCheck { offset };
    let type_check = |offset| Failure::TypeCheck { offset };
    for (body, operator, kind) in [
        ("1 2 3 copy", "copy", underflow as fn(usize) -> Failure),
        ("copy", "copy", underflow),
        ("1 -1 copy", "copy", range_check),
        ("1 1.0 copy", "copy", type_check),
        ("dup", "dup", underflow),
        ("1 exch", "exch", underflow),
        ("1 2 2 index", "index", underflow),
        ("1 -1 index", "index", range_check),
        ("1 2 1.5 index", "index", type_check),
        ("pop", "pop", underflow),
        ("1 roll", "roll", underflow),
        ("1 2 3 1 roll", "roll", underflow),
        ("1 2 -1 1 roll", "roll", range_check),
        ("1 2 2 1.5 roll", "roll", type_check),
        ("1 2 2.0 1 roll", "roll", type_check),
    ] {
        let (failure, offset) = failure_at(body, operator);
        assert_eq!(failure, kind(offset), "{body}");
    }
}

// PostScript calculator functions (Type 4): the bounds.

/// Verifies: REQ-PDF-242. Technique: boundary value analysis (the stack
/// full at 100 values, the input among them, by numbers and by copy, and
/// a value more by a number, dup and copy). Oracle: specification (ISO
/// 32000-2 section 7.10.5.1 and Annex C: the operand stack holds 100
/// values; PostScript Language Reference section 3.11: a push past it is
/// a stackoverflow, at the offset of what pushed it).
#[test]
fn the_operand_stack_holds_100_values() {
    assert_eq!(STACK, 100);
    // The input and 99 numbers fill the stack.
    let full = "1 ".repeat(STACK - 1);
    let function = function_from(&calculator_bytes(&format!("{{ {full}}}"), 1, 1));
    assert_eq!(evaluate_once(&function, &[0.0]), Ok(vec![1.0]));
    for extra in ["2", "dup"] {
        let program = format!("{{ {full}{extra} }}");
        let offset = full.len() + 2;
        assert_eq!(
            failure_of(&program),
            Failure::StackOverflow { offset },
            "{extra}"
        );
    }
    // The input, 98 numbers and the count; copied, one fills the stack
    // and two pass it.
    let almost = "1 ".repeat(STACK - 2);
    let filled = function_from(&calculator_bytes(&format!("{{ {almost}1 copy }}"), 1, 1));
    assert_eq!(evaluate_once(&filled, &[0.0]), Ok(vec![1.0]));
    let program = format!("{{ {almost}2 copy }}");
    let offset = offset_of(&program, "copy");
    assert_eq!(failure_of(&program), Failure::StackOverflow { offset });
}

/// Verifies: REQ-PDF-242. Technique: equivalence partitioning (fewer
/// values left than the outputs, a boolean among them, more values than
/// the outputs). Oracle: specification (ISO 32000-2 section 7.10.5.1:
/// the outputs are the values left on the stack, the first the deepest;
/// too few a stackunderflow and a boolean a typecheck, at the program's
/// closing brace; those below the outputs left out is the crate's
/// documented choice).
#[test]
fn the_outputs_are_the_values_left_on_top() {
    let program = "{ pop 1 }";
    let end = offset_of(program, "}");
    let two = function_from(&calculator_bytes(program, 1, 2));
    assert_eq!(
        evaluate_once(&two, &[0.0]),
        Err(Failure::StackUnderflow { offset: end })
    );
    let program = "{ pop true }";
    assert_eq!(
        failure_of(program),
        Failure::TypeCheck {
            offset: offset_of(program, "}")
        }
    );
    let deeper = function_from(&calculator_bytes("{ 1 2 3 }", 1, 2));
    assert_eq!(evaluate_once(&deeper, &[0.0]), Ok(vec![2.0, 3.0]));
    let inputs = function_from(&calculator_bytes("{ }", 3, 3));
    assert_eq!(
        evaluate_once(&inputs, &[1.0, 2.0, 3.0]),
        Ok(vec![1.0, 2.0, 3.0])
    );
}

/// Verifies: REQ-PDF-242. Technique: boundary value analysis (programs
/// that run as many instructions as the fuel, and one more; a longer
/// program whose skipped procedure runs none). Oracle: specification of
/// the crate's bound (`FUEL`: the instructions one evaluation runs, each
/// counted, a jump among them; past it the evaluation fails, its work
/// spent).
#[test]
fn the_fuel_bounds_the_instructions_an_evaluation_runs() {
    assert_eq!(FUEL, 65_536);
    let pairs = usize::try_from(FUEL / 2 - 1).expect("small");
    let exact = format!("{{ pop {}1 }}", "1 pop ".repeat(pairs));
    let function = function_from(&calculator_bytes(&exact, 1, 1));
    let budget = ample();
    let mut output = [0.0];
    assert_eq!(function.evaluate(&[0.0], &mut output, &budget), Ok(()));
    assert_eq!(budget.drawn(Resource::Work), FUEL + 1);
    let over = format!("{{ pop {}1 dup }}", "1 pop ".repeat(pairs));
    let function = function_from(&calculator_bytes(&over, 1, 1));
    let budget = ample();
    assert_eq!(
        function.evaluate(&[0.0], &mut output, &budget),
        Err(Failure::Fuel)
    );
    assert_eq!(budget.drawn(Resource::Work), FUEL + 1);
    let skipped = format!("{{ pop false {{ {}}} if 7 }}", "1 pop ".repeat(pairs + 10));
    let function = function_from(&calculator_bytes(&skipped, 1, 1));
    let budget = ample();
    assert_eq!(function.evaluate(&[0.0], &mut output, &budget), Ok(()));
    assert_eq!((output, budget.drawn(Resource::Work)), ([7.0], 1 + 4));
}

// The property: random programs against a reference evaluator.

/// The names of Table 42's operators but the conditionals, `true` and
/// `false`.
const OPERATOR_NAMES: [&str; 38] = [
    "abs", "add", "atan", "ceiling", "cos", "cvi", "cvr", "div", "exp", "floor", "idiv", "ln",
    "log", "mod", "mul", "neg", "round", "sin", "sqrt", "sub", "truncate", "and", "bitshift", "eq",
    "ge", "gt", "le", "lt", "ne", "not", "or", "xor", "copy", "dup", "exch", "index", "pop",
    "roll",
];

/// A token of a random program, as it is written.
#[derive(Debug, Clone)]
enum Spelled {
    /// An integer.
    Integer(i32),
    /// A real, as its text.
    Real(String),
    /// `true` or `false`.
    Truth(bool),
    /// An operator of Table 42.
    Operator(&'static str),
    /// `{ ... } if`.
    If(Vec<Spelled>),
    /// `{ ... } { ... } ifelse`.
    IfElse(Vec<Spelled>, Vec<Spelled>),
}

/// The text of `tokens`, separated by spaces.
fn spelled_text(tokens: &[Spelled]) -> String {
    let words: Vec<String> = tokens
        .iter()
        .map(|token| match token {
            Spelled::Integer(integer) => integer.to_string(),
            Spelled::Real(text) => text.clone(),
            Spelled::Truth(truth) => truth.to_string(),
            Spelled::Operator(name) => (*name).to_owned(),
            Spelled::If(body) => format!("{{ {} }} if", spelled_text(body)),
            Spelled::IfElse(then, otherwise) => {
                format!(
                    "{{ {} }} {{ {} }} ifelse",
                    spelled_text(then),
                    spelled_text(otherwise)
                )
            }
        })
        .collect();
    words.join(" ")
}

/// Random tokens: small integers most, any integer, reals, booleans,
/// operators, and conditionals of them.
fn spelled_tokens() -> impl Strategy<Value = Vec<Spelled>> {
    let leaf = prop_oneof![
        4 => (-4_i32..=4).prop_map(Spelled::Integer),
        1 => any::<i32>().prop_map(Spelled::Integer),
        2 => (-100_000_i32..100_000, 0_u8..4).prop_map(|(mantissa, places)| {
            Spelled::Real(format!("{mantissa}e-{places}"))
        }),
        1 => any::<bool>().prop_map(Spelled::Truth),
        8 => prop::sample::select(&OPERATOR_NAMES[..]).prop_map(Spelled::Operator),
    ];
    let token = leaf.prop_recursive(3, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Spelled::If),
            (
                prop::collection::vec(inner.clone(), 0..6),
                prop::collection::vec(inner, 0..6)
            )
                .prop_map(|(then, otherwise)| Spelled::IfElse(then, otherwise)),
        ]
    });
    prop::collection::vec(token, 0..24)
}

/// A value on the reference's stack.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Operand {
    /// An integer.
    Int(i32),
    /// A real.
    Real(f32),
    /// A boolean.
    Bool(bool),
}

/// The errors of the PostScript Language Reference section 3.11 the
/// operators of Table 42 meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostScriptError {
    /// `stackoverflow`.
    StackOverflow,
    /// `stackunderflow`.
    StackUnderflow,
    /// `typecheck`.
    TypeCheck,
    /// `rangecheck`.
    RangeCheck,
    /// `undefinedresult`.
    UndefinedResult,
}

/// The PostScript error a failure of the crate is.
fn error_class(failure: Failure) -> PostScriptError {
    match failure {
        Failure::StackOverflow { .. } => PostScriptError::StackOverflow,
        Failure::StackUnderflow { .. } => PostScriptError::StackUnderflow,
        Failure::TypeCheck { .. } => PostScriptError::TypeCheck,
        Failure::RangeCheck { .. } => PostScriptError::RangeCheck,
        Failure::UndefinedResult { .. } => PostScriptError::UndefinedResult,
        other => panic!("no PostScript error: {other:?}"),
    }
}

/// The reference evaluator: an operand stack of the Reference's values,
/// the operators written from chapter 8 of the PostScript Language
/// Reference with the crate's documented choices, apart from its code.
#[derive(Debug, Default)]
struct ReferenceMachine {
    /// The values, the bottom first.
    stack: Vec<Operand>,
}

/// A real result, single precision: an `undefinedresult` where it is no
/// finite real.
fn real_result(value: f64) -> Result<Operand, PostScriptError> {
    let rounded = real_of(value);
    if rounded.is_finite() {
        Ok(Operand::Real(rounded))
    } else {
        Err(PostScriptError::UndefinedResult)
    }
}

/// An integer result of two integers' exact `value`: a real where it is
/// past 32 bits.
#[expect(
    clippy::cast_precision_loss,
    reason = "an integer past 32 bits becomes the nearest real"
)]
fn integer_result(value: i64) -> Operand {
    i32::try_from(value).map_or(Operand::Real(value as f32), Operand::Int)
}

impl ReferenceMachine {
    /// Pushes `operand`: a stackoverflow at 100 values.
    fn push(&mut self, operand: Operand) -> Result<(), PostScriptError> {
        if self.stack.len() == STACK {
            return Err(PostScriptError::StackOverflow);
        }
        self.stack.push(operand);
        Ok(())
    }

    /// Pops the top value.
    fn pop(&mut self) -> Result<Operand, PostScriptError> {
        self.stack.pop().ok_or(PostScriptError::StackUnderflow)
    }

    /// Pops `count` values, the deepest first, after checking there are
    /// that many.
    fn operands<const COUNT: usize>(&mut self) -> Result<[Operand; COUNT], PostScriptError> {
        if self.stack.len() < COUNT {
            return Err(PostScriptError::StackUnderflow);
        }
        let start = self.stack.len() - COUNT;
        let taken: Vec<Operand> = self.stack.drain(start..).collect();
        Ok(taken.try_into().expect("COUNT values"))
    }

    /// Runs `tokens`.
    fn execute(&mut self, tokens: &[Spelled]) -> Result<(), PostScriptError> {
        for token in tokens {
            match token {
                Spelled::Integer(integer) => self.push(Operand::Int(*integer))?,
                Spelled::Real(text) => {
                    self.push(Operand::Real(real_of(text.parse().expect("a real"))))?;
                }
                Spelled::Truth(truth) => self.push(Operand::Bool(*truth))?,
                Spelled::Operator(name) => self.operator(name)?,
                Spelled::If(body) => {
                    if self.condition()? {
                        self.execute(body)?;
                    }
                }
                Spelled::IfElse(then, otherwise) => {
                    let chosen = if self.condition()? { then } else { otherwise };
                    self.execute(chosen)?;
                }
            }
        }
        Ok(())
    }

    /// Pops an `if`'s or `ifelse`'s boolean.
    fn condition(&mut self) -> Result<bool, PostScriptError> {
        match self.pop()? {
            Operand::Bool(truth) => Ok(truth),
            _ => Err(PostScriptError::TypeCheck),
        }
    }

    /// Runs the operator `name`.
    fn operator(&mut self, name: &str) -> Result<(), PostScriptError> {
        let pushed = match name {
            "pop" | "exch" | "dup" | "copy" | "index" | "roll" => self.stack_operator(name)?,
            "eq" | "ne" | "ge" | "gt" | "le" | "lt" | "and" | "or" | "xor" | "not" | "bitshift" => {
                Some(self.relational(name)?)
            }
            _ => Some(self.arithmetic(name)?),
        };
        pushed.map_or(Ok(()), |operand| self.push(operand))
    }

    /// The result of the arithmetic operator `name`.
    fn arithmetic(&mut self, name: &str) -> Result<Operand, PostScriptError> {
        use PostScriptError::{RangeCheck, UndefinedResult};
        match name {
            "add" | "sub" | "mul" => match self.operands()? {
                [Operand::Int(first), Operand::Int(second)] => {
                    let (first, second) = (i64::from(first), i64::from(second));
                    Ok(integer_result(match name {
                        "add" => first + second,
                        "sub" => first - second,
                        _ => first * second,
                    }))
                }
                [first, second] => {
                    let (first, second) = (number_of(first)?, number_of(second)?);
                    real_result(match name {
                        "add" => first + second,
                        "sub" => first - second,
                        _ => first * second,
                    })
                }
            },
            "div" | "exp" => {
                let [first, second] = self.operands()?;
                let (first, second) = (number_of(first)?, number_of(second)?);
                real_result(if name == "div" {
                    first / second
                } else {
                    first.powf(second)
                })
            }
            "idiv" | "mod" => {
                let [first, second] = self.operands()?;
                let (first, second) = (integer_of(first)?, integer_of(second)?);
                match (name, first.checked_div(second)) {
                    (_, None) if second == 0 => Err(UndefinedResult),
                    ("idiv", quotient) => quotient.map(Operand::Int).ok_or(UndefinedResult),
                    _ if second == -1 => Ok(Operand::Int(0)),
                    _ => Ok(Operand::Int(first % second)),
                }
            }
            "atan" => {
                let [first, second] = self.operands()?;
                let (numerator, denominator) = (number_of(first)?, number_of(second)?);
                if numerator == 0.0 && denominator == 0.0 {
                    return Err(UndefinedResult);
                }
                let mut degrees = numerator.atan2(denominator).to_degrees();
                if degrees < 0.0 {
                    degrees += 360.0;
                }
                let angle = real_of(degrees);
                Ok(Operand::Real(if angle >= 360.0 {
                    angle - 360.0
                } else {
                    angle
                }))
            }
            "abs" | "neg" | "ceiling" | "floor" | "round" | "truncate" | "cvi" => {
                self.typed_unary(name)
            }
            "cvr" => real_result(number_of(self.pop()?)?),
            "sqrt" | "ln" | "log" => {
                let value = number_of(self.pop()?)?;
                if (name == "sqrt" && value < 0.0) || (name != "sqrt" && value <= 0.0) {
                    return Err(RangeCheck);
                }
                real_result(match name {
                    "sqrt" => value.sqrt(),
                    "ln" => value.ln(),
                    _ => value.log10(),
                })
            }
            _ => {
                let radians = number_of(self.pop()?)?.to_radians();
                real_result(if name == "sin" {
                    radians.sin()
                } else {
                    radians.cos()
                })
            }
        }
    }

    /// The result of the arithmetic operator `name` of one operand whose
    /// result is of its operand's type, or an integer.
    fn typed_unary(&mut self, name: &str) -> Result<Operand, PostScriptError> {
        use PostScriptError::{RangeCheck, TypeCheck};
        match name {
            "abs" | "neg" => match self.pop()? {
                Operand::Int(i32::MIN) => Ok(Operand::Real(2_147_483_648.0)),
                Operand::Int(integer) => Ok(Operand::Int(if name == "abs" {
                    integer.abs()
                } else {
                    -integer
                })),
                Operand::Real(real) => Ok(Operand::Real(if name == "abs" {
                    real.abs()
                } else {
                    -real
                })),
                Operand::Bool(_) => Err(TypeCheck),
            },
            "ceiling" | "floor" | "round" | "truncate" => match self.pop()? {
                Operand::Int(integer) => Ok(Operand::Int(integer)),
                Operand::Real(real) => Ok(Operand::Real(match name {
                    "ceiling" => real.ceil(),
                    "floor" => real.floor(),
                    "truncate" => real.trunc(),
                    _ if real - real.floor() >= 0.5 => real.floor() + 1.0,
                    _ => real.floor(),
                })),
                Operand::Bool(_) => Err(TypeCheck),
            },
            "cvi" => match self.pop()? {
                Operand::Int(integer) => Ok(Operand::Int(integer)),
                Operand::Real(real) => {
                    let whole = f64::from(real.trunc());
                    if whole < f64::from(i32::MIN) || whole > f64::from(i32::MAX) {
                        return Err(RangeCheck);
                    }
                    Ok(Operand::Int(whole_integer(whole)))
                }
                Operand::Bool(_) => Err(TypeCheck),
            },
            _ => unreachable!("an arithmetic operator of one operand"),
        }
    }

    /// The result of the relational, boolean or bitwise operator `name`.
    #[expect(
        clippy::float_cmp,
        reason = "eq compares two numbers by their values, exactly, as the Reference defines it"
    )]
    fn relational(&mut self, name: &str) -> Result<Operand, PostScriptError> {
        use PostScriptError::TypeCheck;
        if name == "not" {
            return match self.pop()? {
                Operand::Bool(truth) => Ok(Operand::Bool(!truth)),
                Operand::Int(integer) => Ok(Operand::Int(!integer)),
                Operand::Real(_) => Err(TypeCheck),
            };
        }
        let [first, second] = self.operands()?;
        match name {
            "eq" | "ne" => {
                let equal = match (first, second) {
                    (Operand::Bool(first), Operand::Bool(second)) => first == second,
                    (Operand::Bool(_), _) | (_, Operand::Bool(_)) => false,
                    (first, second) => number_of(first)? == number_of(second)?,
                };
                Ok(Operand::Bool(equal == (name == "eq")))
            }
            "ge" | "gt" | "le" | "lt" => {
                let (first, second) = (number_of(first)?, number_of(second)?);
                Ok(Operand::Bool(match name {
                    "ge" => first >= second,
                    "gt" => first > second,
                    "le" => first <= second,
                    _ => first < second,
                }))
            }
            "and" | "or" | "xor" => match (first, second) {
                (Operand::Bool(first), Operand::Bool(second)) => Ok(Operand::Bool(match name {
                    "and" => first && second,
                    "or" => first || second,
                    _ => first != second,
                })),
                (Operand::Int(first), Operand::Int(second)) => Ok(Operand::Int(match name {
                    "and" => first & second,
                    "or" => first | second,
                    _ => first ^ second,
                })),
                _ => Err(TypeCheck),
            },
            _ => {
                let (value, count) = (integer_of(first)?, integer_of(second)?);
                let bits = u32::from_ne_bytes(value.to_ne_bytes());
                let shifted = if count >= 32 || count <= -32 {
                    0
                } else if count >= 0 {
                    bits << count
                } else {
                    bits >> -count
                };
                Ok(Operand::Int(i32::from_ne_bytes(shifted.to_ne_bytes())))
            }
        }
    }

    /// Runs the stack operator `name`; the value it pushes last, if one.
    fn stack_operator(&mut self, name: &str) -> Result<Option<Operand>, PostScriptError> {
        use PostScriptError::{RangeCheck, StackUnderflow};
        match name {
            "pop" => self.pop().map(|_| None),
            "exch" => {
                let [first, second] = self.operands()?;
                self.push(second)?;
                Ok(Some(first))
            }
            "dup" => {
                let [top] = self.operands()?;
                self.push(top)?;
                Ok(Some(top))
            }
            "copy" | "index" => {
                let count = integer_of(self.pop()?)?;
                let count = usize::try_from(count).map_err(|_| RangeCheck)?;
                let len = self.stack.len();
                if name == "index" {
                    return if count < len {
                        Ok(Some(self.stack[len - 1 - count]))
                    } else {
                        Err(StackUnderflow)
                    };
                }
                if count > len {
                    return Err(StackUnderflow);
                }
                for place in len - count..len {
                    self.push(self.stack[place])?;
                }
                Ok(None)
            }
            _ => {
                let [count, turn] = self.operands()?;
                let (count, turn) = (integer_of(count)?, integer_of(turn)?);
                let count = usize::try_from(count).map_err(|_| RangeCheck)?;
                let len = self.stack.len();
                if count > len {
                    return Err(StackUnderflow);
                }
                if count > 0 {
                    let turn = turn.rem_euclid(i32::try_from(count).expect("at most 100"));
                    self.stack[len - count..]
                        .rotate_right(usize::try_from(turn).expect("not negative"));
                }
                Ok(None)
            }
        }
    }
}

/// `operand` as a number, a typecheck where it is a boolean.
fn number_of(operand: Operand) -> Result<f64, PostScriptError> {
    match operand {
        Operand::Int(integer) => Ok(f64::from(integer)),
        Operand::Real(real) => Ok(f64::from(real)),
        Operand::Bool(_) => Err(PostScriptError::TypeCheck),
    }
}

/// `operand` as an integer, a typecheck where it is none.
fn integer_of(operand: Operand) -> Result<i32, PostScriptError> {
    match operand {
        Operand::Int(integer) => Ok(integer),
        _ => Err(PostScriptError::TypeCheck),
    }
}

/// The whole number `whole`, within 32 bits, as an integer.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the whole number is within 32 bits"
)]
fn whole_integer(whole: f64) -> i32 {
    whole as i32
}

/// What the reference gives for `tokens` run on `input`, `outputs`
/// values clipped to [-1000, 1000].
fn reference_outputs(
    tokens: &[Spelled],
    input: &[f32],
    outputs: usize,
) -> Result<Vec<f32>, PostScriptError> {
    let mut machine = ReferenceMachine::default();
    for value in input {
        machine.push(Operand::Real(*value))?;
    }
    machine.execute(tokens)?;
    let len = machine.stack.len();
    if len < outputs {
        return Err(PostScriptError::StackUnderflow);
    }
    machine.stack[len - outputs..]
        .iter()
        .map(|operand| match operand {
            Operand::Int(integer) => Ok(real_of(f64::from(*integer))),
            Operand::Real(real) => Ok(*real),
            Operand::Bool(_) => Err(PostScriptError::TypeCheck),
        })
        .map(|value| value.map(|value| value.clamp(-1000.0, 1000.0)))
        .collect()
}

/// What the crate gives for `tokens` run on `input`, as the reference
/// says it.
fn crate_outputs(
    tokens: &[Spelled],
    input: &[f32],
    outputs: usize,
) -> Result<Vec<f32>, PostScriptError> {
    let bytes = stream_bytes(
        &format!(
            "/FunctionType 4 /Domain [{}] /Range [{}]",
            intervals_text(input.len(), "-10", "10"),
            intervals_text(outputs, "-1000", "1000")
        ),
        format!("{{ {} }}", spelled_text(tokens)).as_bytes(),
    );
    evaluate_once(&function_from(&bytes), input).map_err(error_class)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-242. Technique: differential testing (random
    /// programs of numbers, booleans, Table 42's operators and nested
    /// conditionals, on random inputs). Oracle: reference implementation
    /// (an evaluator written in this test from the PostScript Language
    /// Reference, chapter 8 and section 3.11, apart from the crate's code:
    /// the outputs are equal, or both fail with the same PostScript
    /// error).
    #[test]
    fn random_programs_agree_with_the_reference_evaluator(
        tokens in spelled_tokens(),
        input in prop::collection::vec(atomos_testkit::floats::within(-10.0_f32..10.0), 1..=3),
        outputs in 1_usize..=3,
    ) {
        prop_assert_eq!(
            crate_outputs(&tokens, &input, outputs),
            reference_outputs(&tokens, &input, outputs)
        );
    }
}
