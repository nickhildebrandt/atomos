// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-242.
//!
//! A PostScript calculator function (Type 4, ISO 32000-2 section 7.10.5)
//! as atomos-pdf-interpret reads and evaluates it, interpreted with a
//! bounded stack and fuel, never compiled (decision 0254): the input's
//! first byte gives the function's inputs and outputs, one to four each,
//! the next bytes an input value each, and the rest is the program, the
//! data of the function's stream. The program is read or refused, never a
//! panic, and a function read has the inputs and outputs its domain and
//! range give it. It is evaluated at the inputs given, at its domain's
//! ends, outside them and at no number, on a budget whose work runs out
//! after a few evaluations at full fuel; each evaluation ends, in outputs
//! within the range or a failure, and spends of the budget exactly the
//! work it did: at least a unit and at most the fuel and one where it
//! ends in outputs or a PostScript error, the fuel and one where it runs
//! out of fuel, and nothing where the budget refused the work. A function
//! dropped gives back every byte it held of the budget it was read on.
//! The functions are those of any PDF a person opens or prints.
//!
//! Dictionary: `fuzz/dict/postscript.dict`, PostScript's delimiters and the
//! operators of CMaps and Type 4 functions, given to AFL with `-x`.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource, Stop};
use atomos_pdf_interpret::function::{self, FUEL, Failure};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::object;

/// The bound of every output: the range is [-1000, 1000].
const BOUND: f32 = 1000.0;

/// The bound of every input: the domain is [-8, 8].
const DOMAIN: f32 = 8.0;

/// The work of the evaluations' budget: four evaluations at full fuel.
const WORK: u64 = 4 * (FUEL + 1);

/// `count` copies of the interval `[-bound bound]`, as an array's items.
fn intervals(count: usize, bound: f32) -> String {
    vec![format!("{} {bound}", -bound); count].join(" ")
}

fn exercise(data: &[u8]) {
    let Some((&shape, rest)) = data.split_first() else {
        return;
    };
    let inputs = usize::from(shape & 3) + 1;
    let outputs = usize::from((shape >> 2) & 3) + 1;
    let (values, program) = rest.split_at(inputs.min(rest.len()));
    let mut input: Vec<f32> = values
        .iter()
        .map(|value| (f32::from(*value) - 128.0) / 16.0)
        .collect();
    input.resize(inputs, 0.0);
    let mut bytes = format!(
        "<< /FunctionType 4 /Domain [{}] /Range [{}] /Length {} >>\nstream\n",
        intervals(inputs, DOMAIN),
        intervals(outputs, BOUND),
        program.len()
    )
    .into_bytes();
    bytes.extend_from_slice(program);
    bytes.extend_from_slice(b"\nendstream");
    let object = object::read(&bytes).expect("a stream of its length reads");
    let reading = Budget::new(BudgetLimits {
        bytes: 1 << 26,
        work: 1 << 16,
    });
    {
        let context = Context::new(reading.clone(), Limits::DEFAULT);
        let Ok(function) = function::read(&object, &context) else {
            return;
        };
        assert_eq!(
            (function.inputs(), function.outputs()),
            (inputs, outputs),
            "the domain and the range give the inputs and the outputs"
        );
        let budget = Budget::new(BudgetLimits {
            bytes: u64::MAX,
            work: WORK,
        });
        let mut output = vec![0.0; outputs];
        for point in [
            input,
            vec![-DOMAIN; inputs],
            vec![DOMAIN; inputs],
            vec![1e9; inputs],
            vec![f32::NAN; inputs],
        ] {
            let before = budget.drawn(Resource::Work);
            let evaluated = function.evaluate(&point, &mut output, &budget);
            let spent = budget.drawn(Resource::Work) - before;
            match evaluated {
                Ok(()) => {
                    assert!(
                        output.iter().all(|value| (-BOUND..=BOUND).contains(value)),
                        "the outputs are within the range: {output:?}"
                    );
                    assert!((1..=FUEL + 1).contains(&spent), "{spent} spent");
                }
                Err(Failure::Stopped(Stop::Exhausted(_))) => {
                    assert_eq!(spent, 0, "a refused spend draws nothing");
                }
                Err(Failure::Fuel) => assert_eq!(spent, FUEL + 1, "the fuel and one"),
                Err(
                    Failure::StackOverflow { .. }
                    | Failure::StackUnderflow { .. }
                    | Failure::TypeCheck { .. }
                    | Failure::RangeCheck { .. }
                    | Failure::UndefinedResult { .. },
                ) => assert!((1..=FUEL + 1).contains(&spent), "{spent} spent"),
                Err(
                    failure @ (Failure::Inputs { .. }
                    | Failure::Outputs { .. }
                    | Failure::Exponential
                    | Failure::Stopped(Stop::Cancelled(_))),
                ) => panic!("no calculator's evaluation fails so: {failure:?}"),
            }
        }
    }
    assert_eq!(
        reading.drawn(Resource::Bytes),
        0,
        "a function dropped gives back its bytes"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
