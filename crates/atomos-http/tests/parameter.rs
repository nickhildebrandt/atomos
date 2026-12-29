// SPDX-License-Identifier: Apache-2.0

//! The laws of the reader of parameters and challenges (RFC 9110 sections
//! 5.6.4 to 5.6.6 and 11; §7, property tests): what is written reads back
//! as itself, and any value is read or refused -- what is read writes a
//! value that reads back the same (an oracle of the specification's: its
//! grammar, which the strategies below write).

mod common;

use atomos_http::{Challenge, Parameter, challenge_list, challenges, parameter_list, parameters};
use proptest::prelude::*;

use common::token;

/// A parameter's value: any text, quotes, backslashes and characters past
/// ASCII among it.
fn parameter_value() -> impl Strategy<Value = String> {
    "[ -~\t\u{a0}-\u{17f}]{0,16}"
}

/// Parameters, no name twice, case aside.
fn parameter_set() -> impl Strategy<Value = Vec<Parameter>> {
    proptest::collection::vec((token(), parameter_value()), 0..5).prop_map(|pairs| {
        let mut kept: Vec<Parameter> = Vec::new();
        for (name, value) in pairs {
            if !kept
                .iter()
                .any(|given| given.name.eq_ignore_ascii_case(&name))
            {
                kept.push(Parameter { name, value });
            }
        }
        kept
    })
}

/// A challenge: a scheme, and a `token68` or parameters.
fn challenge() -> impl Strategy<Value = Challenge> {
    (
        token(),
        proptest::option::of("[A-Za-z0-9._~+/-]{1,12}={0,2}"),
        parameter_set(),
    )
        .prop_map(|(scheme, token68, parameters)| match token68 {
            Some(token68) => Challenge {
                scheme,
                token68: Some(token68),
                parameters: Vec::new(),
            },
            None => Challenge {
                scheme,
                token68: None,
                parameters,
            },
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-HTTP-28. Technique: property. Oracle: relation (a round trip).
    #[test]
    fn written_challenges_read_back_as_themselves(
        list in proptest::collection::vec(challenge(), 1..4),
    ) {
        let written = challenge_list(&list).expect("a challenge of the grammar is written");
        prop_assert_eq!(challenges(&written), Ok(list));
    }

    /// Verifies: REQ-HTTP-28. Technique: property. Oracle: relation (a round trip).
    #[test]
    fn written_parameters_read_back_as_themselves(list in parameter_set()) {
        let written = parameter_list(&list).expect("a parameter of the grammar is written");
        prop_assert_eq!(parameters(&written), Ok(list));
    }

    /// Verifies: REQ-HTTP-28. Technique: property. Oracle: relation (a round trip).
    #[test]
    fn any_value_is_read_or_refused_and_what_is_read_writes_itself_back(
        value in "[A-Za-z0-9=,; \"\\\\\t/+._~-]{0,48}",
    ) {
        if let Ok(list) = challenges(&value) {
            let written = challenge_list(&list).expect("what was read is written");
            prop_assert_eq!(challenges(&written), Ok(list));
        }
        if let Ok(list) = parameters(&value) {
            let written = parameter_list(&list).expect("what was read is written");
            prop_assert_eq!(parameters(&written), Ok(list));
        }
    }
}

/// Verifies: REQ-HTTP-28. Technique: boundary. Oracle: specification.
///
/// A field as long as atomos-oci reads from a registry's `WWW-Authenticate`
/// can be -- 1,180 parameters in 8,336 bytes, where a scan of every name
/// before each cost 14 to 16 times the linear rate -- reads whole, and the
/// same field whose last name repeats its first in another case is refused
/// naming it, in a list of parameters and in a challenge alike.
#[test]
fn a_field_of_1180_parameters_is_read_whole_and_a_repeated_last_name_refused() {
    const COUNT: usize = 1_180;
    let names: Vec<String> = (0..COUNT).map(|at| format!("p{at}")).collect();
    let listed: String = names
        .iter()
        .flat_map(|name| [";", name.as_str(), "=v"])
        .collect();
    let read = parameters(&listed).expect("distinct names");
    assert_eq!(read.len(), COUNT);
    assert_eq!(read.last().map(|last| last.name.as_str()), Some("p1179"));
    let repeated = format!("{listed};P0=again");
    assert_eq!(
        parameters(&repeated),
        Err(atomos_http::Unreadable::Twice {
            name: "P0".to_owned()
        })
    );
    let challenged = format!(
        "Bearer {}",
        names
            .iter()
            .map(|name| format!("{name}=v"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let read = challenges(&challenged).expect("distinct names");
    assert_eq!(read[0].parameters.len(), COUNT);
    assert_eq!(
        challenges(&format!("{challenged}, P0=again")),
        Err(atomos_http::Unreadable::Twice {
            name: "P0".to_owned()
        })
    );
}
