// SPDX-License-Identifier: Apache-2.0

//! A machine refused, and what it is refused for: its file alone, or its
//! file in a project whose blocks a test writes
//! ([`super::projects::on`]).

use atomos_config::error::{Contradiction, Error, Invalid};
use atomos_config::unbuilt::Refused;

use super::projects::{alone, on};

/// The machine `gw`'s file refused for one field it has -- besides what
/// is not built yet, said after it.
pub(crate) fn expect_invalid(source: &str) -> Invalid {
    invalid(alone(source), source)
}

/// The machine `gw`'s file, in a project of `blocks`, refused for one
/// field of either file.
pub(crate) fn expect_invalid_on(blocks: &str, source: &str) -> Invalid {
    invalid(on(blocks, source), source)
}

/// The machine `gw`'s file refused for one field whose part of atomos is
/// not built yet, and for nothing else.
pub(crate) fn expect_not_built(source: &str) -> Refused {
    match alone(source) {
        Err(Error::Unbuilt(refused)) => *refused,
        Err(other) => panic!(
            "expected a field not built, got:\n{}",
            atomos_error::said(&other)
        ),
        Ok(_) => panic!("expected this to be refused as not built:\n{source}"),
    }
}

/// Each refusal `error` says, in its order: the one it is, or each of
/// several said at once.
pub(crate) fn each_of(error: &Error) -> Vec<&Error> {
    match error {
        Error::Refusals(refusals) => refusals.iter().collect(),
        one => vec![one],
    }
}

/// The machine `gw`'s file refused as a whole: for fields that each read,
/// but not together.
pub(crate) fn expect_contradiction(source: &str) -> Contradiction {
    contradiction(alone(source), source)
}

/// The machine `gw`'s file, in a project of `blocks`, refused as a whole.
pub(crate) fn expect_contradiction_on(blocks: &str, source: &str) -> Contradiction {
    contradiction(on(blocks, source), source)
}

/// The one refusal of `read` but what is not built yet, which is said
/// after every other refusal of the files (`part-not-built`): a line is
/// checked on its own terms before it is refused as not built.
fn before_the_unbuilt(read: Result<atomos_config::schema::Config, Error>, source: &str) -> Error {
    let Err(error) = read else {
        panic!("expected this to be refused:\n{source}")
    };
    let Error::Refusals(mut each) = error else {
        return error;
    };
    let unbuilt = each
        .iter()
        .position(|one| matches!(one, Error::Unbuilt(_)))
        .unwrap_or(each.len());
    if unbuilt == 1
        && each[unbuilt..]
            .iter()
            .all(|one| matches!(one, Error::Unbuilt(_)))
    {
        each.remove(0)
    } else {
        Error::Refusals(each)
    }
}

fn invalid(read: Result<atomos_config::schema::Config, Error>, source: &str) -> Invalid {
    match before_the_unbuilt(read, source) {
        Error::Invalid(invalid) => *invalid,
        other => panic!(
            "expected a refused field, got:\n{}",
            atomos_error::said(&other)
        ),
    }
}

fn contradiction(
    read: Result<atomos_config::schema::Config, Error>,
    source: &str,
) -> Contradiction {
    match before_the_unbuilt(read, source) {
        Error::Contradiction(contradiction) => *contradiction,
        other => panic!(
            "expected a contradiction, got:\n{}",
            atomos_error::said(&other)
        ),
    }
}

/// The field a configuration was refused at: the one the error names first,
/// `syntax` for one the parser refuses.
pub(crate) fn refused_at(error: &Error) -> String {
    error.field().to_owned()
}

/// What reading said of `secret`, typed where a vault reference belongs:
/// refused as it is read, before any check (the type admits nothing else),
/// as a value refused at its field -- what is wrong, what is taken, what
/// was there and what to do, each its own part (D-20261225-0413-6) -- in
/// the file and at the line and column it returns, and said without the
/// secret or its length.
pub(crate) fn expect_secret_refused<T>(
    read: Result<T, Error>,
    secret: &str,
) -> (String, atomos_config::error::Location) {
    let invalid = match read {
        Err(Error::Invalid(invalid)) => invalid,
        Err(other) => panic!(
            "expected the secret refused as it is read, got:\n{}",
            atomos_error::said(&other)
        ),
        Ok(_) => panic!("expected {secret:?} refused where a vault reference belongs"),
    };
    // Every part said beside the place, whose line and column are digits
    // a length could be mistaken for.
    let said = [
        &invalid.field,
        &invalid.problem,
        &invalid.expected,
        &invalid.found,
        &invalid.remedy,
    ]
    .map(String::as_str)
    .join("\n");
    assert_eq!(invalid.problem, "a value where a vault reference belongs");
    assert_eq!(
        invalid.found,
        "a value, not repeated here: written in this place, it is the secret itself"
    );
    let length = secret.chars().count().to_string();
    assert!(
        !said.contains(secret) && !said.contains(&length),
        "the secret or its length was said: {said}"
    );
    (invalid.path, invalid.location)
}
