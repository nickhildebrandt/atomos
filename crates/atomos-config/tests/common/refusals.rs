// SPDX-License-Identifier: Apache-2.0

//! A machine refused, and what it is refused for: its file alone, or its
//! file in a project whose blocks a test writes
//! ([`super::projects::on`]).

use atomos_config::error::{Contradiction, Error, Invalid};

use super::projects::{alone, on};

/// The machine `gw`'s file refused for one field it has.
pub(crate) fn expect_invalid(source: &str) -> Invalid {
    invalid(alone(source), source)
}

/// The machine `gw`'s file, in a project of `blocks`, refused for one
/// field of either file.
pub(crate) fn expect_invalid_on(blocks: &str, source: &str) -> Invalid {
    invalid(on(blocks, source), source)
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

fn invalid(read: Result<atomos_config::schema::Config, Error>, source: &str) -> Invalid {
    match read {
        Err(Error::Invalid(invalid)) => *invalid,
        Err(other) => panic!(
            "expected a refused field, got:\n{}",
            atomos_error::said(&other)
        ),
        Ok(_) => panic!("expected this to be refused:\n{source}"),
    }
}

fn contradiction(
    read: Result<atomos_config::schema::Config, Error>,
    source: &str,
) -> Contradiction {
    match read {
        Err(Error::Contradiction(contradiction)) => *contradiction,
        Err(other) => panic!(
            "expected a contradiction, got:\n{}",
            atomos_error::said(&other)
        ),
        Ok(_) => panic!("expected this to be rejected as a whole:\n{source}"),
    }
}

/// The field a configuration was refused at: the one the error names first,
/// `syntax` for one the parser refuses.
pub(crate) fn refused_at(error: &Error) -> String {
    error.field().to_owned()
}

/// What reading said of `secret`, typed where a vault reference belongs:
/// refused as it is read, before any check (the type admits nothing else),
/// in the file and at the line and column it returns, and said without the
/// secret or its length.
pub(crate) fn expect_secret_refused<T>(
    read: Result<T, Error>,
    secret: &str,
) -> (String, atomos_config::error::Location) {
    let (path, location, message) = match read {
        Err(Error::Parse {
            path,
            location: Some(location),
            message,
            ..
        }) => (path, location, message),
        Err(other) => panic!(
            "expected the secret refused as it is read, got:\n{}",
            atomos_error::said(&other)
        ),
        Ok(_) => panic!("expected {secret:?} refused where a vault reference belongs"),
    };
    assert!(
        message.starts_with("a value where a vault reference belongs, not repeated here"),
        "{message}"
    );
    let length = secret.chars().count().to_string();
    assert!(
        !message.contains(secret) && !message.contains(&length),
        "the secret or its length was said: {message}"
    );
    (path, location)
}
