// SPDX-License-Identifier: Apache-2.0

//! A whole file refused, and what it is refused for.

use atomos_config::error::{Contradiction, Error, Invalid};
use atomos_config::read;

/// A whole file refused for one field it has.
pub(crate) fn expect_invalid(source: &str) -> Invalid {
    match read("gw.yaml", source) {
        Err(Error::Invalid(invalid)) => *invalid,
        Err(other) => panic!("expected a refused field, got:\n{other}"),
        Ok(_) => panic!("expected this to be refused:\n{source}"),
    }
}

/// A whole file refused as a whole: for fields that each read, but not
/// together.
pub(crate) fn expect_contradiction(source: &str) -> Contradiction {
    match read("gw.yaml", source) {
        Err(Error::Contradiction(contradiction)) => *contradiction,
        Err(other) => panic!("expected a contradiction, got:\n{other}"),
        Ok(_) => panic!("expected this to be rejected as a whole:\n{source}"),
    }
}

/// The field a configuration was refused at: the one the error names first,
/// `syntax` for one the parser refuses.
pub(crate) fn refused_at(error: &Error) -> String {
    match error {
        Error::Parse { .. } => "syntax".to_owned(),
        Error::Invalid(invalid) => invalid.field.clone(),
        Error::Contradiction(contradiction) => contradiction.primary.field.clone(),
    }
}
