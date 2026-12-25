// SPDX-License-Identifier: Apache-2.0

//! What the tasks' end-to-end tests share: what a run of the program came
//! to, and the driver's program run ([`driver`]).

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod driver;

use std::process::Output;

/// What a run of the program came to.
#[derive(Debug)]
pub(crate) struct Said {
    /// Its exit code; none where a signal ended it.
    pub(crate) code: Option<i32>,
    /// What it wrote to its output.
    pub(crate) output: String,
    /// What it wrote to its errors.
    pub(crate) errors: String,
}

impl From<Output> for Said {
    fn from(output: Output) -> Self {
        Self {
            code: output.status.code(),
            output: String::from_utf8_lossy(&output.stdout).into_owned(),
            errors: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

impl Said {
    /// Everything it said, both streams.
    pub(crate) fn all(&self) -> String {
        format!("{}{}", self.output, self.errors)
    }
}
