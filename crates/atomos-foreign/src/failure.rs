// SPDX-License-Identifier: Apache-2.0

//! A foreign call's failure (decision 0422 section 5.4): every return of a
//! C library is checked in its binding's `raw` module, and a failure leaves
//! it as the binding's error, which names the call, the library's code and
//! the library's text -- never a bare status that a reader must look up.

atomos_error::error! {
    /// A foreign call that failed: the C function's name, the code the library
    /// answered or set, and the text the library gives for it.
    ///
    /// The code is kept as every C integer type converts into it without loss,
    /// `int` and `unsigned long` alike; the text is the library's own words,
    /// read by the binding (`strerror_r(3)`, `ERR_error_string_n(3)`,
    /// `zfs_error_description()`), and none where the library has none.
    #[error("{call} failed with the code {code}{}", said(text))]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Failure {
        /// The C function, by its name in the library's header.
        call: &'static str,
        /// The code the library answered or set.
        code: i128,
        /// The library's text for the code; empty where it has none.
        text: String,
    }
}

impl Failure {
    /// The failure of the C function `call`, with the library's `code` and
    /// its `text` for it, empty where the library has none.
    #[must_use]
    pub fn new(call: &'static str, code: impl Into<i128>, text: impl Into<String>) -> Self {
        Self {
            call,
            code: code.into(),
            text: text.into(),
        }
    }

    /// The C function that failed.
    #[must_use]
    pub fn call(&self) -> &'static str {
        self.call
    }

    /// The code the library answered or set.
    #[must_use]
    pub fn code(&self) -> i128 {
        self.code
    }

    /// The library's text for the code; empty where it has none.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// The library's text as the failure says it: after a colon, or nothing
/// where the library has none.
fn said(text: &str) -> String {
    if text.is_empty() {
        String::new()
    } else {
        format!(": {text}")
    }
}

#[cfg(test)]
mod tests {
    use super::Failure;

    /// Verifies: REQ-BINDING-2. Technique: equivalence partitioning and
    /// boundary values -- a text and none, the least `long` and the most
    /// `unsigned long`. Oracle: the specification -- the call, the code and
    /// the text, each kept as given and each said.
    #[test]
    fn a_failure_names_its_call_its_code_and_the_library_s_text() {
        let failure = Failure::new("zfs_create", -2_i32, "no such pool");
        assert_eq!(
            failure.to_string(),
            "zfs_create failed with the code -2: no such pool"
        );
        assert_eq!(
            (failure.call(), failure.code(), failure.text()),
            ("zfs_create", -2, "no such pool")
        );
        let silent = Failure::new("lzc_snapshot", u64::MAX, String::new());
        assert_eq!(
            silent.to_string(),
            "lzc_snapshot failed with the code 18446744073709551615"
        );
        assert_eq!(silent.text(), "");
        assert_eq!(
            Failure::new("f", i64::MIN, "t").code(),
            i128::from(i64::MIN)
        );
    }
}
