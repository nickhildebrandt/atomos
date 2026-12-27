// SPDX-License-Identifier: Apache-2.0

//! A JSON document that does not parse, said by the kind of its fault and
//! never by what it held (CONTRIBUTING §6): `serde_json`'s own message
//! quotes the value it stopped at, and what a registry answers, a signer's
//! credentials or a graph naming private sources is no text for a log. Every
//! reader of JSON in the workspace -- the CI's driver and the product alike
//! -- says the kind by [`fault`], in the one wording (decision 0200, roadmap
//! M0.296); where the fault is, its line and column, the reader says beside
//! it.

/// The kind of fault `error` is, in words that name nothing read: a value
/// of another type than the document holds there, an end before the
/// document is whole, text that is no JSON, or a reader that failed.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a JSON fault is classified (roadmap M0.296)"
)]
pub fn fault(error: &serde_json::Error) -> &'static str {
    use serde_json::error::Category;
    match error.classify() {
        Category::Data => "a value is not what the document holds there",
        Category::Eof => "it ends before it is whole",
        Category::Syntax => "it is no JSON",
        Category::Io => "it could not be read",
    }
}

#[cfg(test)]
mod tests {
    use super::fault;

    /// A reader that fails, its error carrying a secret-like word.
    struct Failing;

    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("hunter2"))
        }
    }

    /// Each kind of fault `serde_json` tells is said by its own words, and
    /// none repeats what was read.
    ///
    /// Verifies: REQ-CI-6089
    /// Technique: partition over `serde_json`'s four categories of fault,
    /// each with a secret-like value in the input.
    /// Oracle: `serde_json`'s own predicates of its error (`is_data`,
    /// `is_eof`, `is_syntax`, `is_io`), and the invariant of CONTRIBUTING
    /// §6 that a fault's words name nothing read.
    #[test]
    fn each_kind_of_fault_is_said_by_its_own_words_and_never_by_what_was_read() {
        let data = serde_json::from_str::<u8>("\"hunter2\"").expect_err("a string is no byte");
        assert!(data.is_data());
        assert_eq!(fault(&data), "a value is not what the document holds there");

        let end = serde_json::from_str::<Vec<String>>("[\"hunter2\"").expect_err("unclosed");
        assert!(end.is_eof());
        assert_eq!(fault(&end), "it ends before it is whole");

        let syntax = serde_json::from_str::<Vec<String>>("[hunter2]").expect_err("no JSON");
        assert!(syntax.is_syntax());
        assert_eq!(fault(&syntax), "it is no JSON");

        let unread = serde_json::from_reader::<_, u8>(Failing).expect_err("the reader fails");
        assert!(unread.is_io());
        assert_eq!(fault(&unread), "it could not be read");

        for error in [data, end, syntax, unread] {
            let words = fault(&error);
            assert!(!words.contains("hunter2"), "{words}");
        }
    }
}
