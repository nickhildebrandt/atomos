// SPDX-License-Identifier: Apache-2.0

//! The tests of a unit that failed with no report of the sanitizer, each
//! counted by the cause what was said of it names (REQ-CI-6236): no
//! verdict -- a test the sanitizer could not run is stage 2's to judge on
//! the target it is written for (decision 0259 §10) -- but the stage says
//! how many tests each cause kept from it, so that a cause that takes a
//! unit's tests from the sanitizer is seen, and its carrier named.
//!
//! A failed test is read from its program's output by the verdict's reader,
//! with what was said of it ([`crate::verdict::log::Read::said`]), and
//! counted under the
//! first cause, in the order of [`Cause::ALL`], whose words its sayer
//! writes and what was said of it holds: the runtime's own failure first,
//! which the program never ran past, the waits last, which a slower build
//! reaches by any cause. A cause none names is counted as such, never
//! guessed.

use std::collections::BTreeMap;

/// Why a test failed where the sanitizer reported nothing, as what was
/// said of it names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cause {
    /// The sanitizer's runtime could not map its own memory: a program
    /// bound its address space (`RLIMIT_AS`) below what the runtime's
    /// shadow memory needs. Its words, the runtime's, `<runtime>: out of
    /// memory`, establish that and no more -- not whose bound it was. The
    /// known carrier is the confined helpers, which bound theirs first
    /// thing in their `main` (decision 0139 §1): their own tests are judged
    /// by stage 2 alone, and the parsers they run are fuzzed in process
    /// under AddressSanitizer (the coordinator's ruling of 2026-12-31,
    /// D-20261231-0645-6); another program's bound -- a test's child that
    /// lowers its own -- is counted here alike.
    AddressSpace,
    /// A program was ended by its limit of a file's size (`SIGXFSZ`), as
    /// atomos-confinement says a helper's end: `(SIGXFSZ)`.
    FileSize,
    /// The test's temporary directory lies too deep for a socket's address
    /// below it, which atomos-testkit refuses before the test runs: `lies
    /// too deep (TMPDIR)`.
    TemporaryDirectory,
    /// A wait the test held to its bound, which the sanitizer's slower
    /// build passed: atomos-desktop-testkit's `Answer's bound`.
    Wait,
    /// None of these.
    Unnamed,
}

impl Cause {
    /// Every cause, in the order a test is counted under the first that
    /// what was said of it names.
    pub const ALL: [Self; 5] = [
        Self::AddressSpace,
        Self::FileSize,
        Self::TemporaryDirectory,
        Self::Wait,
        Self::Unnamed,
    ];

    /// The words of its sayer that name it; none for [`Cause::Unnamed`].
    #[must_use]
    pub fn words(self) -> Option<&'static str> {
        match self {
            Self::AddressSpace => Some("Sanitizer: out of memory"),
            Self::FileSize => Some("(SIGXFSZ)"),
            Self::TemporaryDirectory => Some("lies too deep (TMPDIR)"),
            Self::Wait => Some("Answer's bound"),
            Self::Unnamed => None,
        }
    }

    /// The cause as the stage says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::AddressSpace => {
                "the runtime's memory refused under a bound of the address space (the \
                 confined helpers': judged by stage 2 alone, decision 0139 §1)"
            }
            Self::FileSize => "a program ended by its limit of a file's size",
            Self::TemporaryDirectory => "a temporary directory too deep for a socket's address",
            Self::Wait => "a wait past its bound",
            Self::Unnamed => "no cause named",
        }
    }

    /// The cause what was said of a failed test names.
    #[must_use]
    pub fn of(said: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|cause| cause.words().is_none_or(|words| said.contains(words)))
            .unwrap_or(Self::Unnamed)
    }
}

/// How many tests each cause kept from the sanitizer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Unjudged {
    /// The count of each cause that kept one at least.
    pub counts: BTreeMap<Cause, usize>,
}

impl Unjudged {
    /// The failed tests `output`, what a unit's test programs said, names,
    /// each counted under its cause.
    #[must_use]
    pub fn of(output: &str) -> Self {
        let mut unjudged = Self::default();
        for failed in crate::verdict::log::read(output).said {
            *unjudged.counts.entry(Cause::of(&failed.said)).or_default() += 1;
        }
        unjudged
    }

    /// The tests counted, of every cause.
    #[must_use]
    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }

    /// `other`'s counts added to these.
    pub fn add(&mut self, other: &Self) {
        for (cause, count) in &other.counts {
            *self.counts.entry(*cause).or_default() += count;
        }
    }
}

impl std::fmt::Display for Unjudged {
    /// `<n> test(s) it could not judge: <count> <cause>, ...`, or that no
    /// failed test was named -- a program that ended before its tests said
    /// their results.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.counts.is_empty() {
            return write!(formatter, "no failed test named");
        }
        let causes: Vec<String> = self
            .counts
            .iter()
            .map(|(cause, count)| format!("{count} {}", cause.word()))
            .collect();
        write!(
            formatter,
            "{} test(s) it could not judge: {}",
            self.total(),
            causes.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Cause, Unjudged};

    /// A unit's output as the sanitizers' job kept it on atomos-build13
    /// (the address run of 2026-12-31 01:15Z, its lines shortened): a
    /// libtest run whose tests ran on threads of their own, their output
    /// under their headings; the atomos Desktop's harness, each test's
    /// output before its result; the confined helpers, the runtime's own
    /// words before the result of the test whose helper it could not run.
    const OUTPUT: &str =
        "     Running tests/confined.rs (target/sanitizers/debug/confined-34112de870e33984)

running 3 tests
==2394250==ERROR: AddressSanitizer: out of memory: failed to allocate 0x1a0000 (1703936) bytes \
of InternalMmapVector (error code: 12)
ERROR: Failed to mmap
test the_list_is_the_trace_of_the_work ... FAILED
test landlock_refuses_the_helper_a_file_and_without_it_the_file_opens ... ok
test a_thumbnail_is_made ... FAILED

failures:

---- the_list_is_the_trace_of_the_work stdout ----
the helper ended before it answered

---- a_thumbnail_is_made stdout ----
assertion `left == right` failed: the thumbnailer ended before it answered: its limit of a \
file's size ended it (SIGXFSZ)

failures:
    the_list_is_the_trace_of_the_work
    a_thumbnail_is_made

test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out
     Running tests/window/main.rs (target/sanitizers/debug/window-0123456789abcdef)

running 3 tests
test the_extract_dialog_extracts_what_it_names ...\x20
thread 'main' (1087379) panicked at crates/atomos-archive-manager/tests/window/operations.rs:144:5:
a toast saying \"Extraction completed successfully\" did not happen within 30s, Answer's bound
FAILED
thread 'main' (4012696) panicked at crates/atomos-camera/tests/common/pipewire.rs:159:37:
the test's directory /srv/t/atomos-camera-pipewire-KP3K2z is 75 bytes long: the temporary \
directory, /srv/t, lies too deep (TMPDIR)
test a_pipewire_camera_takes_pictures ... FAILED
thread 'main' (2085488) panicked at crates/atomos-compositor/tests/linked.rs:20:5:
assertion `left == right` failed
test it_links_debian_s_libraries_and_no_others ... FAILED

test result: FAILED. 0 passed; 3 failed; 0 ignored; 0 measured; 0 filtered out
";

    /// Verifies: REQ-CI-6236. Technique: equivalence partitioning of what
    /// is said of a failed test -- each cause's words once, none, two at
    /// once -- with the order of [`Cause::ALL`] as the oracle where two
    /// stand together. Oracle: each sayer's own words (the runtime's,
    /// atomos-confinement's, atomos-testkit's, atomos-desktop-testkit's).
    #[test]
    fn a_failed_test_is_counted_under_the_first_cause_its_output_names() {
        for (said, cause) in [
            (
                "==7==ERROR: ThreadSanitizer: out of memory: failed to allocate",
                Cause::AddressSpace,
            ),
            (
                "its limit of a file's size ended it (SIGXFSZ)",
                Cause::FileSize,
            ),
            ("/srv/t lies too deep (TMPDIR)", Cause::TemporaryDirectory),
            ("did not happen within 30s, Answer's bound", Cause::Wait),
            ("assertion `left == right` failed", Cause::Unnamed),
            ("", Cause::Unnamed),
            (
                "the runtime's AddressSanitizer: out of memory, and then Answer's bound",
                Cause::AddressSpace,
            ),
        ] {
            assert_eq!(Cause::of(said), cause, "{said:?}");
        }
        assert_eq!(Cause::Unnamed.words(), None);
    }

    /// Verifies: REQ-CI-6236. Technique: scenario over a unit's output in
    /// the forms its harnesses write it, a cause per test. Oracle: the
    /// tests the output says failed, each by the words said of it --
    /// 5 failed, by 5 causes -- and the stage's words of each count.
    #[test]
    fn a_unit_s_failed_tests_are_counted_by_cause_and_said() {
        let unjudged = Unjudged::of(OUTPUT);
        assert_eq!(
            unjudged.counts.into_iter().collect::<Vec<_>>(),
            [
                (Cause::AddressSpace, 1),
                (Cause::FileSize, 1),
                (Cause::TemporaryDirectory, 1),
                (Cause::Wait, 1),
                (Cause::Unnamed, 1),
            ]
        );
        let mut all = Unjudged::of(OUTPUT);
        all.add(&Unjudged::of(OUTPUT));
        assert_eq!(all.total(), 10);
        assert_eq!(
            all.to_string(),
            "10 test(s) it could not judge: 2 the runtime's memory refused under a bound of the \
             address space (the confined helpers': judged by stage 2 alone, decision 0139 §1), 2 \
             a program ended by its limit of a file's size, 2 a temporary directory too deep for a socket's address, 2 a wait past \
             its bound, 2 no cause named"
        );
        assert_eq!(Unjudged::of("").to_string(), "no failed test named");
    }
}
