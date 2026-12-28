// SPDX-License-Identifier: Apache-2.0

//! What the kernel says of a crash on the handler's command line, in the
//! order [`crate::PATTERN`] asks for it: the process's ID and the crashing
//! thread's, both in the initial PID namespace (`%P`, `%I`), the signal's
//! number (`%s`), the process's real user in the initial user namespace
//! (`%u`), and the number of the descriptor at which the kernel installed
//! a pidfd of the process (`%F`; `kernel.rst`, "`core_pattern`"; core(5));
//! then the handler's own account's user and group, which the pattern
//! holds as literal words ([`crate::USER`], [`crate::GROUP`]). The kernel
//! writes each, so none is the crashed process's to choose.

use atomos_syscall_process::process::Signal;

/// One crash, as the kernel said it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crash {
    /// The process, in the initial PID namespace.
    pub process: u32,
    /// The thread that crashed, in the initial PID namespace.
    pub thread: u32,
    /// The signal that ended it.
    pub signal: Signal,
    /// The process's real user.
    pub user: u32,
    /// The descriptor the kernel installed the process's pidfd at.
    pub pidfd: i32,
    /// The user of the handler's own account, which it becomes before it
    /// parses anything the crashed process's user may have written.
    pub own_user: u32,
    /// That account's group.
    pub own_group: u32,
}

/// Why the command line is no crash the kernel said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not seven words.
    #[error(
        "the handler takes the seven words its pattern names -- process, thread, signal, user, \
         pidfd, its own account's user and group -- and was given {0}"
    )]
    Count(usize),
    /// A word that is no number of its kind.
    #[error("the {what}, {word:?}, is no number of its kind")]
    Number {
        /// Which word.
        what: &'static str,
        /// The word, its first characters.
        word: String,
    },
}

/// The characters of a word an error repeats at most.
const QUOTED: usize = 32;

/// The crash `words` -- the command line after the program's name -- say.
///
/// # Errors
///
/// [`Error`] where they are not the seven numbers the pattern names, each
/// of its kind: an ID, a user or a group of 32 bits, a signal of
/// signal(7)'s 1 to 64, a descriptor that is no standard stream's.
pub fn read(words: &[&str]) -> Result<Crash, Error> {
    let [process, thread, signal, user, pidfd, own_user, own_group] = words else {
        return Err(Error::Count(words.len()));
    };
    let signal = number::<i32>("signal", signal)
        .and_then(|raw| within("signal", signal, raw, 1..=64))
        .map(Signal::from_raw)?;
    let pidfd = number::<i32>("pidfd's descriptor", pidfd)
        .and_then(|raw| within("pidfd's descriptor", pidfd, raw, 3..=i32::MAX))?;
    Ok(Crash {
        process: number::<u32>("process", process)
            .and_then(|raw| within("process", process, raw, 1..=u32::MAX))?,
        thread: number::<u32>("thread", thread)
            .and_then(|raw| within("thread", thread, raw, 1..=u32::MAX))?,
        signal,
        user: number("user", user)?,
        pidfd,
        own_user: number("handler's own user", own_user)?,
        own_group: number("handler's own group", own_group)?,
    })
}

/// `word` read as a decimal number of type `T`, named `what` where it is
/// none: digits alone, as the kernel writes them.
fn number<T: std::str::FromStr>(what: &'static str, word: &str) -> Result<T, Error> {
    if word.is_empty() || !word.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refused(what, word));
    }
    word.parse().map_err(|_| refused(what, word))
}

/// `raw`, the reading of `word`, where it lies in `range`.
fn within<T: PartialOrd>(
    what: &'static str,
    word: &str,
    raw: T,
    range: std::ops::RangeInclusive<T>,
) -> Result<T, Error> {
    if range.contains(&raw) {
        Ok(raw)
    } else {
        Err(refused(what, word))
    }
}

/// The refusal of `word` as the `what`.
fn refused(what: &'static str, word: &str) -> Error {
    Error::Number {
        what,
        word: word.chars().take(QUOTED).collect(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::process::Signal;
    use proptest::prelude::*;

    use super::{Crash, Error, read};

    #[test]
    fn the_seven_words_the_kernel_writes_are_one_crash() {
        assert_eq!(
            read(&["4242", "4243", "11", "1000", "3", "641", "642"]),
            Ok(Crash {
                process: 4242,
                thread: 4243,
                signal: Signal::SEGV,
                user: 1000,
                pidfd: 3,
                own_user: 641,
                own_group: 642,
            })
        );
        assert_eq!(
            read(&["1", "1", "64", "0", "2147483647", "0", "0"]).map(|crash| (
                crash.user,
                crash.own_user,
                crash.own_group
            )),
            Ok((0, 0, 0))
        );
    }

    /// The pattern's own words, the handler's account's, are the seven
    /// words' last two: what the hardening module writes is what is read.
    #[test]
    fn the_pattern_names_the_handler_s_own_account_last() {
        let words: Vec<&str> = crate::PATTERN.split(' ').skip(1).collect();
        assert_eq!(words.len(), 7, "{words:?}");
        assert_eq!(
            words[5..],
            [crate::USER.to_string(), crate::GROUP.to_string()]
        );
    }

    #[test]
    fn another_count_of_words_is_refused_with_its_count() {
        assert_eq!(read(&[]), Err(Error::Count(0)));
        assert_eq!(read(&["1", "2", "11", "0", "3"]), Err(Error::Count(5)));
        assert_eq!(
            read(&["1", "2", "11", "0", "3", "641", "641", "%F"]),
            Err(Error::Count(8))
        );
        assert!(Error::Count(4).to_string().contains("was given 4"));
    }

    #[test]
    fn a_word_out_of_its_kind_is_refused_by_its_name() {
        for (words, what) in [
            (["x", "2", "11", "0", "3", "641", "641"], "process"),
            (["0", "2", "11", "0", "3", "641", "641"], "process"),
            (["1", "-2", "11", "0", "3", "641", "641"], "thread"),
            (["1", "0", "11", "0", "3", "641", "641"], "thread"),
            (["1", "2", "0", "0", "3", "641", "641"], "signal"),
            (["1", "2", "65", "0", "3", "641", "641"], "signal"),
            (["1", "2", "99999999999", "0", "3", "641", "641"], "signal"),
            (["1", "2", "11", "4294967296", "3", "641", "641"], "user"),
            (["1", "2", "11", "", "3", "641", "641"], "user"),
            (
                ["1", "2", "11", "0", "2", "641", "641"],
                "pidfd's descriptor",
            ),
            (
                ["1", "2", "11", "0", "+3", "641", "641"],
                "pidfd's descriptor",
            ),
            (
                ["1", "2", "11", "0", "3", "%u", "641"],
                "handler's own user",
            ),
            (
                ["1", "2", "11", "0", "3", "641", "-1"],
                "handler's own group",
            ),
        ] {
            let Err(Error::Number { what: said, word }) = read(&words) else {
                panic!("{words:?} was read");
            };
            assert_eq!(said, what, "{words:?}");
            assert!(words.contains(&word.as_str()), "{words:?}: {word}");
        }
        let long = "9".repeat(80);
        let Err(error) = read(&["1", "2", "11", &long, "3", "641", "641"]) else {
            panic!("a user of 80 digits was read");
        };
        assert_eq!(
            error.to_string(),
            format!("the user, {:?}, is no number of its kind", "9".repeat(32))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_words_are_read_or_refused_never_more(
            words in proptest::collection::vec("[0-9a-z+-]{0,12}", 0..10)
        ) {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            if let Ok(crash) = read(&words) {
                prop_assert_eq!(words.len(), 7);
                prop_assert!(crash.process > 0 && crash.thread > 0 && crash.pidfd > 2);
                prop_assert!((1..=64).contains(&crash.signal.as_raw()));
            }
        }
    }
}
