// SPDX-License-Identifier: Apache-2.0

//! A process's limit of realtime time, as the kernel says it in
//! `/proc/<pid>/limits`: the line `Max realtime timeout`, its soft and its
//! hard limit in microseconds, or `unlimited` (`RLIMIT_RTTIME`,
//! getrlimit(2)). The file is everyone's to read, whoever's the process
//! is; its other lines are not read.
//!
//! The limit is what keeps a realtime thread from taking a processor for
//! good: a thread under a realtime policy that runs past the soft limit
//! without a call that blocks is sent `SIGXCPU`, past the hard one
//! `SIGKILL`. The hard limit is the bound -- the process may raise its soft
//! limit up to it, never beyond -- and the one the grant asks for, as
//! RealtimeKit does.

/// The line's name, as the kernel writes it.
const NAME: &str = "Max realtime timeout";

/// The unit the kernel says the limit in.
const UNIT: &str = "us";

/// What the kernel writes for no limit.
const UNLIMITED: &str = "unlimited";

/// The characters of a value an error repeats at most.
const QUOTED: usize = 32;

/// A process's limit of realtime time, in microseconds; `None` for none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealtimeTimeout {
    /// The soft limit: past it, `SIGXCPU`.
    pub soft: Option<u64>,
    /// The hard limit: past it, `SIGKILL`; the most the soft one may be
    /// raised to.
    pub hard: Option<u64>,
}

atomos_error::error! {
    /// Why the file does not say the limit.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No `Max realtime timeout` line.
        #[error("the process's limits say no realtime timeout")]
        Missing,
        /// A line that does not read as the kernel writes it.
        #[error(
            "the process's limits say {line:?} of the realtime timeout, which the kernel does not write"
        )]
        Malformed {
            /// The line after its name, its first characters.
            line: String,
        },
    }
}

/// One limit as the kernel writes it: a number, or `unlimited`; `None`
/// for none; `malformed` for any other word.
fn limit(word: &str, malformed: impl Fn() -> Error) -> Result<Option<u64>, Error> {
    if word == UNLIMITED {
        return Ok(None);
    }
    // Digits alone: `parse` would take a sign as well.
    if !word.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(malformed());
    }
    word.parse().map(Some).map_err(|_| malformed())
}

/// The realtime timeout `/proc/<pid>/limits`, `text`, says.
///
/// # Errors
///
/// [`Error`] for a file without the line, or with one that does not read
/// as `<soft> <hard> us`, each limit a number or `unlimited`.
pub fn read(text: &str) -> Result<RealtimeTimeout, Error> {
    let rest = text
        .lines()
        .find_map(|line| line.strip_prefix(NAME))
        .ok_or(Error::Missing)?;
    let malformed = || Error::Malformed {
        line: rest.trim().chars().take(QUOTED).collect(),
    };
    // The kernel pads the name to its column: a value glued to it is no
    // line of the kernel's.
    if !rest.starts_with(' ') {
        return Err(malformed());
    }
    let words: Vec<&str> = rest.split_ascii_whitespace().collect();
    match words.as_slice() {
        [soft, hard, UNIT] => Ok(RealtimeTimeout {
            soft: limit(soft, malformed)?,
            hard: limit(hard, malformed)?,
        }),
        _ => Err(malformed()),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, RealtimeTimeout, read};

    /// The file as the kernel writes it, its realtime line `realtime`.
    fn written(realtime: &str) -> String {
        format!(
            "Limit                     Soft Limit           Hard Limit           Units     \n\
             Max cpu time              unlimited            unlimited            seconds   \n\
             Max open files            1024                 524288               files     \n\
             Max realtime priority     0                    0                    \n\
             {realtime}\n"
        )
    }

    #[test]
    fn the_realtime_timeout_line_is_read_and_only_it() {
        assert_eq!(
            read(&written(
                "Max realtime timeout      unlimited            unlimited            us        "
            )),
            Ok(RealtimeTimeout {
                soft: None,
                hard: None
            })
        );
        assert_eq!(
            read(&written(
                "Max realtime timeout      200000               200000               us        "
            )),
            Ok(RealtimeTimeout {
                soft: Some(200_000),
                hard: Some(200_000)
            })
        );
        assert_eq!(
            read(&written("Max realtime timeout 5000 unlimited us")),
            Ok(RealtimeTimeout {
                soft: Some(5000),
                hard: None
            })
        );
    }

    #[test]
    fn this_process_s_own_limits_read() {
        // The kernel's own file, whatever the limit is.
        let text = std::fs::read_to_string("/proc/self/limits").expect("the kernel's file");
        assert!(read(&text).is_ok(), "{text}");
    }

    #[test]
    fn a_file_without_the_line_or_with_one_the_kernel_does_not_write_is_refused() {
        assert_eq!(read(&written("")), Err(Error::Missing));
        for (line, said) in [
            ("Max realtime timeout 1 2", "1 2"),
            ("Max realtime timeout 1 2 ms", "1 2 ms"),
            ("Max realtime timeout -1 2 us", "-1 2 us"),
            ("Max realtime timeout +1 2 us", "+1 2 us"),
            ("Max realtime timeout 1 infinite us", "1 infinite us"),
            (
                "Max realtime timeout 99999999999999999999 1 us",
                "99999999999999999999 1 us",
            ),
            ("Max realtime timeout 1 2 us extra", "1 2 us extra"),
            ("Max realtime timeout1 2 us", "1 2 us"),
        ] {
            assert_eq!(
                read(&written(line)),
                Err(Error::Malformed {
                    line: said.to_owned()
                }),
                "{line}"
            );
        }
        assert_eq!(
            Error::Malformed {
                line: "1 2".to_owned()
            }
            .to_string(),
            "the process's limits say \"1 2\" of the realtime timeout, which the kernel does not write"
        );
        assert_eq!(
            Error::Missing.to_string(),
            "the process's limits say no realtime timeout"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_limit_the_kernel_writes_reads_back(
            soft in proptest::option::of(any::<u64>()),
            hard in proptest::option::of(any::<u64>()),
        ) {
            let word = |limit: Option<u64>| limit.map_or("unlimited".to_owned(), |n| n.to_string());
            let line = format!(
                "Max realtime timeout      {:<20} {:<20} us        ",
                word(soft),
                word(hard)
            );
            prop_assert_eq!(read(&written(&line)), Ok(RealtimeTimeout { soft, hard }));
        }
    }
}
