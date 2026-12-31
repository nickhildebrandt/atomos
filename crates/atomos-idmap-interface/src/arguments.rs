// SPDX-License-Identifier: Apache-2.0

//! newuidmap(1)'s and newgidmap(1)'s arguments, read: the process whose
//! user namespace is mapped, by its number, then each extent as three
//! numbers -- the first id inside, the first outside, and how many:
//!
//! ```text
//! newuidmap <pid> <inside> <outside> <count> [<inside> <outside> <count>]...
//! ```
//!
//! What every tool that executes them writes: util-linux's `unshare`
//! (`--map-auto`, `--map-users`), a container tool's `newuidmap` call, the
//! engine's sandbox laying a Debian environment. Each number is decimal
//! digits that fit 32 bits, the process's number above nought; anything
//! else is refused, never read as something near it. Shadow's programs
//! read a number with `strtoul(3)`'s base nought too, octal and
//! hexadecimal among it, and take a pidfd as `fd:<number>`: no tool atomos
//! serves writes either, so this reader, narrower, refuses both (§5d rule
//! 17: never wider than the reference tool).

use atomos_syscall_process::thread::Extent;

/// What the arguments ask: the process, and the extents of its map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The process's number, above nought.
    pub pid: i32,
    /// The extents, in the order given.
    pub extents: Vec<Extent>,
}

/// Why the arguments ask nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// No process is named.
    #[error("no process is named")]
    NoProcess,
    /// The process's number is no number above nought.
    #[error("{0:?} is no process's number")]
    Process(String),
    /// No extent follows the process.
    #[error("no extent follows the process")]
    NoExtent,
    /// The last extent is not three numbers.
    #[error("the last extent has {0} of its three numbers")]
    Incomplete(usize),
    /// A number of an extent is not one.
    #[error("{0:?} is no id or count")]
    Number(String),
}

/// What `arguments`, the program's arguments after its name, ask.
///
/// # Errors
///
/// [`Malformed`]: no process or no number above nought for it, no extent,
/// an extent short of its three numbers, or a number that is none.
pub fn read(arguments: &[&str]) -> Result<Asked, Malformed> {
    let (process, numbers) = arguments.split_first().ok_or(Malformed::NoProcess)?;
    let pid = decimal(process)
        .and_then(|pid| i32::try_from(pid).ok())
        .filter(|pid| *pid > 0)
        .ok_or_else(|| Malformed::Process((*process).to_owned()))?;
    if numbers.is_empty() {
        return Err(Malformed::NoExtent);
    }
    let mut extents = Vec::with_capacity(numbers.len() / 3);
    for triple in numbers.chunks(3) {
        let [inside, outside, count] = triple else {
            return Err(Malformed::Incomplete(triple.len()));
        };
        let number = |word: &str| decimal(word).ok_or_else(|| Malformed::Number(word.to_owned()));
        extents.push(Extent {
            inside: number(inside)?,
            outside: number(outside)?,
            count: number(count)?,
        });
    }
    Ok(Asked { pid, extents })
}

/// `word` as decimal digits that fit 32 bits, nothing before or after
/// them; none for anything else.
fn decimal(word: &str) -> Option<u32> {
    if word.is_empty() || !word.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    word.parse().ok()
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::thread::Extent;
    use proptest::prelude::*;

    use super::{Asked, Malformed, read};

    /// Verifies: REQ-ENV-41. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// The arguments every tool writes are read as the extents they name:
    /// the forms of util-linux's `unshare --map-auto` (the person's own id,
    /// then their range), of a container tool (several extents), and a
    /// boundary -- the largest id, the largest process number -- held to
    /// newuidmap(1)'s synopsis.
    #[test]
    fn the_arguments_tools_write_are_read_as_the_extents_they_name() {
        assert_eq!(
            read(&["4242", "0", "1000", "1", "1", "1879048192", "65536"]),
            Ok(Asked {
                pid: 4242,
                extents: vec![
                    Extent {
                        inside: 0,
                        outside: 1000,
                        count: 1
                    },
                    Extent {
                        inside: 1,
                        outside: 1_879_048_192,
                        count: 65536
                    },
                ],
            })
        );
        assert_eq!(
            read(&["2147483647", "4294967295", "4294967295", "4294967295"]),
            Ok(Asked {
                pid: i32::MAX,
                extents: vec![Extent {
                    inside: u32::MAX,
                    outside: u32::MAX,
                    count: u32::MAX
                }],
            })
        );
    }

    /// Verifies: REQ-ENV-41. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// Arguments that are not newuidmap(1)'s are refused, never read as
    /// something near them: nothing, a process alone, a process of nought,
    /// past `i32`, negative, a pidfd's `fd:` form; an extent of one and of
    /// two numbers; a number with a sign, a blank, a base's prefix, past 32
    /// bits, empty -- newuidmap(1), narrowed to decimal digits.
    #[test]
    fn arguments_that_are_not_the_synopsis_s_are_refused() {
        for (arguments, refused) in [
            (&[][..], Malformed::NoProcess),
            (&["4242"][..], Malformed::NoExtent),
            (
                &["0", "0", "1", "1"][..],
                Malformed::Process("0".to_owned()),
            ),
            (
                &["2147483648", "0", "1", "1"][..],
                Malformed::Process("2147483648".to_owned()),
            ),
            (
                &["-1", "0", "1", "1"][..],
                Malformed::Process("-1".to_owned()),
            ),
            (
                &["fd:3", "0", "1", "1"][..],
                Malformed::Process("fd:3".to_owned()),
            ),
            (&["1", "0"][..], Malformed::Incomplete(1)),
            (
                &["1", "0", "1", "1", "2", "3"][..],
                Malformed::Incomplete(2),
            ),
            (
                &["1", "+0", "1", "1"][..],
                Malformed::Number("+0".to_owned()),
            ),
            (
                &["1", " 0", "1", "1"][..],
                Malformed::Number(" 0".to_owned()),
            ),
            (
                &["1", "0x10", "1", "1"][..],
                Malformed::Number("0x10".to_owned()),
            ),
            (
                &["1", "0", "4294967296", "1"][..],
                Malformed::Number("4294967296".to_owned()),
            ),
            (&["1", "0", "", "1"][..], Malformed::Number(String::new())),
        ] {
            assert_eq!(read(arguments), Err(refused), "{arguments:?}");
        }
    }

    /// Verifies: REQ-ENV-41. Technique: exhaustive. Oracle: specification.
    ///
    /// Each refusal names what it refuses: one sentence per kind.
    #[test]
    fn each_refusal_names_what_it_refuses() {
        for (refused, said) in [
            (Malformed::NoProcess, "no process is named"),
            (
                Malformed::Process("x".to_owned()),
                "\"x\" is no process's number",
            ),
            (Malformed::NoExtent, "no extent follows the process"),
            (
                Malformed::Incomplete(2),
                "the last extent has 2 of its three numbers",
            ),
            (Malformed::Number("y".to_owned()), "\"y\" is no id or count"),
        ] {
            assert_eq!(refused.to_string(), said);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ENV-41. Technique: property. Oracle: relation.
        ///
        /// Every map written as newuidmap(1)'s arguments is read back as
        /// written, over any process number above nought and any extents.
        #[test]
        fn every_map_written_as_arguments_is_read_back_as_written(
            pid in 1..=i32::MAX,
            extents in proptest::collection::vec((any::<u32>(), any::<u32>(), any::<u32>()), 1..40),
        ) {
            let mut words = vec![pid.to_string()];
            for (inside, outside, count) in &extents {
                words.extend([inside.to_string(), outside.to_string(), count.to_string()]);
            }
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            let extents: Vec<Extent> = extents
                .into_iter()
                .map(|(inside, outside, count)| Extent { inside, outside, count })
                .collect();
            prop_assert_eq!(read(&words), Ok(Asked { pid, extents }));
        }

        /// Verifies: REQ-ENV-41. Technique: property. Oracle: invariant.
        ///
        /// No input ends the reader but with an answer, over any words: an
        /// answer, and an asked map whose every number was in the words.
        #[test]
        fn any_words_are_answered(words in proptest::collection::vec(".{0,12}", 0..12)) {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            if let Ok(asked) = read(&words) {
                prop_assert_eq!(asked.extents.len() * 3 + 1, words.len());
            }
        }
    }
}
