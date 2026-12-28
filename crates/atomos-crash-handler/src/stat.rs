// SPDX-License-Identifier: Apache-2.0

//! A thread's `stat` file (proc(5), `/proc/<pid>/task/<tid>/stat`): one
//! line of space-separated fields, the second the thread's name in
//! brackets -- which the program chooses, brackets and spaces among it, so
//! the fields after it are read from the last `)` on. Of them, two: the
//! kernel's flags of the thread (field 9), which say whether it is dumping
//! its core (`PF_DUMPCORE`, `include/linux/sched.h`), and its instruction
//! pointer (`kstkeip`, field 30), which the kernel shows of a thread that
//! dumps its core alone and as zero otherwise (`fs/proc/array.c`,
//! `do_task_stat`: "The only exception is if the task is core dumping").
//! The name itself is never kept.

/// `PF_DUMPCORE`: the thread is dumping its core.
pub const DUMPING: u64 = 0x0000_0200;

/// Of the fields after the name, the index of the flags (field 9).
const FLAGS: usize = 9 - 3;

/// Of the fields after the name, the index of the instruction pointer
/// (field 30).
const INSTRUCTION: usize = 30 - 3;

/// What the file says of the thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thread {
    /// Whether it is dumping its core.
    pub dumping: bool,
    /// The address of the instruction it was at.
    pub instruction: u64,
}

/// Why the file says nothing of a thread.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No `)` that ends the name.
    #[error("the thread's stat has no name in brackets")]
    Unnamed,
    /// Fewer fields than the instruction pointer's.
    #[error("the thread's stat has {0} fields after its name, too few to hold its instruction")]
    Short(usize),
    /// A field that is no number.
    #[error("the thread's stat field {0} is no number")]
    Number(usize),
}

/// The thread a `stat` file's `text` describes.
///
/// # Errors
///
/// [`Error`] for a text that is not one: no name in brackets, too few
/// fields, or the flags or the instruction pointer no decimal number.
pub fn read(text: &str) -> Result<Thread, Error> {
    let (_, after) = text.rsplit_once(')').ok_or(Error::Unnamed)?;
    let fields: Vec<&str> = after.split_ascii_whitespace().collect();
    if fields.len() <= INSTRUCTION {
        return Err(Error::Short(fields.len()));
    }
    let number = |index: usize| {
        fields[index]
            .parse::<u64>()
            .map_err(|_| Error::Number(index + 3))
    };
    Ok(Thread {
        dumping: number(FLAGS)? & DUMPING != 0,
        instruction: number(INSTRUCTION)?,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Thread, read};

    /// A dumping thread's line as a 6.12 kernel writes it, its name with a
    /// bracket and spaces in it.
    const DUMPING: &str = "4243 (a) b (c)) R 1 4242 4242 0 -1 4194880 120 0 0 0 1 0 0 0 20 0 \
                           2 0 512 12345678 300 18446744073709551615 94000000000000 \
                           94000000100000 140737000000000 140736999999000 139872000123456 0 0 \
                           4096 0 1 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0\n";

    #[test]
    fn a_dumping_thread_s_flag_and_instruction_are_read_past_its_name() {
        assert_eq!(
            read(DUMPING),
            Ok(Thread {
                dumping: true,
                instruction: 139_872_000_123_456,
            })
        );
        let running = DUMPING.replacen("4194880", "4194304", 1);
        assert_eq!(read(&running).map(|thread| thread.dumping), Ok(false));
    }

    #[test]
    fn a_text_that_is_no_thread_s_is_refused_by_what_it_lacks() {
        assert_eq!(read("4243 a R 1"), Err(Error::Unnamed));
        assert_eq!(read("4243 (a) R 1 2 3"), Err(Error::Short(4)));
        assert_eq!(
            read(&DUMPING.replacen("4194880", "x", 1)),
            Err(Error::Number(9))
        );
        assert_eq!(
            read(&DUMPING.replacen("139872000123456", "-1", 1)),
            Err(Error::Number(30))
        );
        assert!(Error::Short(4).to_string().contains("4 fields"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_name_leaves_the_fields_after_it_as_they_are(name in "[ -~]{0,40}") {
            let text = DUMPING.replacen("a) b (c)", &name.replace(')', "]"), 1);
            prop_assert_eq!(
                read(&text),
                Ok(Thread { dumping: true, instruction: 139_872_000_123_456 })
            );
        }

        #[test]
        fn any_text_is_read_or_refused(text in "\\PC{0,200}") {
            let _ = read(&text);
        }
    }
}
