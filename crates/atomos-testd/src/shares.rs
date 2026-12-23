// SPDX-License-Identifier: Apache-2.0

//! What the daemon says of a share of the machine's memory: what a file
//! holds as a number of bytes -- or the size of the root's writable layer --
//! as a share of the memory the kernel manages, `MemTotal`, as sysinfo(2)
//! counts it too (`atomos_syscall::system::total_memory`), compared with
//! the claim's bounds and said with both values; read here, not by a
//! claim's script through `awk`, which the image does not carry
//! (archreview-r26 R26-6).

use atomos_error::said;
use atomos_syscall_process::Errno;
use atomos_test_world::claim::Shared;

use crate::answer::Answer;

/// The answer to `memory-share`: what `of` measures, `least` to `most`
/// percent of the memory.
pub(crate) fn about(of: &Shared, least: u8, most: u8) -> Answer {
    share_held(of, (least, most), atomos_syscall::system::total_memory())
}

/// The magic number statfs(2) says of an overlay (`OVERLAYFS_SUPER_MAGIC`,
/// <linux/magic.h>).
const OVERLAY: i64 = 0x794c_7630;

/// Whether what `of` measures -- a file's bytes, or `upper`, the root's
/// writable layer -- is, as a share of `total`, the memory the kernel
/// manages in bytes, rounded down to a whole percent, within `least` and
/// `most`: a `memory-share` claim, said with both values.
fn share_held(of: &Shared, (least, most): (u8, u8), total: Result<u64, Errno>) -> Answer {
    let measured = match of {
        Shared::Upper => upper(
            atomos_syscall::fs::statfs("/").map(|status| status.f_type),
            atomos_syscall::fs::statvfs("/").map(|room| (room.f_blocks, room.f_frsize)),
        ),
        Shared::File(of) => std::fs::read_to_string(of)
            .map_err(|error| format!("{of} cannot be read: {}", said(&error)))
            .and_then(|held| {
                held.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("{of} holds no number of bytes: {:?}", held.trim()))
            }),
    };
    let (bytes, total) = match (measured, total) {
        (Err(why), _) => return Answer::Failed(why),
        (_, Err(error)) => {
            return Answer::Failed(format!(
                "the kernel says no total of its memory: {}",
                said(&error)
            ));
        }
        (_, Ok(0)) => return Answer::Failed("the kernel says its memory is 0 bytes".to_owned()),
        (Ok(bytes), Ok(total)) => (bytes, total),
    };
    let share = u128::from(bytes) * 100 / u128::from(total);
    let holds = (u128::from(least)..=u128::from(most)).contains(&share);
    let expected = format!("{least} to {most} percent");
    let found = format!("{share} percent");
    let of = of.word();
    Answer::compared(
        holds,
        if holds {
            format!("{of} is {bytes} bytes of {total}, {found}")
        } else {
            format!("{of} is {bytes} bytes of {total}, {found}, not {expected}")
        },
        expected,
        found,
    )
}

/// The size of the root's writable layer, where `/` is an overlay -- the
/// magic number statfs(2) says, `typed` -- of the fragments and their size
/// statvfs(3) says, `room`; or why not.
fn upper(typed: Result<i64, Errno>, room: Result<(u64, u64), Errno>) -> Result<u64, String> {
    let unread = |error: Errno| format!("/: {}", said(&error));
    match typed.map_err(unread)? {
        OVERLAY => room
            .map(|(blocks, size)| blocks.saturating_mul(size))
            .map_err(unread),
        typed => Err(format!(
            "/ is no overlay: its file system's magic number is {typed:#x}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use atomos_test_world::claim::Shared;

    use super::{Errno, OVERLAY, about, share_held, upper};
    use crate::answer::Answer;

    /// A file called `name` holding `contents`, in a directory of its own
    /// kept while the test holds it.
    fn file(name: &str, contents: &str) -> (tempfile::TempDir, String) {
        let directory = tempfile::Builder::new()
            .prefix(&format!("atomos-testd-{name}-"))
            .tempdir()
            .expect("a directory of the test's own");
        let path = directory.path().join(name);
        std::fs::write(&path, contents).expect("a writable temporary directory");
        let path = path.to_string_lossy().into_owned();
        (directory, path)
    }

    /// Verifies: archreview-r26 R26-6 (a share of the memory compared by the
    /// daemon, not by `awk`). Technique: boundary -- a share at each bound
    /// and one past each -- and partition of what is measured and of the
    /// fields that are no claim. Oracle: docs/boot/testd.md's `memory-share`:
    /// `MemTotal` in kibibytes, the share rounded down to a whole percent.
    #[test]
    fn a_share_of_the_memory_is_compared_with_its_bounds_and_said_with_both_values() {
        // 2 KiB of memory; a file of 1,000 bytes is 48 percent of it, rounded
        // down, and one of 1,024 bytes 50.
        let memory = Ok(2048);
        let (_kept, half) = file("half", "1024\n");
        let (_also, less) = file("less", "1000");
        let (of_half, of_less) = (Shared::File(half.clone()), Shared::File(less.clone()));
        assert!(share_held(&of_half, (50, 50), memory).holds());
        let held = share_held(&of_less, (48, 51), memory);
        assert!(held.holds(), "{held:?}");
        assert_eq!(held.values(), Some(("48 to 51 percent", "48 percent")));
        let answer = share_held(&of_less, (49, 51), memory);
        assert_eq!(answer.values(), Some(("49 to 51 percent", "48 percent")));
        assert_eq!(
            answer.detail(),
            format!("{less} is 1000 bytes of 2048, 48 percent, not 49 to 51 percent")
        );
        let above = share_held(&of_half, (48, 49), memory);
        assert_eq!(above.values(), Some(("48 to 49 percent", "50 percent")));
        let (_words, words) = file("words", "a lot\n");
        for (of, bounds, memory, why) in [
            (
                words.as_str(),
                (0, 100),
                memory,
                format!("{words} holds no number of bytes: \"a lot\""),
            ),
            (
                "/nonexistent/size",
                (0, 100),
                memory,
                format!(
                    "/nonexistent/size cannot be read: {}",
                    atomos_error::said(
                        &std::fs::read_to_string("/nonexistent/size").expect_err("not there")
                    )
                ),
            ),
            (
                half.as_str(),
                (0, 100),
                Ok(0),
                "the kernel says its memory is 0 bytes".to_owned(),
            ),
            (
                half.as_str(),
                (0, 100),
                Err(Errno::NOSYS),
                format!(
                    "the kernel says no total of its memory: {}",
                    atomos_error::said(&Errno::NOSYS)
                ),
            ),
        ] {
            assert_eq!(
                share_held(&Shared::File(of.to_owned()), bounds, memory),
                Answer::Failed(why)
            );
        }
        // The root's writable layer: its size where `/` is an overlay, and
        // where it is not, the magic number it is instead.
        assert_eq!(upper(Ok(OVERLAY), Ok((4, 4096))), Ok(16_384));
        assert_eq!(
            upper(Ok(0xef53), Ok((4, 4096))),
            Err("/ is no overlay: its file system's magic number is 0xef53".to_owned())
        );
        // And where the kernel answers neither.
        let gone = format!("/: {}", atomos_error::said(&Errno::NOENT));
        assert_eq!(upper(Err(Errno::NOENT), Ok((4, 4096))), Err(gone.clone()));
        assert_eq!(upper(Ok(OVERLAY), Err(Errno::NOENT)), Err(gone));
        // Asked of this machine's root, as the claim asks it: what statfs(2)
        // says of `/` decides which.
        let typed = atomos_syscall::fs::statfs("/").expect("the root").f_type;
        let root = about(&Shared::Upper, 0, u8::MAX);
        if typed == OVERLAY {
            assert!(root.holds(), "{root:?}");
        } else {
            assert_eq!(
                root,
                Answer::Failed(format!(
                    "/ is no overlay: its file system's magic number is {typed:#x}"
                ))
            );
        }
    }
}
