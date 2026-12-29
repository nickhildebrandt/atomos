// SPDX-License-Identifier: Apache-2.0

//! What the daemon says of a share of the machine's memory: what a file
//! holds as a number of bytes -- or the size of the root's writable layer --
//! as a share of `MemTotal` in `/proc/meminfo`, compared with the claim's
//! bounds and said with both values; read here, not by a claim's script
//! through `awk`, which the image does not carry (archreview-r26 R26-6).

use atomos_error::said;
use atomos_syscall_process::Errno;
use atomos_test_world::claim::Shared;

use crate::answer::Answer;

/// The answer to a `memory-share` claim: what `of` measures, a share of
/// the memory from `least` to `most` percent.
pub(crate) fn about(of: &Shared, least: u8, most: u8) -> Answer {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    share_held(of, (least, most), &meminfo)
}

/// The magic number statfs(2) says of an overlay (`OVERLAYFS_SUPER_MAGIC`,
/// <linux/magic.h>).
const OVERLAY: i64 = 0x794c_7630;

/// Whether what `of` measures -- a file's bytes, or `upper`, the root's
/// writable layer -- is, as a share of `MemTotal` in `meminfo` rounded down
/// to a whole percent, within `least` and `most`: a `memory-share` claim,
/// said with both values.
fn share_held(of: &Shared, (least, most): (u8, u8), meminfo: &str) -> Answer {
    let measured = match of {
        Shared::Upper => upper(
            atomos_syscall::fs::statfs("/").map(|status| status.f_type),
            atomos_syscall::fs::statvfs("/").map(|room| (room.f_blocks, room.f_frsize)),
        ),
        Shared::File(path) => std::fs::read_to_string(path.as_str())
            .map_err(|error| format!("{} cannot be read: {}", path.as_str(), said(&error)))
            .and_then(|held| {
                held.trim().parse::<u64>().map_err(|_| {
                    format!(
                        "{} holds no number of bytes: {:?}",
                        path.as_str(),
                        held.trim()
                    )
                })
            }),
    };
    let total = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|kibibytes| kibibytes.trim().parse::<u64>().ok())
        .map(|kibibytes| kibibytes.saturating_mul(1024))
        .filter(|total| *total > 0);
    let (bytes, total) = match (measured, total) {
        (Err(why), _) => return Answer::Failed(why),
        (_, None) => {
            return Answer::Failed("/proc/meminfo says no MemTotal in kB".to_owned());
        }
        (Ok(bytes), Some(total)) => (bytes, total),
    };
    let share = u128::from(bytes) * 100 / u128::from(total);
    if (u128::from(least)..=u128::from(most)).contains(&share) {
        return Answer::Ok(crate::answer::value(format!("{share} percent")));
    }
    let expected = format!("{least} to {most} percent");
    let found = format!("{share} percent");
    Answer::compared(
        false,
        format!(
            "{} is {bytes} bytes of {total}, {found}, not {expected}",
            of.word()
        ),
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
    use atomos_test_world::claim::{Absolute, Shared};

    use super::{Errno, OVERLAY, about, share_held, upper};
    use crate::answer::{Answer, value};

    /// A file called `name` holding `contents`, in a directory of its own
    /// kept while the test holds it.
    fn file(name: &str, contents: &str) -> (tempfile::TempDir, Shared) {
        let directory = tempfile::Builder::new()
            .prefix(&format!("atomos-testd-{name}-"))
            .tempdir()
            .expect("a directory of the test's own");
        let path = directory.path().join(name);
        std::fs::write(&path, contents).expect("a writable temporary directory");
        let path = path.to_string_lossy().into_owned();
        let path = Absolute::new(&path).expect("a temporary directory's path is from the root");
        (directory, Shared::File(path))
    }

    /// Verifies: archreview-r26 R26-6 (a share of the memory compared by the
    /// daemon, not by `awk`). Technique: boundary -- a share at each bound
    /// and one past each -- and partition of what is measured. Oracle:
    /// docs/boot/testd.md's `memory-share`: `MemTotal` in kibibytes, the
    /// share rounded down to a whole percent.
    #[test]
    fn a_share_of_the_memory_is_compared_with_its_bounds_and_said_with_both_values() {
        // 2 KiB of memory; a file of 1,000 bytes is 48 percent of it, rounded
        // down, and one of 1,024 bytes 50.
        let meminfo = "MemTotal:       2 kB\nMemFree:        1 kB\n";
        let (_kept, half) = file("half", "1024\n");
        let (_also, less) = file("less", "1000");
        assert_eq!(
            share_held(&half, (50, 50), meminfo),
            Answer::Ok(value("50 percent"))
        );
        assert_eq!(
            share_held(&less, (48, 51), meminfo),
            Answer::Ok(value("48 percent"))
        );
        let answer = share_held(&less, (49, 51), meminfo);
        assert_eq!(answer.values(), Some(("49 to 51 percent", "48 percent")));
        assert_eq!(
            answer.detail(),
            format!(
                "{} is 1000 bytes of 2048, 48 percent, not 49 to 51 percent",
                less.word()
            )
        );
        let above = share_held(&half, (48, 49), meminfo);
        assert_eq!(above.values(), Some(("48 to 49 percent", "50 percent")));
        let (_words, words) = file("words", "a lot\n");
        let gone = Shared::File(Absolute::rooted("/nonexistent/size"));
        for (of, bounds, meminfo, why) in [
            (
                &words,
                (0, 100),
                meminfo,
                format!("{} holds no number of bytes: \"a lot\"", words.word()),
            ),
            (
                &gone,
                (0, 100),
                meminfo,
                format!(
                    "/nonexistent/size cannot be read: {}",
                    atomos_error::said(
                        &std::fs::read_to_string("/nonexistent/size").expect_err("not there")
                    )
                ),
            ),
            (
                &half,
                (0, 100),
                "MemTotal: 0 kB\n",
                "/proc/meminfo says no MemTotal in kB".to_owned(),
            ),
            (
                &half,
                (0, 100),
                "",
                "/proc/meminfo says no MemTotal in kB".to_owned(),
            ),
        ] {
            assert_eq!(share_held(of, bounds, meminfo), Answer::Failed(why));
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
            // Oracle: the layer's share worked out here from statvfs(2) and
            // `MemTotal`, as docs/boot/testd.md says it -- held where a
            // claim's bounds can name it (at most 255 percent), and said
            // as what was found where the layer is larger still.
            let layer = atomos_syscall::fs::statvfs("/").expect("the root");
            let meminfo = std::fs::read_to_string("/proc/meminfo").expect("the kernel's");
            let total = meminfo
                .lines()
                .find_map(|line| line.strip_prefix("MemTotal:"))
                .and_then(|rest| rest.trim().strip_suffix("kB"))
                .and_then(|kibibytes| kibibytes.trim().parse::<u128>().ok())
                .expect("MemTotal in kB")
                * 1024;
            let share = u128::from(layer.f_blocks) * u128::from(layer.f_frsize) * 100 / total;
            let found = format!("{share} percent");
            match u8::try_from(share) {
                Ok(share) => assert_eq!(
                    about(&Shared::Upper, share, share),
                    Answer::Ok(value(found))
                ),
                Err(_) => assert_eq!(root.values().map(|(_, was)| was), Some(found.as_str())),
            }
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
