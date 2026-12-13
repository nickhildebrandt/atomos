// SPDX-License-Identifier: Apache-2.0

//! The most ZFS's cache, the ARC, holds on this machine, before systemd
//! starts (decision 0054).
//!
//! The build derives the ARC's share of the memory from what else the
//! machine runs and writes it to [`SHARE`]; how much memory that is, only the
//! machine knows. So atomos-init works it out from `/proc/meminfo`'s
//! `MemTotal` and writes OpenZFS's `zfs_arc_max` to [`OPTIONS`], as a plain
//! number on an `options` line, before anything loads the module: the share
//! of the memory in bytes, `MemTotal * 1024 * share / 100`, in whole
//! numbers, as the claim `storage:arc` works it out on the machine.
//!
//! kmod reads a backslash in a `modprobe.d` file as an escape and drops it,
//! so a shell's expression in an `install` command there is not the
//! expression the shell is given (stage 3, 2026-12-13): nothing in
//! [`OPTIONS`] is ever more than a number.

/// Where the image carries the ARC's share, under its root: a line of
/// comment or a number from 1 to 100, the one number the file holds.
pub const SHARE: &str = "etc/atomos/zfs-arc-share";

/// Where the ARC's most is written for kmod, under the root: read by every
/// `modprobe zfs`, and given before what the kernel's command line gives the
/// module, which so has the last word.
pub const OPTIONS: &str = "etc/modprobe.d/atomos-zfs.conf";

/// The ARC's most on one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arc {
    /// The share of the memory, in per cent.
    pub share: u8,
    /// The memory the machine has, in bytes.
    pub memory: u64,
    /// The most the ARC holds, in bytes.
    pub most: u64,
}

/// Why the ARC's most could not be worked out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unworked {
    /// The share file holds no number from 1 to 100, or more than one line
    /// that is not a comment.
    #[error("{SHARE} holds no share from 1 to 100 alone: {0:?}")]
    Share(String),
    /// `/proc/meminfo` says no `MemTotal` in kB.
    #[error("/proc/meminfo says no MemTotal in kB")]
    Memory,
    /// The memory is more than the arithmetic holds.
    #[error("{0} kB of memory is more than a byte count holds")]
    Overflow(u64),
}

/// The share `written` -- the text of [`SHARE`] -- holds: its one line that
/// is neither empty nor a comment, a number from 1 to 100.
///
/// # Errors
///
/// [`Unworked::Share`] for anything else.
pub fn share(written: &str) -> Result<u8, Unworked> {
    let mut said = written
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let (Some(line), None) = (said.next(), said.next()) else {
        return Err(Unworked::Share(written.to_owned()));
    };
    line.parse::<u8>()
        .ok()
        .filter(|share| (1..=100).contains(share))
        .ok_or_else(|| Unworked::Share(line.to_owned()))
}

/// The memory `meminfo` -- the text of `/proc/meminfo` -- says the machine
/// has, in kB: its `MemTotal`.
///
/// # Errors
///
/// [`Unworked::Memory`] where it says none.
pub fn memory(meminfo: &str) -> Result<u64, Unworked> {
    meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.trim().strip_suffix(" kB"))
        .and_then(|kilobytes| kilobytes.trim().parse().ok())
        .ok_or(Unworked::Memory)
}

/// The ARC's most, of the share the image carries, `written`, and the
/// memory `meminfo` says.
///
/// # Errors
///
/// [`Unworked`]: either says nothing to work it out of.
pub fn arc(written: &str, meminfo: &str) -> Result<Arc, Unworked> {
    let share = share(written)?;
    let kilobytes = memory(meminfo)?;
    let memory = kilobytes
        .checked_mul(1024)
        .ok_or(Unworked::Overflow(kilobytes))?;
    let most = memory
        .checked_mul(u64::from(share))
        .ok_or(Unworked::Overflow(kilobytes))?
        / 100;
    Ok(Arc {
        share,
        memory,
        most,
    })
}

impl Arc {
    /// [`OPTIONS`]' text.
    #[must_use]
    pub fn options(&self) -> String {
        format!(
            "# Written by atomos-init at this start. Do not edit.\n\
             # The ARC holds {} % of the memory at most, {} of {} bytes: the\n\
             # share is the image's (decision 0054), the memory this machine's.\n\
             options zfs zfs_arc_max={}\n",
            self.share, self.most, self.memory, self.most
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, Unworked, arc, memory, share};

    /// `/proc/meminfo` as the kernel writes it, its first lines.
    const MEMINFO: &str = "MemTotal:        2014412 kB\n\
                           MemFree:         1622932 kB\n\
                           MemAvailable:    1771536 kB\n";

    #[test]
    fn the_share_is_the_one_number_beside_the_comments() {
        assert_eq!(share("# the ARC\n\n44\n"), Ok(44));
        assert_eq!(share("100"), Ok(100));
        assert_eq!(share("  1  \n# after\n"), Ok(1));
    }

    #[test]
    fn a_share_out_of_range_or_said_twice_or_not_at_all_is_none() {
        for written in [
            "",
            "# nothing\n",
            "0\n",
            "101\n",
            "-5\n",
            "half\n",
            "44\n50\n",
        ] {
            assert!(
                matches!(share(written), Err(Unworked::Share(_))),
                "{written:?}"
            );
        }
    }

    #[test]
    fn the_memory_is_mem_total_in_kilobytes() {
        assert_eq!(memory(MEMINFO), Ok(2_014_412));
        for meminfo in [
            "",
            "MemFree:  1 kB\n",
            "MemTotal: 2014412\n",
            "MemTotal: many kB\n",
        ] {
            assert_eq!(memory(meminfo), Err(Unworked::Memory), "{meminfo:?}");
        }
    }

    #[test]
    fn the_most_is_the_share_of_the_memory_in_whole_bytes_as_the_claim_works_it_out() {
        // $(( 2014412 * 1024 * 44 / 100 )), as sh works it out.
        assert_eq!(
            arc("44\n", MEMINFO),
            Ok(Arc {
                share: 44,
                memory: 2_062_757_888,
                most: 907_613_470,
            })
        );
        assert_eq!(
            arc("half\n", MEMINFO),
            Err(Unworked::Share("half".to_owned()))
        );
        assert_eq!(arc("44\n", ""), Err(Unworked::Memory));
    }

    #[test]
    fn memory_past_what_a_byte_count_holds_is_said() {
        let past = u64::MAX / 1024 + 1;
        assert_eq!(
            arc("50", &format!("MemTotal: {past} kB\n")),
            Err(Unworked::Overflow(past))
        );
        let near = u64::MAX / 1024;
        assert_eq!(
            arc("50", &format!("MemTotal: {near} kB\n")),
            Err(Unworked::Overflow(near))
        );
    }

    #[test]
    fn the_file_kmod_reads_holds_a_number_and_nothing_a_shell_would_work_out() {
        let options = arc("44", MEMINFO).map(|arc| arc.options());
        let options = options.as_deref().unwrap_or_default();
        assert!(
            options.ends_with("\noptions zfs zfs_arc_max=907613470\n"),
            "{options}"
        );
        assert!(
            !options.contains('\\') && !options.contains('$'),
            "{options}"
        );
    }

    #[test]
    fn why_it_could_not_be_worked_out_is_said() {
        assert_eq!(
            Unworked::Share("half".to_owned()).to_string(),
            "etc/atomos/zfs-arc-share holds no share from 1 to 100 alone: \"half\""
        );
        assert_eq!(
            Unworked::Memory.to_string(),
            "/proc/meminfo says no MemTotal in kB"
        );
        assert_eq!(
            Unworked::Overflow(7).to_string(),
            "7 kB of memory is more than a byte count holds"
        );
    }
}
