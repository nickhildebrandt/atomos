// SPDX-License-Identifier: Apache-2.0

//! The base's floor of memory and the workload's bounds laid on this
//! machine (decision 0152): what the generator `atomos-layers-generator`
//! lays over the two slices at every start, by the one arithmetic of them,
//! which the node agent and the configuration reckon by too
//! ([`atomos_init_interface::layers`]).
//!
//! The generator works the bounds out of the memory the kernel counts,
//! `MemTotal` as `sysinfo(2)` says it (`atomos_syscall::system::total_memory`,
//! the one reader the ARC's most and the connection table are sized by
//! too), of what the image's other slices keep ([`kept`]) and of what the
//! machine holds of its own as the image carries it ([`own`]), and lays them
//! over the two slices in the text of two drop-ins the unit module wrote,
//! whose numbers alone it fills in ([`Memory::filled`], [`lay`]).
//!
//! **A generator, not PID 1** (docs/boot/atomos-init.md, "What PID 1 does"):
//! nothing of this has to come before the real init. systemd runs a
//! generator (`systemd.generator(7)`) before it loads a unit, at every start
//! and every reload, and reads the drop-ins it writes into its first
//! directory, `/run/systemd/generator`, with every unit's own -- for this
//! boot alone, as the memory is. **Bounds that cannot be laid are said**
//! at the kernel's error level, which the console shows at its default
//! level and the journal keeps, and the generator exits 1, which systemd
//! says too: the slices start without them, and the claims find it. A
//! machine never runs without its shares unsaid.

#![forbid(unsafe_code)]

use std::path::Path;

use atomos_init_interface::layers::{
    BASE, BASE_MEMORY_TEXT, DROP_IN, Disowned, Memory, Unfilled, Unkept, WORKLOAD,
    WORKLOAD_MEMORY_TEXT, kept, of, own, under,
};
use atomos_journal::Priority;

/// Why the layers' memory could not be laid over the slices, each naming
/// what it is about.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// The kernel did not say how much memory the machine has.
    #[error("the memory the machine has is not known")]
    Memory(#[source] atomos_syscall_process::Errno),
    /// What the image's other slices keep could not be read.
    #[error("what the slices beside the base and the workload keep")]
    Kept(#[source] Unkept),
    /// What the machine holds of its own could not be read.
    #[error(transparent)]
    Own(Disowned),
    /// A drop-in's text the image carries could not be read.
    #[error("{path}")]
    Unread {
        /// Where.
        path: String,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A drop-in's text says a directive no number is for.
    #[error("{path}")]
    Unfilled {
        /// Where.
        path: String,
        /// Which.
        #[source]
        source: Unfilled,
    },
    /// A drop-in could not be written where systemd reads it.
    #[error("{path}")]
    Unwritten {
        /// Where.
        path: String,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
}

/// Lay the `memory` the machine has -- in bytes, or why the kernel did not
/// say it -- over the two slices of the image under `root` (`/` on a
/// machine): each drop-in's text the image carries filled in
/// ([`Memory::filled`]) and written as [`DROP_IN`] in its slice's
/// directory of drop-ins under `output`, the generator's first directory,
/// where systemd reads it with the units for this boot alone.
///
/// The memory laid, or [`Unlaid`], why not: nothing laid where the memory,
/// what the other slices keep, what the machine holds of its own or a text
/// could not be read or filled, the base's alone where the workload's could
/// not be written.
///
/// # Errors
///
/// [`Unlaid`], as above.
pub fn lay(
    root: &Path,
    output: &Path,
    memory: Result<u64, atomos_syscall_process::Errno>,
) -> Result<Memory, Unlaid> {
    // The image's texts first: where it carries none, that is what is said.
    let mut texts = Vec::with_capacity(2);
    for (slice, text) in [(BASE, BASE_MEMORY_TEXT), (WORKLOAD, WORKLOAD_MEMORY_TEXT)] {
        let path = under(root, text);
        let written = std::fs::read_to_string(&path).map_err(|source| Unlaid::Unread {
            path: path.display().to_string(),
            source,
        })?;
        texts.push((slice, path, written));
    }
    let total = memory.map_err(Unlaid::Memory)?;
    let kept = kept(root).map_err(Unlaid::Kept)?;
    let own = own(root).map_err(Unlaid::Own)?;
    let memory = of(total, kept, own.within(total));
    // Both filled before either is laid, so that a text that cannot be
    // filled lays neither half of the rule; a write that fails after the
    // first is said, as every failure here is.
    let mut filled = Vec::with_capacity(2);
    for (slice, path, written) in texts {
        let text = memory.filled(&written).map_err(|source| Unlaid::Unfilled {
            path: path.display().to_string(),
            source,
        })?;
        filled.push((slice, text));
    }
    for (slice, text) in filled {
        let directory = output.join(format!("{slice}.d"));
        let path = directory.join(DROP_IN);
        std::fs::create_dir_all(&directory)
            .and_then(|()| std::fs::write(&path, text))
            .map_err(|source| Unlaid::Unwritten {
                path: path.display().to_string(),
                source,
            })?;
    }
    Ok(memory)
}

/// What the generator says of what [`lay`] did, at which priority, and how
/// it exits: the bounds laid, said once, or why not, at the error level
/// the console shows, and 1 -- the slices start without them, which the
/// claims `layers:floor` and `layers:workload_bounded` find.
#[must_use]
pub fn told(laid: &Result<Memory, Unlaid>) -> (Priority, String, i32) {
    match laid {
        Ok(memory) => (
            Priority::Info,
            format!(
                "the base keeps {} bytes of memory, the slices beside it {}, the machine holds \
                 {} of its own, and the workload is throttled at {} and stopped at {} of {}, and \
                 holds at most {} tasks",
                memory.floor,
                memory.kept,
                memory.own,
                memory.high,
                memory.most,
                memory.total,
                memory.tasks
            ),
            0,
        ),
        Err(why) => (
            Priority::Error,
            format!(
                "the layers' memory is unbounded, as {}",
                atomos_error::said(why)
            ),
            1,
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_init_interface::layers::{
        BASE, BASE_MEMORY_TEXT, DROP_IN, OWN_MEMORY_TEXT, UNITS, WORKLOAD, WORKLOAD_MEMORY_TEXT,
        of, under,
    };
    use atomos_journal::Priority;
    use atomos_syscall_process::Errno;

    use super::{Unlaid, lay, told};

    /// What a machine whose own hold nothing beyond the floor and the room
    /// carries of it: the rule as it was before decision 0152's amendment
    /// of 2026-12-27.
    const NOTHING_TEXT: &str =
        "# Nothing of its own.\nheld 0\nabove 18446744073709551615 0\nbefore 0 0 0\n";

    /// A root of the test's own, holding the two texts an image carries,
    /// and what the machine holds of its own as nothing ([`NOTHING_TEXT`]),
    /// where `texts` says so, and the generator's first directory beside
    /// it.
    fn root(texts: Option<(&str, &str)>) -> tempfile::TempDir {
        let root = tempfile::Builder::new()
            .prefix("atomos-layers-generator-")
            .tempdir()
            .expect("a directory of the test's own");
        if let Some((base, workload)) = texts {
            for (path, text) in [
                (BASE_MEMORY_TEXT, base),
                (WORKLOAD_MEMORY_TEXT, workload),
                (OWN_MEMORY_TEXT, NOTHING_TEXT),
            ] {
                let path = under(root.path(), path);
                std::fs::create_dir_all(path.parent().expect("a directory"))
                    .and_then(|()| std::fs::write(&path, text))
                    .expect("written");
            }
        }
        std::fs::create_dir(root.path().join("generated")).expect("the first directory");
        root
    }

    /// The generator's first directory under a [`root`].
    fn output(root: &tempfile::TempDir) -> std::path::PathBuf {
        root.path().join("generated")
    }

    /// The drop-in laid over `slice` under `root`'s first directory.
    fn laid_over(root: &tempfile::TempDir, slice: &str) -> std::path::PathBuf {
        output(root).join(format!("{slice}.d")).join(DROP_IN)
    }

    /// The memory of the tests' machine, 4 GiB.
    const FOUR: u64 = 4 << 30;

    /// Requirement: decision 0152 §5 -- the machine's numbers laid over the
    /// two slices for this boot, in the generator's first directory, in the
    /// text the image carries, and said. Technique: one image of both
    /// texts, each file read back whole. Oracle: [`of`], worked out apart.
    #[test]
    fn the_layers_memory_is_laid_over_both_slices_in_the_generator_s_directory() {
        let root = root(Some((
            "# Floor.\nMemoryMin=\n",
            "MemoryMax=\nMemorySwapMax=\n",
        )));
        let laid = lay(root.path(), &output(&root), Ok(FOUR));
        let memory = of(FOUR, 0, 0);
        assert_eq!(laid.as_ref().ok(), Some(&memory));
        let read = |slice| std::fs::read_to_string(laid_over(&root, slice)).expect("laid");
        assert_eq!(
            read(BASE),
            format!("# Floor.\nMemoryMin={}\n", memory.floor)
        );
        assert_eq!(
            read(WORKLOAD),
            format!("MemoryMax={}\nMemorySwapMax={}\n", memory.most, memory.swap)
        );
        assert_eq!(
            told(&laid),
            (
                Priority::Info,
                format!(
                    "the base keeps {} bytes of memory, the slices beside it {}, the machine \
                     holds 0 of its own, and the workload is throttled at {} and stopped at {} \
                     of {}, and holds at most {} tasks",
                    memory.floor, memory.kept, memory.high, memory.most, memory.total, memory.tasks
                ),
                0
            )
        );
        // Laid again, as at a reload, it lays the same.
        let again = lay(root.path(), &output(&root), Ok(FOUR));
        assert_eq!(again.as_ref().ok(), Some(&memory));
        assert_eq!(
            read(BASE),
            format!("# Floor.\nMemoryMin={}\n", memory.floor)
        );
    }

    /// Verifies: REQ-BOOT-219. Requirement: decision 0152 §5 -- bounds that
    /// cannot be laid are said at the error level, naming why, the
    /// generator exits 1, and nothing is laid but where the base's was
    /// written before the workload's failed. Technique: equivalence
    /// partitioning -- the memory not said, a text missing, a text
    /// unfilled, a drop-in that cannot be written.
    /// Oracle: the decision's "said, and the slices start without them".
    #[test]
    fn bounds_that_cannot_be_laid_are_said_as_errors_and_nothing_is_laid() {
        let texts = Some(("MemoryMin=\n", "MemoryMax=\n"));
        let unread = root(texts);
        let unfilled = root(Some(("MemoryMin=\n", "CPUQuota=\n")));
        let missing = root(texts);
        std::fs::remove_file(under(missing.path(), WORKLOAD_MEMORY_TEXT)).expect("removed");
        let nothing = root(None);
        // The base's directory of drop-ins a file: no drop-in goes in it.
        let unwritable = root(texts);
        std::fs::write(output(&unwritable).join(format!("{BASE}.d")), "").expect("blocked");
        let unowned = root(texts);
        std::fs::remove_file(under(unowned.path(), OWN_MEMORY_TEXT)).expect("removed");
        let misowned = root(texts);
        std::fs::write(under(misowned.path(), OWN_MEMORY_TEXT), "held 1\nheld 2\n")
            .expect("written");
        for (laid, named) in [
            (
                lay(unowned.path(), &output(&unowned), Ok(FOUR)),
                "own-memory: ",
            ),
            (
                lay(misowned.path(), &output(&misowned), Ok(FOUR)),
                "own-memory: the line `held 2` says no number of the machine's own",
            ),
            (
                lay(unread.path(), &output(&unread), Err(Errno::RANGE)),
                "the memory the machine has is not known: ",
            ),
            (
                lay(unfilled.path(), &output(&unfilled), Ok(FOUR)),
                "workload-memory.conf: CPUQuota= says no value",
            ),
            (
                lay(missing.path(), &output(&missing), Ok(FOUR)),
                "workload-memory.conf: ",
            ),
            (
                lay(nothing.path(), &output(&nothing), Ok(FOUR)),
                "base-memory.conf: ",
            ),
            (
                lay(unwritable.path(), &output(&unwritable), Ok(FOUR)),
                "base.slice.d/50-atomos-memory.conf: ",
            ),
        ] {
            let (priority, said, code) = told(&laid);
            assert_eq!((priority, code), (Priority::Error, 1), "{said}");
            assert!(
                said.starts_with("the layers' memory is unbounded, as "),
                "{said}"
            );
            assert!(said.contains(named), "{named}: {said}");
        }
        // Neither half laid where the other could not be, nor where the
        // machine's own could not be read.
        for machine in [&unread, &unfilled, &missing, &nothing, &unowned, &misowned] {
            for slice in [BASE, WORKLOAD] {
                assert!(!laid_over(machine, slice).exists(), "{slice}");
            }
        }
    }

    /// Requirement: decision 0152 §5 -- a drop-in that cannot be written
    /// after the base's was is said, and the base's floor stays laid.
    /// Technique: the workload's directory of drop-ins a file. Oracle: the
    /// rule's "the base's alone where the workload's could not be written".
    #[test]
    fn a_workload_s_drop_in_that_cannot_be_written_leaves_the_base_s_floor() {
        let machine = root(Some(("MemoryMin=\n", "MemoryMax=\n")));
        std::fs::write(output(&machine).join(format!("{WORKLOAD}.d")), "").expect("blocked");
        let laid = lay(machine.path(), &output(&machine), Ok(FOUR));
        assert!(
            matches!(&laid, Err(Unlaid::Unwritten { path, .. }) if path.ends_with("workload.slice.d/50-atomos-memory.conf")),
            "{laid:?}"
        );
        assert_eq!(
            std::fs::read_to_string(laid_over(&machine, BASE)).expect("the base's laid"),
            format!("MemoryMin={}\n", of(FOUR, 0, 0).floor)
        );
    }

    /// Writes each of `drop_ins`, a path under the image's units and its
    /// text, under `root`.
    fn declare(root: &std::path::Path, drop_ins: &[(&str, &str)]) {
        for (path, text) in drop_ins {
            let path = under(root, UNITS).join(path);
            std::fs::create_dir_all(path.parent().expect("a directory"))
                .and_then(|()| std::fs::write(&path, text))
                .expect("written");
        }
    }

    /// Requirement: measurement 0412 -- the slices beside the base and the
    /// workload are left room for by what is laid, and an image whose
    /// slices cannot be read lays nothing and says why. Technique:
    /// equivalence partitioning -- slices that keep a share, one that keeps
    /// no share. Oracle: [`of`], worked out apart.
    #[test]
    fn what_the_slices_beside_keep_is_left_room_for_or_nothing_is_laid() {
        let image = root(Some(("MemoryMin=\n", "MemoryMax=\nMemoryHigh=\n")));
        declare(
            image.path(),
            &[
                ("user.slice.d/20-atomos-logins.conf", "MemoryLow=30%\n"),
                ("system.slice.d/20-atomos-services.conf", "MemoryMin=8%\n"),
            ],
        );
        let laid = lay(image.path(), &output(&image), Ok(FOUR));
        assert_eq!(laid.as_ref().ok(), Some(&of(FOUR, 38, 0)));
        declare(
            image.path(),
            &[("machine.slice.d/1.conf", "MemoryMin=half\n")],
        );
        std::fs::remove_dir_all(output(&image)).expect("the first laid removed");
        let refused = lay(image.path(), &output(&image), Ok(FOUR));
        let (priority, said, code) = told(&refused);
        assert_eq!((priority, code), (Priority::Error, 1), "{said}");
        assert!(
            said.contains("what the slices beside the base and the workload keep"),
            "{said}"
        );
        assert!(!laid_over(&image, WORKLOAD).exists());
    }
}
