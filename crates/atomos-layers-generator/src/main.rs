// SPDX-License-Identifier: Apache-2.0

//! `atomos-layers-generator`: the base's floor of memory and the workload's
//! bounds on this machine, laid over the two slices at every start and
//! every reload, before systemd loads a unit, by their one arithmetic
//! ([`atomos_layers_generator_interface`], which the build and the kubelet
//! read too).
//!
//! A systemd generator (`systemd.generator(7)`): systemd runs it with the
//! three directories it writes into, and it writes into the first,
//! `/run/systemd/generator`, which systemd reads with every unit's own. It
//! says what it laid into the kernel's log, as systemd's own generators do,
//! or why it laid nothing at the error level, and exits 1, which systemd
//! says too and goes on past: the slices start without their bounds. A
//! machine never runs without its shares unsaid (decision 0152 §5).
//!
//! **A generator, not PID 1** (docs/boot/atomos-init.md, "What PID 1 does"):
//! nothing of this has to come before the real init. systemd runs a
//! generator (`systemd.generator(7)`) before it loads a unit, at every start
//! and every reload, and reads the drop-ins it writes into its first
//! directory, `/run/systemd/generator`, with every unit's own -- for this
//! boot alone, as the memory is.

#![forbid(unsafe_code)]

use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::kernel_log;
use atomos_layers_generator_interface::{
    BASE, BASE_MEMORY_TEXT, DROP_IN, Memory, Unfilled, Unkept, WORKLOAD, WORKLOAD_MEMORY_TEXT,
    kept, of, under,
};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    // systemd hands a generator its three directories: the one of a unit's
    // own priority, the early one and the late one.
    let [normal, _, _] = arguments.as_slice() else {
        say(
            Priority::Error,
            &format!(
                "it is systemd's generator, handed three directories, and was given \
                 {arguments:?}: the layers' memory is unbounded"
            ),
        );
        std::process::exit(1);
    };
    let laid = lay(
        Path::new("/"),
        Path::new(normal),
        atomos_syscall::system::total_memory(),
    );
    let (priority, said, code) = told(&laid);
    say(priority, &said);
    std::process::exit(code);
}

/// `message` written into the kernel's log at `priority`, where the
/// journal reads it as the generator's: on its standard error where the
/// kernel's log cannot be written to, which systemd reads
/// ([`kernel_log::said`]).
fn say(priority: Priority, message: &str) {
    // Said into the kernel's log or onto the standard error, which systemd
    // reads into the journal too: either way it is said, and nothing more
    // is asked of where.
    let _ = kernel_log::said(
        Path::new(kernel_log::DEVICE),
        env!("CARGO_BIN_NAME"),
        priority,
        message,
    );
}

/// Why the layers' memory could not be laid over the slices, each naming
/// what it is about.
#[derive(Debug, thiserror::Error)]
enum Unlaid {
    /// The kernel did not say how much memory the machine has.
    #[error("the memory the machine has is not known")]
    Memory(#[source] atomos_syscall_process::Errno),
    /// What the image's other slices keep could not be read.
    #[error("what the slices beside the base and the workload keep")]
    Kept(#[source] Unkept),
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
/// what the other slices keep or a text could not be read or filled, the
/// base's alone where the workload's could not be written.
///
/// # Errors
///
/// [`Unlaid`], as above.
fn lay(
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
    let memory = of(total, kept(root).map_err(Unlaid::Kept)?);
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
/// it exits: the bounds laid, said each time it lays them, or why not, at
/// the error level the console shows, and 1 -- the slices start without
/// them, which the claims `layers:floor` and `layers:workload_bounded` find,
/// and `layers:laid_at_every_reload` after a reload.
#[must_use]
fn told(laid: &Result<Memory, Unlaid>) -> (Priority, String, i32) {
    match laid {
        Ok(memory) => (
            Priority::Info,
            format!(
                "the base keeps {} bytes of memory, the slices beside it {}, and the workload \
                 is throttled at {} and stopped at {} of {}, and holds at most {} tasks",
                memory.floor, memory.kept, memory.high, memory.most, memory.total, memory.tasks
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
    use atomos_journal::Priority;
    use atomos_layers_generator_interface::{
        BASE, BASE_MEMORY_TEXT, DROP_IN, UNITS, WORKLOAD, WORKLOAD_MEMORY_TEXT, of, under,
    };
    use atomos_syscall_process::Errno;

    use super::{Unlaid, lay, told};

    /// A root of the test's own, holding the two texts an image carries
    /// where `texts` says so, and the generator's first directory beside
    /// it.
    fn root(texts: Option<(&str, &str)>) -> tempfile::TempDir {
        let root = tempfile::Builder::new()
            .prefix("atomos-layers-generator-")
            .tempdir()
            .expect("a directory of the test's own");
        if let Some((base, workload)) = texts {
            for (path, text) in [(BASE_MEMORY_TEXT, base), (WORKLOAD_MEMORY_TEXT, workload)] {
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
        let memory = of(FOUR, 0);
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
                    "the base keeps {} bytes of memory, the slices beside it {}, and the \
                     workload is throttled at {} and stopped at {} of {}, and holds at most {} \
                     tasks",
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
        for (laid, named) in [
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
        // Neither half laid where the other could not be.
        for machine in [&unread, &unfilled, &missing, &nothing] {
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
            format!("MemoryMin={}\n", of(FOUR, 0).floor)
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

    /// Requirement: measurement 0412 -- the lobby's kiosk's slices keep
    /// what its services' guarantee and its logins' protection keep, read
    /// from the image's own drop-ins, and the generator lays the workload's
    /// bound below them; a share that is none lays nothing and is said.
    /// Technique: one image, laid, then one share broken. Oracle: the
    /// interface's arithmetic at the share the drop-ins declare, worked out
    /// apart ([`of`]).
    #[test]
    fn a_kiosk_s_workload_is_laid_below_what_its_session_and_services_keep() {
        let image = root(Some(("MemoryMin=\n", "MemoryMax=\nMemoryHigh=\n")));
        declare(
            image.path(),
            &[
                ("user.slice.d/20-atomos-logins.conf", "MemoryLow=30%\n"),
                ("system.slice.d/20-atomos-services.conf", "MemoryMin=8%\n"),
            ],
        );
        let laid = lay(image.path(), &output(&image), Ok(FOUR));
        assert_eq!(laid.as_ref().ok(), Some(&of(FOUR, 38)));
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
