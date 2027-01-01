// SPDX-License-Identifier: Apache-2.0

//! The base's floor of memory and the workload's bounds on this machine,
//! before systemd starts (decision 0152).
//!
//! The image carries the two slices -- `base.slice`, which the kernel never
//! reclaims below its floor, and `workload.slice`, everything above the
//! base, throttled and then stopped below what the machine has -- and how
//! much memory that is, only the machine knows. So atomos-init works it out
//! of `/proc/meminfo`'s `MemTotal` and lays it over the two slices for this
//! boot alone, under `/run`, where the image carries them -- in the text of
//! two drop-ins the unit module wrote, whose numbers alone this fills in
//! ([`filled`]).
//!
//! The numbers are decision 0152's rule, [`atomos_layer_memory::of`]: the
//! base's floor, the room kept, and the workload's swap, bound, throttle and
//! tasks, written once for PID 1, the build's requirements, the claims and
//! the kubelet alike. What this crate adds is the machine's own part of it:
//! its memory; **what the image's other slices keep** ([`kept`]) -- every
//! floor (`MemoryMin=`) and protection (`MemoryLow=`) the image declares
//! for a top-level slice beside the base and the workload, as its own
//! drop-ins say them; on a machine with a seat session, the services'
//! guarantee in `system.slice` and the logins' protection in `user.slice`.
//! A protection the workload's bound does not leave room for is none: a
//! kiosk of 1.25 GiB whose workload filled its bound lost its browser to
//! the kernel's killer in 18 boots of 24, and its base stalled for memory
//! (measurement 0412); and **what the machine holds of its own** while it
//! runs ([`own`]): the rest of the machine -- the kernel and what it keeps
//! for itself, systemd and every unit no part counts -- and every part of
//! the base that peaks while it runs, as the requirements measured them,
//! which the image carries
//! ([`atomos_init_interface::layers::OWN_MEMORY_TEXT`]) and the rule
//! reckons within the machine's `MemTotal`
//! ([`atomos_layer_memory::Own::within`]). Where it is more than the floor,
//! the room and what the other slices keep together, which protect it, it
//! is what the workload's bound leaves instead of them: on the flagship
//! router of 1.25 GiB the floor and the room left 463 MB for all of it,
//! which the machine's own measured 679 MB did not fit in, and a workload
//! that filled `/tmp` and `/dev/shm` to its bound ran the whole machine out
//! of memory -- its pages no process's, so the kernel's killer killed the
//! base's resolver and DHCP server once the workload's processes were gone
//! (decision 0152 §5, amended 2026-12-27).
//!
//! The claims `layers:floor` and `layers:workload_bounded` work the same
//! numbers out on the machine, from the same constants. Where the drop-ins
//! lie, how their texts are filled, what the other slices keep and what the
//! machine holds of its own are the interface's
//! ([`atomos_init_interface::layers`]), which the modules and the node
//! agent read too.

use atomos_init_interface::layers::{
    BASE_MEMORY, BASE_MEMORY_TEXT, Disowned, Unfilled, Unkept, WORKLOAD_MEMORY,
    WORKLOAD_MEMORY_TEXT, filled, kept, own,
};
use atomos_layer_memory::{Memory, Own, of};

atomos_error::error! {
    /// Why the memory of the layers could not be worked out.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unworked {
        /// `/proc/meminfo` says no `MemTotal` in kB.
        #[error("/proc/meminfo says no MemTotal in kB")]
        Memory,
        /// The memory is more than the arithmetic holds.
        #[error("{0} kB of memory is more than a byte count holds")]
        Overflow(u64),
    }
}

/// The memory of the layers on a machine whose `/proc/meminfo` says
/// `meminfo`, whose image's other slices keep `kept` percent of it
/// ([`kept`]) and whose own hold `own`.
///
/// # Errors
///
/// [`Unworked`]: it says no memory, or more than a byte count holds.
pub fn memory(meminfo: &str, kept: u8, own: &Own) -> Result<Memory, Unworked> {
    let kilobytes = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.trim().strip_suffix(" kB"))
        .and_then(|kilobytes| kilobytes.trim().parse::<u64>().ok())
        .ok_or(Unworked::Memory)?;
    let total = kilobytes
        .checked_mul(1024)
        .ok_or(Unworked::Overflow(kilobytes))?;
    Ok(of(total, kept, own.within(total)))
}

atomos_error::error! {
    /// Why the layers' memory could not be laid over the slices, each naming
    /// what it is about.
    #[derive(Debug)]
    pub enum Unlaid {
        /// The kernel's account of the memory could not be read.
        #[error("/proc/meminfo")]
        Meminfo(#[source] std::io::Error),
        /// It said no memory this works out.
        #[error("the machine's memory")]
        Unworked(#[source] Unworked),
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
}

/// Lay this machine's memory over the two slices of the image under `root`,
/// whose `/proc/meminfo` read `meminfo`: each drop-in's text the image
/// carries filled in ([`filled`]) and written where systemd reads it
/// for this boot alone ([`BASE_MEMORY`], [`WORKLOAD_MEMORY`]).
///
/// `None` for an image that carries no layers; otherwise the memory laid,
/// or [`Unlaid`], why not: nothing laid where a text could not be read or
/// filled, the base's alone where the workload's could not be written.
#[must_use]
pub fn lay(
    root: &std::path::Path,
    meminfo: Result<String, std::io::Error>,
) -> Option<Result<Memory, Unlaid>> {
    if !root.join(BASE_MEMORY_TEXT).exists() {
        return None;
    }
    let worked = meminfo.map_err(Unlaid::Meminfo).and_then(|meminfo| {
        let kept = kept(root).map_err(Unlaid::Kept)?;
        let own = own(root).map_err(Unlaid::Own)?;
        memory(&meminfo, kept, &own).map_err(Unlaid::Unworked)
    });
    Some(worked.and_then(|memory| {
        // Both filled before either is laid, so that a text that cannot be
        // read or filled lays neither half of the rule; a write that fails
        // after the first is said, as every failure here is.
        let mut laid = Vec::with_capacity(2);
        for (path, text) in [
            (BASE_MEMORY, BASE_MEMORY_TEXT),
            (WORKLOAD_MEMORY, WORKLOAD_MEMORY_TEXT),
        ] {
            let text = root.join(text);
            let named = || text.display().to_string();
            let written = std::fs::read_to_string(&text).map_err(|source| Unlaid::Unread {
                path: named(),
                source,
            })?;
            let text = filled(&memory, &written).map_err(|source| Unlaid::Unfilled {
                path: named(),
                source,
            })?;
            laid.push((path, text));
        }
        for (path, text) in laid {
            let path = root.join(path);
            path.parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(&path, text))
                .map_err(|source| Unlaid::Unwritten {
                    path: path.display().to_string(),
                    source,
                })?;
        }
        Ok(memory)
    }))
}

/// What atomos-init says of what [`lay`] did, a line, and whether it is a
/// warning: bounds that could not be laid leave the slices without them,
/// which the claims `layers:floor` and `layers:workload_bounded` find.
#[must_use]
pub fn told(laid: &Result<Memory, Unlaid>) -> (bool, String) {
    match laid {
        Ok(memory) => (false, {
            let said = |bytes| {
                atomos_quantity_notation::Memory(bytes)
                    .written(&atomos_quantity_notation::Notation::ENGLISH)
            };
            format!(
                "atomos-init: the base keeps {} of memory, the slices beside it {}, the machine \
                 holds {} of its own, and the workload is throttled at {} and stopped at {} of {}, \
                 and holds at most {} tasks\n",
                said(memory.floor),
                said(memory.kept),
                said(memory.own),
                said(memory.high),
                said(memory.most),
                said(memory.total),
                memory.tasks
            )
        }),
        Err(why) => (
            true,
            format!(
                "atomos-init: the layers' memory is unbounded, as {}\n",
                atomos_error::said(why)
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_init_interface::layers::{OWN_MEMORY_TEXT, UNITS, WORKLOAD_MEMORY, read_own};

    use super::{
        BASE_MEMORY, BASE_MEMORY_TEXT, Own, Unworked, WORKLOAD_MEMORY_TEXT, lay, memory, of, told,
    };

    /// A machine whose own hold nothing beyond the floor and the room: the
    /// rule as it was before decision 0152's amendment of 2026-12-27, which
    /// these figures were worked out by.
    const NOTHING: Own = Own {
        held: 0,
        kept: Vec::new(),
        above: (u64::MAX, 0),
        before: (0, 0, 0),
    };

    /// [`NOTHING`] as the image carries it.
    const NOTHING_TEXT: &str =
        "# Nothing of its own.\nheld 0\nabove 18446744073709551615 0\nbefore 0 0 0\n";

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    /// Verifies: REQ-BOOT-220. Technique: boundary value, at the flagship's
    /// `MemTotal`. Oracle: the rule worked out apart, by hand in Python, for
    /// 700 MB held and a 39th of the memory: 627,590,162 of its own within
    /// 1,235,243,008, a bound of 453,247,470 and 682 tasks.
    #[test]
    fn what_the_image_carries_of_the_machine_s_own_is_reckoned_within_its_memory() {
        let own = read_own(
            "# The flagship's, by the build.\n\nheld 700000000\nkept 39 0\n\
             above 2147483648 148897792\nbefore 83886080 35 67108864\n",
        )
        .expect("read");
        assert_eq!(
            own,
            Own {
                held: 700_000_000,
                kept: vec![(39, 0)],
                above: (2 * GIB, 148_897_792),
                before: (80 * MIB, 35, 64 * MIB),
            }
        );
        // What the build writes, this reads back.
        assert_eq!(read_own(&own.text()).as_ref(), Ok(&own));
        let memory = memory("MemTotal:        1206292 kB\n", 0, &own).expect("worked out");
        assert_eq!(memory, of(1_235_243_008, 0, 627_590_162));
        assert_eq!(memory.own, 627_590_162);
        assert_eq!(memory.most, 453_247_470);
        assert_eq!(memory.tasks, 682);
        // Nothing held reads as nothing.
        assert_eq!(NOTHING.within(1_235_243_008), 0);
        assert_eq!(read_own(NOTHING_TEXT), Ok(NOTHING));
    }

    #[test]
    fn the_memory_is_read_from_the_kernel_s_account_or_refused() {
        assert_eq!(
            memory("MemTotal:        4194304 kB\nMemFree: 1 kB\n", 0, &NOTHING),
            Ok(of(4 * GIB, 0, 0))
        );
        assert_eq!(
            memory("MemFree: 1 kB\n", 0, &NOTHING),
            Err(Unworked::Memory)
        );
        assert_eq!(
            memory(&format!("MemTotal: {} kB\n", u64::MAX), 0, &NOTHING),
            Err(Unworked::Overflow(u64::MAX))
        );
    }

    /// A root of the test's own, holding the two texts an image carries
    /// where `texts` says so.
    fn root(texts: Option<(&str, &str)>) -> tempfile::TempDir {
        let root = tempfile::Builder::new()
            .prefix("atomos-init-layers-")
            .tempdir()
            .expect("a directory of the test's own");
        if let Some((base, workload)) = texts {
            for (path, text) in [
                (BASE_MEMORY_TEXT, base),
                (WORKLOAD_MEMORY_TEXT, workload),
                (OWN_MEMORY_TEXT, NOTHING_TEXT),
            ] {
                let path = root.path().join(path);
                std::fs::create_dir_all(path.parent().expect("a directory"))
                    .and_then(|()| std::fs::write(&path, text))
                    .expect("written");
            }
        }
        root
    }

    const MEMINFO: &str = "MemTotal:        4194304 kB\n";

    /// Requirement: decision 0152 §5 -- the machine's numbers laid over the
    /// two slices for this boot, under `/run`, in the text the image
    /// carries, and said. Technique: one image of both texts, each file read
    /// back whole. Oracle: [`of`], worked out apart.
    #[test]
    fn the_layers_memory_is_laid_over_both_slices_where_the_image_carries_them() {
        let root = root(Some((
            "# Floor.\nMemoryMin=\n",
            "MemoryMax=\nMemorySwapMax=\n",
        )));
        let laid = lay(root.path(), Ok(MEMINFO.to_owned())).expect("the image has layers");
        let memory = of(4 << 30, 0, 0);
        assert_eq!(laid.as_ref().ok(), Some(&memory));
        let read = |path| std::fs::read_to_string(root.path().join(path)).expect("laid");
        assert_eq!(
            read(BASE_MEMORY),
            format!("# Floor.\nMemoryMin={}\n", memory.floor)
        );
        assert_eq!(
            read(WORKLOAD_MEMORY),
            format!("MemoryMax={}\nMemorySwapMax={}\n", memory.most, memory.swap)
        );
        // Memory in binary units, as a module is sold (§5d rule 55).
        let said = |bytes| {
            atomos_quantity_notation::Memory(bytes)
                .written(&atomos_quantity_notation::Notation::ENGLISH)
        };
        assert!(
            told(&laid).1.contains(" of 4\u{a0}GiB, and holds at most "),
            "{}",
            told(&laid).1
        );
        assert_eq!(
            told(&laid),
            (
                false,
                format!(
                    "atomos-init: the base keeps {} of memory, the slices beside it {}, the \
                     machine holds {} of its own, and the workload is throttled at {} and stopped \
                     at {} of {}, and holds at most {} tasks\n",
                    said(memory.floor),
                    said(memory.kept),
                    said(0),
                    said(memory.high),
                    said(memory.most),
                    said(memory.total),
                    memory.tasks
                )
            )
        );
    }

    /// Requirement: decision 0152 §5 -- an image without layers is left as
    /// it is, and bounds that cannot be laid are said, naming why, with
    /// nothing laid. Technique: equivalence partitioning -- no layers, the
    /// memory unread, unworked, a text missing, a text unfilled, a drop-in
    /// that cannot be written. Oracle: the decision's "said, and the slices
    /// start without them".
    #[test]
    fn bounds_that_cannot_be_laid_are_said_and_nothing_is_laid() {
        let none = root(None);
        assert!(lay(none.path(), Ok(MEMINFO.to_owned())).is_none());
        assert!(!none.path().join("run").exists());

        let texts = Some(("MemoryMin=\n", "MemoryMax=\n"));
        let unread = lay(
            root(texts).path(),
            Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        );
        let unworked = lay(root(texts).path(), Ok("MemFree: 1 kB\n".to_owned()));
        let unfilled = root(Some(("MemoryMin=\n", "CPUQuota=\n")));
        let missing = root(texts);
        std::fs::remove_file(missing.path().join(WORKLOAD_MEMORY_TEXT)).expect("removed");
        // `run/systemd/system/base.slice.d` a file: no drop-in goes in it.
        let unwritable = root(texts);
        let blocked = unwritable.path().join(BASE_MEMORY);
        std::fs::create_dir_all(
            blocked
                .parent()
                .and_then(std::path::Path::parent)
                .expect("up"),
        )
        .and_then(|()| std::fs::write(blocked.parent().expect("its directory"), ""))
        .expect("blocked");
        let unowned = root(texts);
        std::fs::remove_file(unowned.path().join(OWN_MEMORY_TEXT)).expect("removed");
        let misowned = root(texts);
        std::fs::write(misowned.path().join(OWN_MEMORY_TEXT), "held 1\nheld 2\n").expect("written");
        for (laid, named) in [
            (lay(unowned.path(), Ok(MEMINFO.to_owned())), "own-memory: "),
            (
                lay(misowned.path(), Ok(MEMINFO.to_owned())),
                "own-memory: the line `held 2` says no number of the machine's own",
            ),
            (unread, "/proc/meminfo: "),
            (unworked, "/proc/meminfo says no MemTotal in kB"),
            (
                lay(unfilled.path(), Ok(MEMINFO.to_owned())),
                "workload-memory.conf: CPUQuota= says no value",
            ),
            (
                lay(missing.path(), Ok(MEMINFO.to_owned())),
                "workload-memory.conf: ",
            ),
            (
                lay(unwritable.path(), Ok(MEMINFO.to_owned())),
                "base.slice.d/50-atomos-memory.conf: ",
            ),
        ] {
            let laid = laid.expect("the image has layers");
            let (warned, said) = told(&laid);
            assert!(warned, "{said}");
            assert!(
                said.starts_with("atomos-init: the layers' memory is unbounded, as "),
                "{said}"
            );
            assert!(said.contains(named), "{named}: {said}");
        }
        // Neither half laid where the other could not be, nor where the
        // machine's own could not be read.
        for machine in [&unfilled, &missing, &unowned, &misowned] {
            for path in [BASE_MEMORY, WORKLOAD_MEMORY] {
                assert!(!machine.path().join(path).exists(), "{path}");
            }
        }
    }

    /// Writes each of `drop_ins`, a path under the image's units and its
    /// text, under `root`.
    fn declared(root: &std::path::Path, drop_ins: &[(&str, &str)]) {
        for (path, text) in drop_ins {
            let path = root.join(UNITS).join(path);
            std::fs::create_dir_all(path.parent().expect("a directory"))
                .and_then(|()| std::fs::write(&path, text))
                .expect("written");
        }
    }

    /// Requirement: measurement 0412 -- the lobby's kiosk at its least
    /// memory leaves its workload what its services' guarantee and its
    /// logins' protection leave, 148 MB of 1.25 GiB, where it held 617 MB
    /// and the kernel killed its browser; a machine whose slices keep nothing
    /// is bounded as before. Oracle: the measurement's figures, worked out
    /// apart.
    #[test]
    fn a_kiosk_s_workload_is_bounded_below_what_its_session_and_services_keep() {
        let kiosk = of(1_235_152_896, 38, 0);
        assert_eq!(kiosk.kept, 469_358_100);
        assert_eq!(kiosk.most, 617_576_448 - 469_358_100);
        assert_eq!(kiosk.high, kiosk.most - 1_235_152_896 / 20);
        assert_eq!(of(1_235_152_896, 0, 0).most, 617_576_448);
        let image = root(Some(("MemoryMin=\n", "MemoryMax=\nMemoryHigh=\n")));
        declared(
            image.path(),
            &[
                ("user.slice.d/20-atomos-logins.conf", "MemoryLow=30%\n"),
                ("system.slice.d/20-atomos-services.conf", "MemoryMin=8%\n"),
            ],
        );
        let laid = lay(image.path(), Ok(MEMINFO.to_owned())).expect("the image has layers");
        assert_eq!(laid.as_ref().ok(), Some(&of(4 << 30, 38, 0)));
        declared(
            image.path(),
            &[("machine.slice.d/1.conf", "MemoryMin=half\n")],
        );
        std::fs::remove_dir_all(image.path().join("run")).expect("the first laid removed");
        let refused = lay(image.path(), Ok(MEMINFO.to_owned())).expect("the image has layers");
        let (warned, said) = told(&refused);
        assert!(warned, "{said}");
        assert!(
            said.contains("what the slices beside the base and the workload keep"),
            "{said}"
        );
        assert!(!image.path().join(WORKLOAD_MEMORY).exists());
    }
}
