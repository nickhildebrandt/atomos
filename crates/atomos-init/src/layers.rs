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
//! which the image carries ([`OWN_MEMORY_TEXT`]) and the rule reckons
//! within the machine's `MemTotal` ([`atomos_layer_memory::Own::within`]).
//! Where it is more than the floor, the room and what the other slices keep
//! together, which protect it, it is what the workload's bound leaves
//! instead of them: on the flagship router of 1.25 GiB the floor and the
//! room left 463 MB for all of it, which the machine's own measured 679 MB
//! did not fit in, and a workload that filled `/tmp` and `/dev/shm` to its
//! bound ran the whole machine out of memory -- its pages no process's, so
//! the kernel's killer killed the base's resolver and DHCP server once the
//! workload's processes were gone (decision 0152 §5, amended 2026-12-27).
//!
//! The claims `layers:floor` and `layers:workload_bounded` work the same
//! numbers out on the machine, from the same constants.

use atomos_layer_memory::{Memory, Own, of};

/// The text of the drop-in over the base's slice, under the image's root,
/// as the unit module writes it: its floor left for this to fill in. An
/// image without it has no layers.
pub const BASE_MEMORY_TEXT: &str = "usr/lib/atomos/layers/base-memory.conf";

/// The text of the drop-in over the workload's slice, under the root: its
/// bounds left for this to fill in.
pub const WORKLOAD_MEMORY_TEXT: &str = "usr/lib/atomos/layers/workload-memory.conf";

/// What the image carries of what its own services, its system and its
/// kernel hold of a machine's memory while it runs, under its root: the
/// layers module writes it from the requirements
/// ([`atomos_layer_memory::Own::text`]), a line of words for each number,
/// and comments.
pub const OWN_MEMORY_TEXT: &str = "usr/lib/atomos/layers/own-memory";

/// Where the base's floor is laid, under the root: a drop-in of this boot
/// alone (`slot::RUNTIME_UNITS`).
pub const BASE_MEMORY: &str = "run/systemd/system/base.slice.d/50-atomos-memory.conf";

/// Where the workload's bounds are laid, under the root.
pub const WORKLOAD_MEMORY: &str = "run/systemd/system/workload.slice.d/50-atomos-memory.conf";

/// Where the image declares its units and the drop-ins over them, under its
/// root: the slices' floors and protections [`kept`] reads among them.
pub const UNITS: &str = "etc/systemd/system";

/// What a machine's own services, its system and its kernel hold of its
/// memory while it runs ([`Own`]), read from `text` as the image carries it
/// ([`OWN_MEMORY_TEXT`], [`Own::text`]): `held <bytes>`, `kept <parts>
/// <least>` for each share, `above <size> <bytes>` and `before <bytes>
/// <parts> <bytes>`, each once but `kept`, and lines empty or begun with
/// `#`.
///
/// # Errors
///
/// [`Unowned`], naming the line that is none of these, or the word that is
/// missing.
pub fn read_own(text: &str) -> Result<Own, Unowned> {
    let (mut held, mut kept, mut above, mut before) = (None, Vec::new(), None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split(' ');
        let word = words.next().unwrap_or_default();
        let numbers: Option<Vec<u64>> = words.map(|number| number.parse().ok()).collect();
        let unread = || Unowned::Line(line.to_owned());
        match (word, numbers.as_deref()) {
            ("held", Some(&[bytes])) if held.is_none() => held = Some(bytes),
            ("kept", Some(&[parts, least])) if parts > 0 => kept.push((parts, least)),
            ("above", Some(&[size, bytes])) if above.is_none() => above = Some((size, bytes)),
            ("before", Some(&[bytes, parts, bounced])) if before.is_none() && parts < 2048 => {
                before = Some((bytes, parts, bounced));
            }
            _ => return Err(unread()),
        }
    }
    Ok(Own {
        held: held.ok_or(Unowned::Missing("held"))?,
        kept,
        above: above.ok_or(Unowned::Missing("above"))?,
        before: before.ok_or(Unowned::Missing("before"))?,
    })
}

/// Why what a machine holds of its own could not be read from the image.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unowned {
    /// A line that is none of the words, or says a word twice.
    #[error("the line `{0}` says no number of the machine's own")]
    Line(String),
    /// A word no line says.
    #[error("no line says `{0}`")]
    Missing(&'static str),
}

/// What the image's top-level slices beside the base and the workload keep
/// of the memory, a whole percentage of it: for each such slice the greater
/// of its floor (`MemoryMin=`) and its protection (`MemoryLow=`) -- the
/// last of its drop-ins in the order systemd reads them saying each -- and
/// all of them added. A slice of one word is top-level: systemd reads a
/// dash in a slice's name as a step down its tree.
///
/// # Errors
///
/// [`Unkept`]: a drop-in that cannot be read, a floor or a protection that
/// is no share of the memory, or shares that keep more than all of it.
pub fn kept(root: &std::path::Path) -> Result<u8, Unkept> {
    let units = root.join(UNITS);
    let unread = |path: &std::path::Path| {
        let path = path.display().to_string();
        move |source| Unkept::Unread { path, source }
    };
    let entries = match std::fs::read_dir(&units) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(unread(&units)(error)),
    };
    let mut slices = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unread(&units))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(slice) = name.strip_suffix(".slice.d")
            && !slice.contains('-')
            && slice != "base"
            && slice != "workload"
        {
            slices.push(entry.path());
        }
    }
    let mut sum: u64 = 0;
    for slice in slices {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&slice).map_err(unread(&slice))? {
            let path = entry.map_err(unread(&slice))?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "conf")
            {
                files.push(path);
            }
        }
        files.sort();
        let (mut least, mut protected) = (0, 0);
        for file in files {
            let text = std::fs::read_to_string(&file).map_err(unread(&file))?;
            for line in text.lines() {
                // Read as the claim `layers:workload_bounded` reads it, its
                // whitespace left out.
                let line: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                let (held, value) = if let Some(value) = line.strip_prefix("MemoryMin=") {
                    (&mut least, value)
                } else if let Some(value) = line.strip_prefix("MemoryLow=") {
                    (&mut protected, value)
                } else {
                    continue;
                };
                *held = share(value).ok_or_else(|| Unkept::NoShare {
                    path: file.display().to_string(),
                    line: line.clone(),
                })?;
            }
        }
        sum += u64::from(least.max(protected));
    }
    u8::try_from(sum)
        .ok()
        .filter(|sum| *sum <= 100)
        .ok_or(Unkept::Above(sum))
}

/// A floor's or a protection's value as a whole percentage of the memory:
/// `<n>%` in decimal digits, no zero leading another, or `0`, which keeps
/// nothing.
fn share(value: &str) -> Option<u8> {
    if value == "0" {
        return Some(0);
    }
    value
        .strip_suffix('%')
        .filter(|percent| {
            percent.bytes().all(|byte| byte.is_ascii_digit())
                && (*percent == "0" || !percent.starts_with('0'))
        })
        .and_then(|percent| percent.parse::<u8>().ok())
        .filter(|percent| *percent <= 100)
}

/// Why what the image's other slices keep could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unkept {
    /// A directory or a drop-in could not be read.
    #[error("{path}")]
    Unread {
        /// Where.
        path: String,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A floor or a protection is said as no share of the memory.
    #[error("{path} says {line}, which is no share of the memory (`<n>%`)")]
    NoShare {
        /// Where.
        path: String,
        /// The line.
        line: String,
    },
    /// The slices keep more than all of the memory together.
    #[error("the slices beside the base and the workload keep {0}% of the memory")]
    Above(u64),
}

/// Why the memory of the layers could not be worked out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unworked {
    /// `/proc/meminfo` says no `MemTotal` in kB.
    #[error("/proc/meminfo says no MemTotal in kB")]
    Memory,
    /// The memory is more than the arithmetic holds.
    #[error("{0} kB of memory is more than a byte count holds")]
    Overflow(u64),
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

/// `text`, a drop-in the image carries ([`BASE_MEMORY_TEXT`],
/// [`WORKLOAD_MEMORY_TEXT`]), with this machine's number of `memory` given
/// to each of its directives of memory that says none: `MemoryMin=` the
/// floor, `MemoryHigh=` the throttle, `MemoryMax=` the bound,
/// `MemorySwapMax=` the swap, and `TasksMax=` the workload's tasks. Every
/// other line is as the image wrote it: the text is the unit module's, and
/// the numbers alone are this machine's.
///
/// # Errors
///
/// [`Unfilled`], naming a directive that says no value and is none of
/// those, which no number here is for.
pub fn filled(memory: &Memory, text: &str) -> Result<String, Unfilled> {
    let mut out = String::with_capacity(text.len() + 64);
    for line in text.lines() {
        out.push_str(line);
        if let Some(directive) = line.strip_suffix('=')
            && !directive.starts_with('#')
        {
            let value = match directive {
                "MemoryMin" => memory.floor,
                "MemoryHigh" => memory.high,
                "MemoryMax" => memory.most,
                "MemorySwapMax" => memory.swap,
                "TasksMax" => memory.tasks,
                _ => return Err(Unfilled(directive.to_owned())),
            };
            out.push_str(&value.to_string());
        }
        out.push('\n');
    }
    Ok(out)
}

/// A directive of a drop-in the image carries that says no value, and is
/// none [`filled`] gives one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}= says no value, and no number of the memory's is for it")]
pub struct Unfilled(pub String);

/// What the image under `root` carries of what the machine holds of its own
/// ([`OWN_MEMORY_TEXT`]), read.
///
/// # Errors
///
/// [`Disowned`], naming the file, where it cannot be read or its text says
/// no number of it ([`read_own`]).
pub fn own(root: &std::path::Path) -> Result<Own, Disowned> {
    let path = root.join(OWN_MEMORY_TEXT);
    let disowned = |source| Disowned {
        path: path.display().to_string(),
        source,
    };
    let text = std::fs::read_to_string(&path).map_err(|error| disowned(OwnUnread::File(error)))?;
    read_own(&text).map_err(|error| disowned(OwnUnread::Text(error)))
}

/// Why what the machine holds of its own could not be read from the image,
/// naming the file.
#[derive(Debug, thiserror::Error)]
#[error("{path}")]
pub struct Disowned {
    /// Where.
    pub path: String,
    /// Why not.
    #[source]
    pub source: OwnUnread,
}

/// Why what the machine holds of its own could not be read: the file, or
/// its text.
#[derive(Debug, thiserror::Error)]
pub enum OwnUnread {
    /// The file could not be read.
    #[error(transparent)]
    File(std::io::Error),
    /// Its text says no number of it.
    #[error(transparent)]
    Text(Unowned),
}

/// Why the layers' memory could not be laid over the slices, each naming
/// what it is about.
#[derive(Debug, thiserror::Error)]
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
    use super::{
        BASE_MEMORY, BASE_MEMORY_TEXT, OWN_MEMORY_TEXT, Own, UNITS, Unfilled, Unkept, Unowned,
        Unworked, WORKLOAD_MEMORY, WORKLOAD_MEMORY_TEXT, filled, kept, lay, memory, of, read_own,
        told,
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

    /// Verifies: REQ-BOOT-220. Technique: equivalence partitioning of the
    /// text's lines. Oracle: specification, [`read_own`]'s words.
    #[test]
    fn what_the_machine_holds_of_its_own_is_read_by_its_words_alone() {
        for (text, unowned) in [
            ("held 1\nheld 2\n", Unowned::Line("held 2".to_owned())),
            ("held x\n", Unowned::Line("held x".to_owned())),
            ("held 1 2\n", Unowned::Line("held 1 2".to_owned())),
            ("kept 0 5\n", Unowned::Line("kept 0 5".to_owned())),
            (
                "before 0 2048 0\n",
                Unowned::Line("before 0 2048 0".to_owned()),
            ),
            (
                "above 1 2\nabove 1 2\n",
                Unowned::Line("above 1 2".to_owned()),
            ),
            ("spent 1\n", Unowned::Line("spent 1".to_owned())),
            ("", Unowned::Missing("held")),
            ("held 1\nbefore 0 0 0\n", Unowned::Missing("above")),
            ("held 1\nabove 0 0\n", Unowned::Missing("before")),
        ] {
            assert_eq!(read_own(text), Err(unowned), "{text}");
        }
        let read =
            read_own("  held 1  \nkept 2 3\nkept 4 5\nabove 6 7\nbefore 8 2047 9\n").expect("read");
        assert_eq!(read.kept, [(2, 3), (4, 5)]);
        assert_eq!(read.before, (8, 2047, 9));
    }

    #[test]
    fn the_drop_ins_are_given_their_numbers_and_nothing_else() {
        let memory = of(4 * GIB, 0, 0);
        assert_eq!(
            filled(&memory, "# The floor.\nMemoryMin=\n"),
            Ok(format!("# The floor.\nMemoryMin={}\n", 512 * MIB))
        );
        assert_eq!(
            filled(
                &memory,
                "MemoryHigh=\nMemoryMax=\nMemorySwapMax=\nCPUWeight=100\n"
            ),
            Ok(format!(
                "MemoryHigh={}\nMemoryMax={}\nMemorySwapMax={}\nCPUWeight=100\n",
                memory.high,
                memory.most,
                512 * MIB
            ))
        );
        // A comment that ends in `=` is a comment.
        assert_eq!(filled(&memory, "# a=\n"), Ok("# a=\n".to_owned()));
        assert_eq!(
            filled(&memory, "TasksMax=\n"),
            Ok(format!("TasksMax={}\n", memory.tasks))
        );
        assert_eq!(
            filled(&memory, "CPUQuota=\n"),
            Err(Unfilled("CPUQuota".to_owned()))
        );
        assert_eq!(
            Unfilled("CPUQuota".to_owned()).to_string(),
            "CPUQuota= says no value, and no number of the memory's is for it"
        );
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

    /// Requirement: decision 0152 §5 as amended 2026-12-26 (memorystall,
    /// measurement 0412) -- the workload's bound leaves room for every floor
    /// and protection the image declares for a top-level slice beside the
    /// base and the workload, read from its own drop-ins as systemd reads
    /// them. Technique: equivalence partitioning of the slices -- top-level
    /// ones counted, the base, the workload and a slice below a dash not --
    /// a slice's floor and protection taking the greater, a later drop-in
    /// overriding an earlier one, and each refusal. Oracle: systemd.unit(5)
    /// (drop-ins read in the order of their names, a later one's assignment
    /// winning; a dash in a slice's name a step down its tree) and
    /// systemd.resource-control(5) (`MemoryMin=`, `MemoryLow=`, a percentage
    /// of the memory).
    #[test]
    fn what_the_other_slices_keep_is_read_from_the_image_s_own_drop_ins() {
        let image = root(None);
        assert_eq!(kept(image.path()).ok(), Some(0), "no units, nothing kept");
        declared(
            image.path(),
            &[
                (
                    "user.slice.d/20-atomos-logins.conf",
                    "# Every login.\n[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n",
                ),
                (
                    "system.slice.d/20-atomos-services.conf",
                    "[Slice]\nMemoryMin=8%\n",
                ),
                ("system.slice.d/30-more.conf", "[Slice]\nMemoryLow=5%\n"),
                (
                    "user-.slice.d/20-atomos-account.conf",
                    "[Slice]\nMemoryLow=25%\n",
                ),
                (
                    "base.slice.d/50-atomos-memory.conf",
                    "[Slice]\nMemoryMin=12%\n",
                ),
                (
                    "workload.slice.d/50-atomos-memory.conf",
                    "[Slice]\nMemoryLow=9%\n",
                ),
                ("user.slice.d/README", "MemoryLow=99%\n"),
            ],
        );
        assert_eq!(kept(image.path()).ok(), Some(38));
        // A later drop-in's word wins, as systemd reads it.
        declared(
            image.path(),
            &[("user.slice.d/90-later.conf", "[Slice]\nMemoryLow=0\n")],
        );
        assert_eq!(kept(image.path()).ok(), Some(8));
        for (drop_in, said) in [
            (
                ("machine.slice.d/1.conf", "MemoryMin=1G\n"),
                "machine.slice.d/1.conf says MemoryMin=1G, which is no share of the memory",
            ),
            (
                ("machine.slice.d/1.conf", "MemoryMin=95%\n"),
                "the slices beside the base and the workload keep 103% of the memory",
            ),
        ] {
            declared(image.path(), &[drop_in]);
            let refused = kept(image.path()).expect_err("refused");
            let whole = atomos_error::said(&refused);
            assert!(whole.contains(said), "{whole}");
            assert!(
                matches!(refused, Unkept::NoShare { .. } | Unkept::Above(_)),
                "{refused:?}"
            );
        }
        // Units that cannot be read are no units kept: refused, said by
        // their path, where only their absence is nothing kept.
        let unreadable = root(None);
        let units = unreadable.path().join(UNITS);
        std::fs::create_dir_all(units.parent().expect("a directory"))
            .and_then(|()| std::fs::write(&units, "no directory"))
            .expect("written");
        let refused = kept(unreadable.path()).expect_err("refused");
        assert!(
            matches!(&refused, Unkept::Unread { path, .. } if *path == units.display().to_string()),
            "{refused:?}"
        );
    }

    /// Requirement: decision 0152 as amended 2026-12-26 -- a share is read
    /// one way, as the claim reads it: its whitespace left out, `<n>%` in
    /// decimal digits with no zero leading another, or `0`; a line that is
    /// no assignment of either is none. Technique: boundary values and the
    /// spellings around them. Oracle: systemd.resource-control(5)'s
    /// percentage, and the claim's own pattern.
    #[test]
    fn a_share_is_read_one_way_and_anything_else_is_refused() {
        use super::share;
        for (value, read) in [
            ("0", Some(0)),
            ("0%", Some(0)),
            ("8%", Some(8)),
            ("30%", Some(30)),
            ("100%", Some(100)),
            ("101%", None),
            ("08%", None),
            ("+5%", None),
            ("5", None),
            ("", None),
            ("1G", None),
        ] {
            assert_eq!(share(value), read, "{value:?}");
        }
        let image = root(None);
        declared(
            image.path(),
            &[(
                "user.slice.d/1.conf",
                "  MemoryLow = 3 0 %  \nMemoryLow\n#MemoryMin=50%\nMemoryMinimum=9%\n",
            )],
        );
        assert_eq!(kept(image.path()).ok(), Some(30));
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
