// SPDX-License-Identifier: Apache-2.0

//! What PID 1 lays the layers' memory by, which the modules and the node
//! agent read too (decision 0152): where the image carries the two drop-ins
//! over the base's and the workload's slices and where PID 1 lays them for
//! this boot ([`BASE_MEMORY_TEXT`], [`BASE_MEMORY`] and their workload's
//! twins), the text of each filled with a machine's numbers ([`filled`]),
//! and **what the image's other slices keep** ([`kept`]) -- every floor
//! (`MemoryMin=`) and protection (`MemoryLow=`) the image declares for a
//! top-level slice beside the base and the workload, as its own drop-ins
//! say them; on a machine with a seat session, the services' guarantee in
//! `system.slice` and the logins' protection in `user.slice`. A protection
//! the workload's bound does not leave room for is none: a kiosk of 1.25
//! GiB whose workload filled its bound lost its browser to the kernel's
//! killer in 18 boots of 24, and its base stalled for memory (measurement
//! 0412). And **what the machine holds of its own** while it runs
//! ([`own`]): the kernel, systemd and the base's services as the
//! requirements measured them, which the image carries
//! ([`OWN_MEMORY_TEXT`]) and the workload's bound leaves where it is more
//! than the floor, the room and what the other slices keep (decision 0152
//! §5, amended 2026-12-27).
//!
//! The numbers are decision 0152's rule, [`atomos_layer_memory::of`]; how
//! PID 1 reads the machine's memory and lays the drop-ins is its own
//! (`atomos_init::layers`).

use atomos_layer_memory::{Memory, Own};

/// The text of the drop-in over the base's slice, under the image's root,
/// as the unit module writes it: its floor left for PID 1 to fill in. An
/// image without it has no layers.
pub const BASE_MEMORY_TEXT: &str = "usr/lib/atomos/layers/base-memory.conf";

/// The text of the drop-in over the workload's slice, under the root: its
/// bounds left for PID 1 to fill in.
pub const WORKLOAD_MEMORY_TEXT: &str = "usr/lib/atomos/layers/workload-memory.conf";

/// What the image carries of what its own services, its system and its
/// kernel hold of a machine's memory while it runs, under its root: the
/// layers module writes it from the requirements
/// ([`atomos_layer_memory::Own::text`]), a line of words for each number,
/// and comments.
pub const OWN_MEMORY_TEXT: &str = "usr/lib/atomos/layers/own-memory";

/// Where the base's floor is laid, under the root: a drop-in of this boot
/// alone (`atomos_init::slot::RUNTIME_UNITS`).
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

atomos_error::error! {
    /// Why what a machine holds of its own could not be read from the image.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unowned {
        /// A line that is none of the words, or says a word twice.
        #[error("the line `{0}` says no number of the machine's own")]
        Line(String),
        /// A word no line says.
        #[error("no line says `{0}`")]
        Missing(&'static str),
    }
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

atomos_error::error! {
    /// Why what the image's other slices keep could not be read.
    #[derive(Debug)]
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

atomos_error::error! {
    /// A directive of a drop-in the image carries that says no value, and is
    /// none [`filled`] gives one.
    #[error("{0}= says no value, and no number of the memory's is for it")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unfilled(pub String);
}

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

atomos_error::error! {
    /// Why what the machine holds of its own could not be read from the image,
    /// naming the file.
    #[error("{path}")]
    #[derive(Debug)]
    pub struct Disowned {
        /// Where.
        pub path: String,
        /// Why not.
        #[source]
        pub source: OwnUnread,
    }
}

atomos_error::error! {
    /// Why what the machine holds of its own could not be read: the file, or
    /// its text.
    #[derive(Debug)]
    pub enum OwnUnread {
        /// The file could not be read.
        #[error(transparent)]
        File(std::io::Error),
        /// Its text says no number of it.
        #[error(transparent)]
        Text(Unowned),
    }
}

#[cfg(test)]
mod tests {
    use atomos_layer_memory::of;

    use super::{UNITS, Unfilled, Unkept, Unowned, filled, kept, read_own};

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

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

    /// A root of the test's own.
    fn root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-init-interface-layers-")
            .tempdir()
            .expect("a directory of the test's own")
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
        let image = root();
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
        let unreadable = root();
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
        let image = root();
        declared(
            image.path(),
            &[(
                "user.slice.d/1.conf",
                "  MemoryLow = 3 0 %  \nMemoryLow\n#MemoryMin=50%\nMemoryMinimum=9%\n",
            )],
        );
        assert_eq!(kept(image.path()).ok(), Some(30));
    }
}
