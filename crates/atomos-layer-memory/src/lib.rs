// SPDX-License-Identifier: Apache-2.0

//! The base's floor of memory and the workload's bounds on a machine
//! (decision 0152): their one arithmetic, the drop-ins' texts and places
//! that the build writes and `atomos-layers-generator` fills in at every
//! start, and what the machine holds of its own while it runs ([`Own`]) --
//! what the generator, the build, the claims and the kubelet share, written
//! once in a leaf on nothing of the workspace, so that none of them links
//! the generator's program for it (CONTRIBUTING §5d rules 4 and 28).
//!
//! The image carries the two slices -- `base.slice` ([`BASE`]), which the
//! kernel never reclaims below its floor, and `workload.slice`
//! ([`WORKLOAD`]), everything above the base, throttled and then stopped
//! below what the machine has -- and how much memory that is, only the
//! machine knows. So the generator works it out of the memory the kernel
//! counts, `MemTotal` as `sysinfo(2)` says it (`atomos_syscall::system::total_memory`,
//! the one reader the ARC's most and the connection table are sized by
//! too), and lays it over the two slices in the text of two drop-ins the
//! unit module wrote, whose numbers alone it fills in ([`Memory::filled`]):
//!
//! - **the floor**, `MemoryMin=` of the base: an eighth of the memory, never
//!   less than [`FLOOR_LEAST`] nor more than [`FLOOR_MOST`], and never more
//!   than a quarter of a small machine's memory;
//! - **the workload's swap**, `MemorySwapMax=`: an eighth of the memory, a
//!   quarter of the compressed swap an image keeps in half of it -- the rest
//!   is the base's, and what the workload swaps there is memory no slice is
//!   charged for;
//! - **the room kept** for the kernel and whatever is in neither slice: a
//!   twentieth of the memory, or [`HEADROOM_LEAST`] or a quarter of it,
//!   whichever of those is less, if that is more -- and the workload's swap
//!   whole: what the compressed swap holds of it takes as much of the memory
//!   as it held, where the workload chose what does not compress;
//! - **what the image's other slices keep** ([`kept`]): every floor
//!   (`MemoryMin=`) and protection (`MemoryLow=`) the image declares for a
//!   top-level slice beside the base and the workload, as its own drop-ins
//!   say them -- on a machine with a seat session, the services' guarantee
//!   in `system.slice` and the logins' protection in `user.slice`. A
//!   protection the workload's bound does not leave room for is none: a
//!   kiosk of 1.25 GiB whose workload filled its bound lost its browser to
//!   the kernel's killer in 18 boots of 24, and its base stalled for memory
//!   (measurement 0412);
//! - **what the machine holds of its own** while it runs ([`own`]): the
//!   kernel, systemd and the base's services as the requirements measured
//!   them, which the image carries ([`OWN_MEMORY_TEXT`]) and the rule
//!   reckons within the machine's `MemTotal` ([`Own::within`]);
//! - **the workload's bound**, `MemoryMax=`: the memory less the greater of
//!   what the floor, the room and the other slices keep together and what
//!   the machine holds of its own, where the kernel kills inside the
//!   workload and nowhere else;
//! - **and its throttle**, `MemoryHigh=`: a twentieth of the memory below its
//!   bound, so that a workload filling the memory is reclaimed and slowed
//!   before anything is killed;
//! - **the workload's tasks**, `TasksMax=`: as many processes as half of
//!   its throttle holds, at what one process of a fork bomb was measured to
//!   cost ([`PROCESS_COST`]), so that a bomb that fills it stays below the
//!   throttle and its processes die when they are ended.
//!
//! Measurement 0140 placed them so: with the bound half the room above
//! where the throttle is now, a workload holding the kernel's memory in
//! sockets ran the whole machine out of it in two runs of three, and the
//! base lost answers; placed so, in none.
//!
//! **One arithmetic, wherever it is asked.** The generator lays it; the
//! build reckons a workload's need and its declared tasks by it before any
//! machine is known (`atomos_config::requirements`); the kubelet of a
//! member of a site's cluster reserves what it does not give the workload
//! (`atomos_node::kubelet`); the claims `layers:floor` and
//! `layers:workload_bounded` take these constants and work the same numbers
//! out on the machine apart, as their oracle, with the shell's arithmetic;
//! and the test daemon holds the slices to this arithmetic's numbers after
//! a reload (`layers:laid_at_every_reload`, the kind
//! `slices-laid-at-reload`), which those two have held to decision 0152's
//! at the start.
//! The crate holds no program: what it reads of an image is the image's own
//! drop-ins ([`kept`]) and what it carries of the machine's own ([`own`]),
//! under the root it is handed.
//!
//! A machine of 16 GiB whose image keeps nothing beside the base and the
//! workload, and the drop-in over the base filled in for it:
//!
//! ```
//! use atomos_layer_memory::{FLOOR_MOST, of};
//!
//! let laid = of(16 << 30, 0, 0);
//! assert_eq!(laid.floor, FLOOR_MOST);
//! assert_eq!(
//!     laid.filled("[Slice]\nMemoryMin=\n").as_deref(),
//!     Ok("[Slice]\nMemoryMin=1073741824\n")
//! );
//! ```

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

/// The slice the base runs in, and protects: its floor of memory is laid
/// over it, and every base layer's slice is a child of it.
pub const BASE: &str = "base.slice";

/// The slice everything above the base runs in, and is bounded in.
pub const WORKLOAD: &str = "workload.slice";

/// Where the image carries the text of the drop-in over [`BASE`], as the
/// unit module writes it: its floor left for `atomos-layers-generator` to fill in.
pub const BASE_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/base-memory.conf";

/// Where the image carries the text of the drop-in over [`WORKLOAD`]: its
/// bounds left for the generator to fill in.
pub const WORKLOAD_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/workload-memory.conf";

/// Where the image carries what its own services, its system and its
/// kernel hold of a machine's memory while it runs: the layers module
/// writes it from the requirements ([`Own::text`]), a line of words for
/// each number, and comments; the generator reads it back ([`own`]).
pub const OWN_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/own-memory";

/// The name of the drop-in the generator lays over each slice, in the
/// slice's directory of drop-ins under the generator's first directory.
pub const DROP_IN: &str = "50-atomos-memory.conf";

/// The least the base's floor is, in bytes: what the measured base of a
/// machine of one service needs, with room (measurement 0140).
pub const FLOOR_LEAST: u64 = 128 << 20;

/// The most the base's floor is, in bytes.
pub const FLOOR_MOST: u64 = 1 << 30;

/// The base's floor is one part of the memory in this many, between
/// [`FLOOR_LEAST`] and [`FLOOR_MOST`], and never more than a quarter of it.
pub const FLOOR_PARTS: u64 = 8;

/// The room kept beside the base and the workload, for the kernel and
/// whatever is in neither slice, is at least one part of the memory in this
/// many.
pub const HEADROOM_PARTS: u64 = 20;

/// The room kept is at least this, or a quarter of the memory, whichever
/// is less.
pub const HEADROOM_LEAST: u64 = 1 << 30;

/// The workload's swap is one part of the memory in this many: a quarter of
/// the compressed swap, half of the memory, that the image keeps.
pub const SWAP_PARTS: u64 = 8;

/// The workload is throttled one part of the memory in this many below its
/// bound.
pub const THROTTLE_PARTS: u64 = 20;

/// What one process of a fork bomb holds of the workload's memory, in
/// bytes: its kernel stack, page tables and private pages, and its part of
/// the shared files' structures -- measured as the workload's
/// `memory.current` over its tasks at a storm's height: 259 KiB on the base
/// of 2026-12-26 (6.96 GB over 26,213 tasks) and 273 KiB on memorystall's
/// (5.93 GB over 21,182), at 16 GiB and one processor (measurement 0432),
/// held here at 280 KiB. A thread costs less, 41 kB
/// (`exhaustion:thread_bomb`): processes are the bound's case. The machine
/// test that fills the workload with a fork bomb measures it again and
/// fails above it.
pub const PROCESS_COST: u64 = 280 << 10;

/// The workload's bound of tasks holds as many processes as one part in
/// this many of its throttle does, each at [`PROCESS_COST`]: a fork bomb
/// that fills the bound stays below `memory.high`, with the other half
/// for what runs beside it, so that its processes die at once when they
/// are ended. Above the throttle, 21,000 of them stayed for minutes after
/// `cgroup.kill`, PID 1 ended them one at a time, a line on the console
/// each, and the machine's watchdog ran out (16 GiB, the breakwaits
/// review). No floor: the bound is the memory's.
pub const TASKS_OF_THE_THROTTLE: u64 = 2;

/// What a machine's own services, its system and its kernel hold of its
/// memory while it runs, beside its workload (decision 0152 §5, amended
/// 2026-12-27): the requirements' measured model of it
/// (`atomos_config::requirements::own`), which the image carries
/// ([`Own::text`]) for the layers' generator to reckon on the machine it starts on
/// ([`Own::within`]) -- the reserve the workload's bound leaves, where it is
/// more than the base's floor and the room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    /// What they hold whatever the memory, in bytes: the rest of the
    /// machine's and every part's that peaks while it runs.
    pub held: u64,
    /// The shares of the installed memory they keep besides, each a part
    /// of it in so many and at least so many bytes: the rest's growth with
    /// the memory, and the ARC's floor on a machine with a pool.
    pub kept: Vec<(u64, u64)>,
    /// What they hold besides where the installed memory is more than the
    /// first number, in bytes: the second.
    pub above: (u64, u64),
    /// What the kernel keeps of the installed memory before `MemTotal`:
    /// so many bytes, so many 2048ths of it, and so many bytes more above
    /// [`Own::above`]'s first number.
    pub before: (u64, u64, u64),
}

impl Own {
    /// The installed memory of a machine whose `MemTotal` is `total` bytes:
    /// what the kernel keeps before `MemTotal` added back -- of each whole
    /// 2048 bytes installed it keeps [`Own::before`]'s second number, so the
    /// `MemTotal` counts `2048 - parts` of them, and of the rest, which is
    /// less than 2048, all. Where several sizes give the `MemTotal`, the one
    /// whose own hold the most within it: above [`Own::above`]'s size
    /// rather than below it, as they hold more there than the kernel's
    /// bounce buffers take, and the least size otherwise, as of each byte
    /// more installed they hold a share alone, and all of it lies before
    /// `MemTotal`.
    #[must_use]
    pub fn installed(&self, total: u64) -> u64 {
        let (bytes, parts, bounced) = self.before;
        let parts = parts.min(2047);
        let counted = 2048 - parts;
        // Each size whose `MemTotal` it is, the least first: `blocks` whole
        // 2048 bytes and the rest, or, where the rest is less than what the
        // kernel keeps of a whole one, a whole one fewer and the rest more.
        let back = |plus: u64| {
            let whole = total.saturating_add(bytes).saturating_add(plus);
            let (blocks, rest) = (whole / counted, whole % counted);
            let installed = blocks.saturating_mul(2048).saturating_add(rest);
            let fewer = (rest < parts && blocks > 0).then(|| installed - parts);
            fewer.into_iter().chain([installed])
        };
        // Read as a machine above the size first: where a `MemTotal` could
        // be either's, its own hold more there than on the smaller one.
        back(bounced)
            .find(|installed| *installed > self.above.0)
            .or_else(|| back(0).next())
            .unwrap_or(total)
    }

    /// What they hold of a machine of `installed` bytes, as the
    /// requirements count it: what they hold whatever the memory, each
    /// share of it, and what they hold above [`Own::above`]'s size.
    #[must_use]
    pub fn of_installed(&self, installed: u64) -> u64 {
        let shares = self.kept.iter().fold(0_u64, |sum, &(parts, least)| {
            sum.saturating_add(least.max(installed.div_ceil(parts.max(1))))
        });
        let above = if installed > self.above.0 {
            self.above.1
        } else {
            0
        };
        self.held.saturating_add(shares).saturating_add(above)
    }

    /// What they hold within a `MemTotal` of `total` bytes: what they hold
    /// of the memory installed ([`Own::installed`], [`Own::of_installed`])
    /// less what the kernel keeps of it before `MemTotal`, which is never
    /// counted there.
    #[must_use]
    pub fn within(&self, total: u64) -> u64 {
        let installed = self.installed(total);
        self.of_installed(installed)
            .saturating_sub(installed.saturating_sub(total))
    }

    /// The text the image carries of it, below its header, which
    /// the layers' generator reads back ([`read_own`]):
    /// a line for each number, its word first -- `held`, `kept` for each
    /// share, `above` and `before` -- in decimal.
    #[must_use]
    pub fn text(&self) -> String {
        use std::fmt::Write as _;
        let mut text = format!("held {}\n", self.held);
        for (parts, least) in &self.kept {
            let _ = writeln!(text, "kept {parts} {least}");
        }
        let _ = writeln!(text, "above {} {}", self.above.0, self.above.1);
        let _ = writeln!(
            text,
            "before {} {} {}",
            self.before.0, self.before.1, self.before.2
        );
        text
    }
}

/// Where the image declares its units and the drop-ins over them: the
/// slices' floors and protections [`kept`] reads among them.
pub const UNITS: &str = "/etc/systemd/system";

/// `path`, one of an image's absolute paths ([`BASE_MEMORY_TEXT`],
/// [`UNITS`]), under the image's `root` (`/` on a machine).
#[must_use]
pub fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// What the image under `root` keeps of the memory in its top-level slices
/// beside the base and the workload, a whole percentage of it: for each
/// such slice the greater of its floor (`MemoryMin=`) and its protection
/// (`MemoryLow=`) -- the last of its drop-ins under [`UNITS`] in the order
/// systemd reads them saying each ([`declared`]) -- and all of them added.
/// A slice of one word is top-level: systemd reads a dash in a slice's name
/// as a step down its tree.
///
/// # Errors
///
/// [`Unkept`]: a drop-in that cannot be read, a floor or a protection that
/// is no share of the memory, or shares that keep more than all of it.
pub fn kept(root: &Path) -> Result<u8, Unkept> {
    let units = under(root, UNITS);
    let unread = |path: &Path| {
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
            && beside(&format!("{slice}.slice"))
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
        let mut slice_declares = Declared::default();
        for file in files {
            let text = std::fs::read_to_string(&file).map_err(unread(&file))?;
            let declares = declared(&text).map_err(|source| Unkept::NoShare {
                path: file.display().to_string(),
                source,
            })?;
            slice_declares = slice_declares.then(declares);
        }
        sum += u64::from(slice_declares.kept());
    }
    u8::try_from(sum)
        .ok()
        .filter(|sum| *sum <= 100)
        .ok_or(Unkept::Above(sum))
}

/// Whether what `unit` keeps of the memory is one of what the workload's
/// bound leaves room for ([`kept`]): a top-level slice beside the base and
/// the workload -- a slice whose name holds no dash, which would put it a
/// step down the tree (systemd.slice(5)), nor names [`BASE`] or
/// [`WORKLOAD`]. What such a slice keeps is a share of the memory, which
/// grows with the machine as the bound does; a size there the generator
/// refuses at every start, so a build refuses to write one.
#[must_use]
pub fn beside(unit: &str) -> bool {
    unit.strip_suffix(".slice")
        .is_some_and(|name| !name.contains('-') && unit != BASE && unit != WORKLOAD)
}

/// What one drop-in declares of the memory a slice keeps: the last floor
/// (`MemoryMin=`) and the last protection (`MemoryLow=`) it says, each a
/// whole percentage of the memory, where it says one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Declared {
    /// The floor, `MemoryMin=`.
    pub least: Option<u8>,
    /// The protection, `MemoryLow=`.
    pub protected: Option<u8>,
}

impl Declared {
    /// What a slice declares with `later` read after this, as systemd reads
    /// drop-ins: each assignment `later` says wins.
    #[must_use]
    pub fn then(self, later: Self) -> Self {
        Self {
            least: later.least.or(self.least),
            protected: later.protected.or(self.protected),
        }
    }

    /// What it keeps of the memory: the greater of the floor and the
    /// protection, none said none.
    #[must_use]
    pub fn kept(self) -> u8 {
        self.least.unwrap_or(0).max(self.protected.unwrap_or(0))
    }
}

/// What the drop-in `text` declares of the memory its slice keeps, read as
/// the claim `layers:workload_bounded` reads it: each line with its
/// whitespace left out, a `MemoryMin=` or a `MemoryLow=` a whole
/// percentage of the memory, `<n>%` or `0`, the last of each the one that holds; every other line is
/// none of them.
///
/// # Errors
///
/// [`NoShare`], naming the line, its whitespace left out, that says a floor
/// or a protection as no share of the memory.
pub fn declared(text: &str) -> Result<Declared, NoShare> {
    let mut declares = Declared::default();
    for line in text.lines() {
        let line: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        let (held, value) = if let Some(value) = line.strip_prefix("MemoryMin=") {
            (&mut declares.least, value)
        } else if let Some(value) = line.strip_prefix("MemoryLow=") {
            (&mut declares.protected, value)
        } else {
            continue;
        };
        *held = Some(share(value).ok_or_else(|| NoShare(line.clone()))?);
    }
    Ok(declares)
}

/// A line of a drop-in that says a floor or a protection as no share of the
/// memory: the line, its whitespace left out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}, which is no share of the memory (`<n>%`)")]
pub struct NoShare(pub String);

/// A floor's or a protection's value as a whole percentage of the memory:
/// `<n>%` in decimal digits, no zero leading another, at most 100, or `0`,
/// which keeps nothing.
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
    #[error("{path}")]
    NoShare {
        /// Where.
        path: String,
        /// The line.
        #[source]
        source: NoShare,
    },
    /// The slices keep more than all of the memory together.
    #[error("the slices beside the base and the workload keep {0}% of the memory")]
    Above(u64),
}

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

/// What the image under `root` carries of what the machine holds of its own
/// ([`OWN_MEMORY_TEXT`]), read.
///
/// # Errors
///
/// [`Disowned`], naming the file, where it cannot be read or its text says
/// no number of it ([`read_own`]).
pub fn own(root: &Path) -> Result<Own, Disowned> {
    let path = under(root, OWN_MEMORY_TEXT);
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

/// The memory of the layers on one machine, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memory {
    /// What the machine has.
    pub total: u64,
    /// The base's floor (`MemoryMin=`).
    pub floor: u64,
    /// What the image's slices beside the base and the workload keep.
    pub kept: u64,
    /// What the machine holds of its own within its memory
    /// ([`Own::within`]).
    pub own: u64,
    /// Where the workload is throttled (`MemoryHigh=`).
    pub high: u64,
    /// Where the workload is stopped (`MemoryMax=`).
    pub most: u64,
    /// What the workload may swap (`MemorySwapMax=`).
    pub swap: u64,
    /// The most tasks the workload may hold (`TasksMax=`): as many
    /// processes as half of its throttle holds, each at [`PROCESS_COST`],
    /// and one where that is none, as systemd ignores a `TasksMax=` of 0
    /// and bounds nothing.
    pub tasks: u64,
}

/// The memory of the layers on a machine of `total` bytes, whose image's
/// slices beside the base and the workload keep `kept` percent of it and
/// which holds `own` bytes of its own within it ([`Own::within`]):
///
/// - **the floor**: an eighth of the memory, never less than
///   [`FLOOR_LEAST`] nor more than [`FLOOR_MOST`], and never more than a
///   quarter of a small machine's memory;
/// - **the workload's swap**: an eighth of the memory -- the rest of the
///   compressed swap is the base's, and what the workload swaps there is
///   memory no slice is charged for;
/// - **the room kept** for the kernel and whatever is in neither slice: a
///   twentieth of the memory, or [`HEADROOM_LEAST`] or a quarter of it,
///   whichever of those is less, if that is more -- and the workload's swap
///   whole beside it: what the compressed swap holds of it takes as much of
///   the memory as it held, where the workload chose what does not
///   compress;
/// - **what the other slices keep**: `kept` hundredths of the memory, a
///   protection the workload's bound does not leave room for being none
///   (measurement 0412) -- a hundred at the most, the whole of it;
/// - **what the machine holds of its own**, `own`: where it is more than
///   the floor, the room and what the other slices keep together, which
///   protect it, it is what the workload's bound leaves instead of them --
///   on the flagship router of 1.25 GiB the floor and the room left 463 MB
///   for all of it, which the machine's own measured 679 MB did not fit
///   in, and the kernel's killer took the base's resolver and DHCP server
///   (decision 0152 §5, amended 2026-12-27);
/// - **the workload's bound**: the memory less the greater of what the
///   floor, the room and the other slices keep together and what the
///   machine holds of its own, and less the workload's swap whole
///   ([`bound`]), none where they leave nothing;
/// - **its throttle**: a twentieth of the memory below its bound, so that a
///   workload filling the memory is reclaimed and slowed before anything is
///   killed (measurement 0140);
/// - **its tasks**: as many processes as half of its throttle holds, and
///   one at the least.
#[must_use]
pub fn of(total: u64, kept: u8, own: u64) -> Memory {
    let Reckoned {
        floor,
        kept,
        swap,
        most,
    } = reckoned(total, kept, own);
    let most = most.unwrap_or(0);
    let high = most.saturating_sub(total / THROTTLE_PARTS);
    Memory {
        total,
        floor,
        kept,
        own,
        high,
        most,
        swap,
        // One at the least: systemd reads `TasksMax=0` as no bound at all.
        tasks: (high / TASKS_OF_THE_THROTTLE / PROCESS_COST).max(1),
    }
}

/// The least memory the kubelet of a member of a site's cluster keeps free,
/// in bytes, evicting pods below it: its own default, 100 MiB.
pub const KUBELET_FREE_LEAST: u64 = 100 << 20;

/// The kubelet of a member keeps one part in this many of the memory free,
/// and [`KUBELET_FREE_LEAST`] at the least.
pub const KUBELET_FREE_PARTS: u64 = 20;

/// What the kubelet of a member of a site's cluster gives its pods
/// ([`pods`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pods {
    /// The memory that is not the workload's, in bytes, less what the
    /// kubelet keeps free (`system-reserved`'s `memory`).
    pub reserved: u64,
    /// The memory the kubelet keeps free, in bytes (`eviction-hard`).
    pub free: u64,
    /// The memory it bounds the pods' group at, in bytes: the machine's
    /// less what it reserves and k3s's own.
    pub memory: u64,
    /// The most tasks that memory holds: as many processes as half of it
    /// holds, each at [`PROCESS_COST`], as the workload's bound of tasks
    /// does of its throttle -- none where it is less than one.
    pub tasks: u64,
}

/// What the kubelet of a member of a site's cluster gives its pods on a
/// machine of `total` bytes, as [`of`] lays the workload's slice they and
/// k3s share, where k3s keeps `k3s` bytes for itself (`kube-reserved`'s
/// `memory`, decisions 0148 and 0152 §4 as amended 2026-12-31): it reserves
/// what is not the workload's, less what it keeps free, which it counts
/// apart -- so that it leaves the pods and k3s together what the
/// workload's slice holds -- and the pods' group holds what k3s's own
/// leaves of that, and no more tasks than half of it holds of a fork
/// bomb's processes. On the smallest member k3s's own leaves the pods so
/// little that the workload's tasks would outlast their memory.
///
/// ```
/// use atomos_layer_memory::{PROCESS_COST, of, pods};
///
/// // A member of 4 GiB, whose k3s keeps 836 MiB for itself.
/// let given = pods(4 << 30, 0, 0, 836 << 20);
/// let laid = of(4 << 30, 0, 0);
/// assert_eq!(given.reserved + given.free, (4 << 30) - laid.most);
/// assert_eq!(given.memory, laid.most + given.free - (836 << 20));
/// assert_eq!(given.tasks, given.memory / 2 / PROCESS_COST);
/// ```
#[must_use]
pub fn pods(total: u64, kept: u8, own: u64, k3s: u64) -> Pods {
    let laid = of(total, kept, own);
    let free = (total / KUBELET_FREE_PARTS).max(KUBELET_FREE_LEAST);
    let reserved = total.saturating_sub(laid.most).saturating_sub(free);
    let memory = total.saturating_sub(reserved).saturating_sub(k3s);
    Pods {
        reserved,
        free,
        memory,
        tasks: memory / TASKS_OF_THE_THROTTLE / PROCESS_COST,
    }
}

/// The workload's bound on a machine of `total` bytes, as [`of`] works it
/// out: `None` where the greater of what the floor, the room and the other
/// slices keep and what the machine holds of its own, with the workload's
/// swap, are more than its memory, and the bound would be less than
/// nothing -- which [`of`] lays as nothing, and the build refuses for every
/// size an image starts on (`atomos_config::requirements`).
#[must_use]
pub fn bound(total: u64, kept: u8, own: u64) -> Option<u64> {
    reckoned(total, kept, own).most
}

/// The parts of [`of`]'s rule a machine's bound is worked out of.
struct Reckoned {
    /// The base's floor.
    floor: u64,
    /// What the other slices keep.
    kept: u64,
    /// The workload's swap.
    swap: u64,
    /// The workload's bound, where there is one ([`bound`]).
    most: Option<u64>,
}

/// [`of`]'s parts on a machine of `total` bytes.
fn reckoned(total: u64, kept: u8, own: u64) -> Reckoned {
    let quarter = total / 4;
    let floor = (total / FLOOR_PARTS)
        .clamp(FLOOR_LEAST, FLOOR_MOST)
        .min(quarter);
    let swap = total / SWAP_PARTS;
    let headroom = (total / HEADROOM_PARTS).max(HEADROOM_LEAST.min(quarter));
    // A hundredth of the memory at a time, and never more than a hundred of
    // them, so that no product overflows.
    let kept = u64::from(kept.min(100));
    let kept = total / 100 * kept + total % 100 * kept / 100;
    // What the floor, the room and the other slices keep are protections of
    // what the machine holds of its own: the greater of the two is left.
    let reserve = floor.saturating_add(headroom).saturating_add(kept).max(own);
    let most = total
        .checked_sub(reserve)
        .and_then(|left| left.checked_sub(swap));
    Reckoned {
        floor,
        kept,
        swap,
        most,
    }
}

impl Memory {
    /// `text`, a drop-in the image carries ([`BASE_MEMORY_TEXT`],
    /// [`WORKLOAD_MEMORY_TEXT`]), with this machine's number given to each
    /// of its directives of memory that says none: `MemoryMin=` the floor,
    /// `MemoryHigh=` the throttle, `MemoryMax=` the bound, `MemorySwapMax=`
    /// the swap, and `TasksMax=` the workload's tasks. Every other line is
    /// as the image wrote it: the text is the unit module's, and the numbers
    /// alone are this machine's.
    ///
    /// # Errors
    ///
    /// [`Unfilled`], naming a directive that says no value and is none of
    /// those, which no number here is for.
    pub fn filled(&self, text: &str) -> Result<String, Unfilled> {
        let mut out = String::with_capacity(text.len() + 64);
        for line in text.lines() {
            out.push_str(line);
            if let Some(directive) = line.strip_suffix('=')
                && !directive.starts_with('#')
            {
                let value = match directive {
                    "MemoryMin" => self.floor,
                    "MemoryHigh" => self.high,
                    "MemoryMax" => self.most,
                    "MemorySwapMax" => self.swap,
                    "TasksMax" => self.tasks,
                    _ => return Err(Unfilled(directive.to_owned())),
                };
                out.push_str(&value.to_string());
            }
            out.push('\n');
        }
        Ok(out)
    }
}

/// A directive of a drop-in the image carries that says no value, and is
/// none [`Memory::filled`] gives one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}= says no value, and no number of the memory's is for it")]
pub struct Unfilled(pub String);

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        BASE, Declared, FLOOR_LEAST, FLOOR_MOST, HEADROOM_LEAST, KUBELET_FREE_LEAST, Memory,
        NoShare, Own, PROCESS_COST, TASKS_OF_THE_THROTTLE, UNITS, Unfilled, Unkept, Unowned,
        WORKLOAD, beside, bound, declared, kept, of, pods, read_own, share,
    };

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    /// What an image with a seat session keeps beside the base and the
    /// workload: `system.slice`'s 8 % and the logins' 30 % (decision 0152,
    /// amended 2026-12-26).
    const SEAT: u8 = 38;

    /// `bytes` in decimal megabytes, rounded to the nearest.
    fn megabytes(bytes: u64) -> u64 {
        (bytes + 500_000) / 1_000_000
    }

    /// `bytes` in hundredths of a gibibyte, rounded to the nearest.
    fn hundredths_of_a_gibibyte(bytes: u64) -> u64 {
        (bytes * 100 + GIB / 2) / GIB
    }

    /// Verifies: REQ-BOOT-210. Technique: example. Oracle: specification,
    /// decision 0152's table of the workload's bound (§4, amended
    /// 2026-12-26) -- each machine's bound without the slices a seat
    /// session keeps and with them, as the decision rounds them, and the
    /// kiosk's throttle at its least memory.
    #[test]
    fn the_workload_s_bound_is_decision_0152_s_table() {
        // The kiosk's least, 1 GiB, which the kernel counts as 972 MB, and
        // 1.25 GiB as measured.
        for (total, before, now) in [(972_488_704, 474, 104), (1_235_152_896, 618, 148)] {
            assert_eq!(megabytes(of(total, 0, 0).most), before, "{total}");
            assert_eq!(megabytes(of(total, SEAT, 0).most), now, "{total}");
        }
        assert_eq!(megabytes(of(972_488_704, SEAT, 0).high), 55);
        for (gibibytes, before, now) in [
            (4, 200, 48),
            (8, 500, 196),
            (16, 1200, 592),
            (32, 2540, 1324),
        ] {
            let total = gibibytes * GIB;
            assert_eq!(
                hundredths_of_a_gibibyte(of(total, 0, 0).most),
                before,
                "{gibibytes}"
            );
            assert_eq!(
                hundredths_of_a_gibibyte(of(total, SEAT, 0).most),
                now,
                "{gibibytes}"
            );
        }
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// the breakwaits review's figures as decision 0152 §4 states them.
    ///
    /// A 1.25 GiB seat machine holds 163 tasks, a 16 GiB one 20,971 and
    /// 9,586 with a seat, and one whose throttle is nothing one.
    #[test]
    fn the_workload_holds_the_processes_half_of_its_throttle_holds() {
        assert_eq!(of(5 * GIB / 4, SEAT, 0).tasks, 163);
        assert_eq!(of(16 * GIB, SEAT, 0).tasks, 9_586);
        assert_eq!(of(16 * GIB, 0, 0).tasks, 20_971);
        // No floor but the one systemd needs to read a bound at all: a
        // machine whose throttle is nothing holds one task there.
        assert_eq!(of(0, 0, 0).tasks, 1);
        assert_eq!(of(16 * GIB, 100, 0).tasks, 1);
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3 and §4: the floor's least and a quarter as room.
    #[test]
    fn a_machine_of_one_gibibyte_keeps_its_least_floor_and_a_quarter_as_room() {
        let one = of(GIB, 0, 0);
        assert_eq!(one.floor, 128 * MIB);
        assert_eq!(one.swap, GIB / 8);
        assert_eq!(one.most, GIB - 128 * MIB - GIB / 4 - GIB / 8);
        assert_eq!(one.high, one.most - GIB / 20);
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3: an eighth, between 128 MiB and 1 GiB.
    #[test]
    fn the_floor_is_an_eighth_between_its_least_and_its_most() {
        assert_eq!(of(4 * GIB, 0, 0).floor, 512 * MIB);
        assert_eq!(
            of(4 * GIB, 0, 0).most,
            4 * GIB - 512 * MIB - GIB - 512 * MIB
        );
        assert_eq!(of(16 * GIB, 0, 0).floor, GIB);
        assert_eq!(of(256 * GIB, 0, 0).floor, GIB);
        // The room is a twentieth where that is more than a gibibyte.
        assert_eq!(
            of(256 * GIB, 0, 0).most,
            256 * GIB - GIB - 256 * GIB / 20 - 32 * GIB
        );
    }

    /// Technique: boundary value analysis -- the most memory a machine
    /// can say with the most a byte can keep. Oracle: the rule, a share
    /// beyond the whole being the whole, every byte kept and no workload.
    #[test]
    fn more_than_a_hundred_hundredths_kept_is_the_whole_even_on_the_most_memory() {
        for total in [u64::MAX, 64 * GIB] {
            let all = of(total, 100, 0);
            assert_eq!(of(total, 101, 0), all);
            assert_eq!(of(total, u8::MAX, 0), all);
            assert_eq!(all.kept, total);
            assert_eq!((all.most, all.high, all.tasks), (0, 0, 1));
        }
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3: never more than a quarter.
    #[test]
    fn a_machine_too_small_for_the_least_floor_gives_the_base_a_quarter() {
        let small = of(256 * MIB, 0, 0);
        assert_eq!(small.floor, 64 * MIB);
        assert_eq!(small.most, 256 * MIB - 64 * MIB - 64 * MIB - 32 * MIB);
        assert_eq!(
            of(0, 0, 0),
            Memory {
                total: 0,
                floor: 0,
                kept: 0,
                own: 0,
                high: 0,
                most: 0,
                swap: 0,
                tasks: 1
            }
        );
    }

    /// Verifies: REQ-BOOT-220. Technique: boundary value, at the flagship's
    /// `MemTotal`. Oracle: the rule worked out apart, by hand in Python, for
    /// 700 MB held and a 39th of the memory: 1,342,064,763 bytes installed,
    /// 627,590,162 of its own within 1,235,243,008, a bound of 453,247,470
    /// and 682 tasks -- where the floor with the room alone left
    /// 617,621,504.
    #[test]
    fn the_workload_s_bound_leaves_what_the_machine_holds_of_its_own() {
        let own = Own {
            held: 700_000_000,
            kept: vec![(39, 0)],
            above: (2 * GIB, 148_897_792),
            before: (80 * MIB, 35, 64 * MIB),
        };
        let flagship = 1_235_243_008;
        assert_eq!(own.installed(flagship), 1_342_064_763);
        assert_eq!(own.within(flagship), 627_590_162);
        let memory = of(flagship, 0, own.within(flagship));
        assert_eq!(memory.own, 627_590_162);
        assert_eq!(memory.most, 453_247_470);
        assert_eq!(memory.tasks, 682);
        assert_eq!(bound(flagship, 0, memory.own), Some(memory.most));
        assert_eq!(of(flagship, 0, 0).most, 617_621_504);
        // Where it holds less than the floor and the room, the rule is as
        // it was.
        assert_eq!(
            of(16 * GIB, 0, own.within(16 * GIB)).most,
            of(16 * GIB, 0, 0).most
        );
        // Where its own, the swap and the slices' share are more than the
        // memory, there is no bound, and nothing is laid.
        assert_eq!(bound(flagship, 100, memory.own), None);
        assert_eq!(of(flagship, 100, memory.own).most, 0);
        // Nothing held reads as nothing.
        let nothing = Own {
            held: 0,
            kept: Vec::new(),
            above: (u64::MAX, 0),
            before: (0, 0, 0),
        };
        assert_eq!(nothing.within(flagship), 0);
        // Shares summed, a part rounded up and its least kept.
        let shared = Own {
            held: 0,
            kept: vec![(3, 0), (1 << 40, 5)],
            above: (u64::MAX, 7),
            before: (0, 0, 0),
        };
        assert_eq!(shared.of_installed(10), 4 + 5);
        assert_eq!(shared.installed(10), 10);
        // And the image carries it a word for each number.
        assert_eq!(
            own.text(),
            "held 700000000\nkept 39 0\nabove 2147483648 148897792\nbefore 83886080 35 67108864\n"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-210. Technique: property. Oracle: invariant.
        /// On any machine, with any share kept beside: the floor within its
        /// bounds and a quarter, the throttle below the bound, the floor,
        /// the bound and the swap within the memory, the bound leaving room
        /// for what is kept and the least room kept, and a bomb that fills
        /// the tasks below half the throttle.
        #[test]
        fn whatever_the_memory_the_floor_and_the_workload_s_bound_fit_in_it(
            total in prop_oneof![0..=64 * GIB, any::<u64>()],
            kept in 0_u8..=100,
            own in prop_oneof![Just(0), 0..=64 * GIB],
        ) {
            let memory = of(total, kept, own);
            prop_assert_eq!(memory.total, total);
            prop_assert!(memory.floor <= total / 4);
            prop_assert!(memory.floor <= FLOOR_MOST);
            prop_assert!(total / 4 < FLOOR_LEAST || memory.floor >= FLOOR_LEAST);
            prop_assert!(memory.high <= memory.most);
            prop_assert!(memory.kept <= total);
            prop_assert!(memory.floor + memory.most + memory.swap <= total);
            prop_assert!(
                memory.most
                    <= total
                        .saturating_sub(memory.floor)
                        .saturating_sub(memory.swap)
                        .saturating_sub(memory.kept)
            );
            prop_assert!(HEADROOM_LEAST.min(total / 4) <= total - memory.floor - memory.most);
            // What the machine holds of its own is left beside the bound
            // and the swap, where there is a bound at all.
            prop_assert!(memory.most == 0 || memory.most + memory.swap + own <= total);
            prop_assert_eq!(bound(total, kept, own).unwrap_or(0), memory.most);
            prop_assert!(memory.tasks >= 1);
            prop_assert!(memory.tasks == 1 || memory.tasks * PROCESS_COST <= memory.high / 2);
        }

        /// Verifies: REQ-BOOT-210. Technique: property. Oracle: invariant.
        /// What the other slices keep is taken from the workload alone: the
        /// more they keep, the less its bound, and the base's floor and the
        /// swap the same.
        #[test]
        fn what_is_kept_beside_comes_out_of_the_workload_alone(
            total in 0..=1024 * GIB,
            kept in 0_u8..100,
        ) {
            let less = of(total, kept, 0);
            let more = of(total, kept + 1, 0);
            prop_assert!(more.most <= less.most);
            prop_assert!(more.kept >= less.kept);
            prop_assert_eq!(more.floor, less.floor);
            prop_assert_eq!(more.swap, less.swap);
        }

        /// Verifies: REQ-BOOT-225. Technique: property. Oracle: invariant.
        /// Whatever the member and k3s's own: what the kubelet reserves,
        /// keeps free and gives the pods is no more than the machine, the
        /// pods and k3s together hold the workload's bound and what is kept
        /// free, and the pods' tasks fill no more than half of their memory.
        #[test]
        fn the_pods_are_given_the_workload_s_bound_less_k3s_s_own(
            total in prop_oneof![0..=64 * GIB, any::<u64>()],
            kept in 0_u8..=100,
            own in prop_oneof![Just(0), 0..=64 * GIB],
            k3s in prop_oneof![Just(0), 0..=4 * GIB],
        ) {
            let given = pods(total, kept, own, k3s);
            let laid = of(total, kept, own);
            prop_assert!(given.free >= KUBELET_FREE_LEAST);
            prop_assert!(given.reserved <= total);
            prop_assert!(given.memory <= total - given.reserved);
            prop_assert!(given.memory <= (laid.most + given.free).saturating_sub(k3s));
            prop_assert!(given.reserved + given.free >= total - laid.most);
            prop_assert!(given.tasks * TASKS_OF_THE_THROTTLE * PROCESS_COST <= given.memory);
            // k3s's own is the pods' loss alone.
            let none = pods(total, kept, own, 0);
            prop_assert_eq!(none.reserved, given.reserved);
            prop_assert_eq!(none.memory.saturating_sub(k3s), given.memory);
        }
    }

    /// Requirement: decision 0152 §4 -- the floor an eighth of the memory
    /// between its least and its most and never above a quarter, the room a
    /// twentieth or the least room, which is never above a quarter either.
    /// Technique: boundary values -- each clamp at the memory where it
    /// turns, a byte below and a byte above. Oracle: the decision's rule,
    /// worked out by hand at each boundary.
    #[test]
    fn each_clamp_turns_at_the_memory_its_rule_names() {
        // The floor's least is a quarter of the memory below 512 MiB, its
        // least from there to 1 GiB, an eighth from 1 GiB to 8 GiB, and its
        // most above.
        assert_eq!(of(512 * MIB - 4, 0, 0).floor, (512 * MIB - 4) / 4);
        assert_eq!(of(512 * MIB, 0, 0).floor, FLOOR_LEAST);
        assert_eq!(of(GIB - 8, 0, 0).floor, FLOOR_LEAST);
        assert_eq!(of(GIB + 8, 0, 0).floor, (GIB + 8) / 8);
        assert_eq!(of(8 * GIB - 8, 0, 0).floor, (8 * GIB - 8) / 8);
        assert_eq!(of(8 * GIB, 0, 0).floor, FLOOR_MOST);
        assert_eq!(of(8 * GIB + 8, 0, 0).floor, FLOOR_MOST);
        // The room's least is a quarter of the memory below 4 GiB, 1 GiB
        // from there to 20 GiB, and a twentieth above; the workload's swap
        // an eighth beside it, whatever the memory.
        let room = |total: u64| {
            let memory = of(total, 0, 0);
            total - memory.floor - memory.most - memory.swap
        };
        assert_eq!(room(4 * GIB - 4), (4 * GIB - 4) / 4);
        assert_eq!(room(4 * GIB), HEADROOM_LEAST);
        assert_eq!(room(20 * GIB - 20), HEADROOM_LEAST);
        assert_eq!(room(20 * GIB + 20), (20 * GIB + 20) / 20);
        for total in [4 * GIB - 4, 20 * GIB + 20] {
            assert_eq!(of(total, 0, 0).swap, total / 8, "{total}");
        }
    }

    #[test]
    fn the_drop_ins_are_given_their_numbers_and_nothing_else() {
        let memory = of(4 * GIB, 0, 0);
        assert_eq!(
            memory.filled("# The floor.\nMemoryMin=\n"),
            Ok(format!("# The floor.\nMemoryMin={}\n", 512 * MIB))
        );
        assert_eq!(
            memory.filled("MemoryHigh=\nMemoryMax=\nMemorySwapMax=\nCPUWeight=100\n"),
            Ok(format!(
                "MemoryHigh={}\nMemoryMax={}\nMemorySwapMax={}\nCPUWeight=100\n",
                memory.high,
                memory.most,
                512 * MIB
            ))
        );
        // A comment that ends in `=` is a comment.
        assert_eq!(memory.filled("# a=\n"), Ok("# a=\n".to_owned()));
        assert_eq!(
            memory.filled("TasksMax=\n"),
            Ok(format!("TasksMax={}\n", memory.tasks))
        );
        assert_eq!(
            memory.filled("CPUQuota=\n"),
            Err(Unfilled("CPUQuota".to_owned()))
        );
        assert_eq!(
            Unfilled("CPUQuota".to_owned()).to_string(),
            "CPUQuota= says no value, and no number of the memory's is for it"
        );
    }

    /// An image's root of the test's own, empty.
    fn an_image() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-layer-memory-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// Writes each of `drop_ins`, a path under the image's units and its
    /// text, under `root`.
    fn declare(root: &std::path::Path, drop_ins: &[(&str, &str)]) {
        for (path, text) in drop_ins {
            let path = super::under(root, UNITS).join(path);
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
        let image = an_image();
        assert_eq!(kept(image.path()).ok(), Some(0), "no units, nothing kept");
        declare(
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
        declare(
            image.path(),
            &[("user.slice.d/90-later.conf", "[Slice]\nMemoryLow=0\n")],
        );
        assert_eq!(kept(image.path()).ok(), Some(8));
        for (drop_in, said) in [
            (
                ("machine.slice.d/1.conf", "MemoryMin=1G\n"),
                "machine.slice.d/1.conf: MemoryMin=1G, which is no share of the memory",
            ),
            (
                ("machine.slice.d/1.conf", "MemoryMin=95%\n"),
                "the slices beside the base and the workload keep 103% of the memory",
            ),
        ] {
            declare(image.path(), &[drop_in]);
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
        let unreadable = an_image();
        let units = super::under(unreadable.path(), UNITS);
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
        assert_eq!(
            declared("  MemoryLow = 3 0 %  \nMemoryLow\n#MemoryMin=50%\nMemoryMinimum=9%\n"),
            Ok(Declared {
                least: None,
                protected: Some(30)
            })
        );
        assert_eq!(
            declared("MemoryMin=4%\nMemoryLow=half\n"),
            Err(NoShare("MemoryLow=half".to_owned()))
        );
        assert_eq!(
            NoShare("MemoryLow=half".to_owned()).to_string(),
            "MemoryLow=half, which is no share of the memory (`<n>%`)"
        );
    }

    /// Requirement: systemd.unit(5) -- a later drop-in's assignment wins,
    /// one it does not make stays the earlier's; a slice keeps the greater
    /// of its floor and its protection. Technique: decision table over
    /// each said or not. Oracle: systemd.unit(5), decision 0152 §5.
    #[test]
    fn a_later_drop_in_s_word_wins_and_a_slice_keeps_the_greater() {
        let says = |least, protected| Declared { least, protected };
        assert_eq!(says(None, None).kept(), 0);
        assert_eq!(says(Some(8), None).kept(), 8);
        assert_eq!(says(Some(8), Some(30)).kept(), 30);
        assert_eq!(says(Some(40), Some(30)).kept(), 40);
        assert_eq!(
            says(Some(8), Some(30)).then(says(None, Some(0))),
            says(Some(8), Some(0))
        );
        assert_eq!(
            says(None, Some(5)).then(says(Some(9), None)),
            says(Some(9), Some(5))
        );
        assert_eq!(
            says(Some(1), Some(2)).then(Declared::default()),
            says(Some(1), Some(2))
        );
    }

    /// Requirement: decision 0152 as amended 2026-12-26 -- what the
    /// workload's bound leaves room for is what the top-level slices beside
    /// the base and the workload keep. Technique: equivalence partitioning
    /// of unit names -- top-level slices, the base's and the workload's,
    /// slices a step down, the root slice, other kinds of unit. Oracle:
    /// systemd.slice(5), a dash a step down the tree.
    #[test]
    fn what_is_kept_beside_is_a_top_level_slice_other_than_the_base_and_the_workload() {
        for unit in ["user.slice", "system.slice", "machine.slice", "kiosk.slice"] {
            assert!(beside(unit), "{unit}");
        }
        for unit in [
            BASE,
            WORKLOAD,
            "base-agent.slice",
            "user-.slice",
            "user-1000.slice",
            "-.slice",
            "ssh.service",
            "session-.scope",
            "user.slice.d",
        ] {
            assert!(!beside(unit), "{unit}");
        }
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

    /// Requirement: decision 0152 §5 as amended 2026-12-27 -- what the
    /// machine holds of its own is read from the image's own text, the
    /// text [`Own::text`] writes read back as itself; a missing file or a
    /// text that says no number of it is refused, naming the file.
    /// Technique: equivalence partitioning -- read, absent, unreadable
    /// text. Oracle: the round trip through [`Own::text`].
    #[test]
    fn what_the_image_carries_of_the_machine_s_own_is_read_back_as_written() {
        let image = an_image();
        let path = super::under(image.path(), super::OWN_MEMORY_TEXT);
        let refused = super::own(image.path()).expect_err("no file");
        assert_eq!(refused.path, path.display().to_string());
        assert!(
            matches!(refused.source, super::OwnUnread::File(_)),
            "{refused:?}"
        );
        let written = Own {
            held: 679 << 20,
            kept: vec![(64, 1 << 20)],
            above: (2 * GIB, 3 * MIB),
            before: (1 << 20, 32, 64 * MIB),
        };
        std::fs::create_dir_all(path.parent().expect("a directory"))
            .and_then(|()| std::fs::write(&path, format!("# A header.\n{}", written.text())))
            .expect("written");
        assert_eq!(super::own(image.path()).ok(), Some(written));
        std::fs::write(&path, "held\n").expect("written");
        let refused = super::own(image.path()).expect_err("no number");
        assert!(
            matches!(&refused.source, super::OwnUnread::Text(Unowned::Line(line)) if line == "held"),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{}: the line `held` says no number of the machine's own",
                path.display()
            )
        );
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
    }
}
