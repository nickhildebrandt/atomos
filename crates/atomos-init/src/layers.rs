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
//! ([`Memory::filled`]):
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
//!   whole beside it: what the compressed swap holds of it takes as much of
//!   the memory as it held, where the workload chose what does not compress;
//! - **what the image's other slices keep** ([`kept`]): every floor
//!   (`MemoryMin=`) and protection (`MemoryLow=`) the image declares for a
//!   top-level slice beside the base and the workload, as its own drop-ins
//!   say them -- on a machine with a seat session, the services' guarantee
//!   in `system.slice` and the logins' protection in `user.slice`. A
//!   protection the workload's bound does not leave room for is none: a
//!   kiosk of 1.25 GiB whose workload filled its bound lost its browser to
//!   the kernel's killer in 18 boots of 24, and its base stalled for memory
//!   (measurement 0412);
//! - **what the machine holds of its own** while it runs ([`Own`]): the
//!   rest of the machine -- the kernel and what it keeps for itself, systemd
//!   and every unit no part counts -- and every part of the base that peaks
//!   while it runs, as the requirements measured them, which the image
//!   carries ([`OWN_MEMORY_TEXT`]) and this reckons within the machine's
//!   `MemTotal`. Where it is more than the floor, the room and what the
//!   other slices keep together, which protect it, it is what the
//!   workload's bound leaves instead of them: on the flagship router of
//!   1.25 GiB the floor and the room left 463 MB for all of it, which the
//!   machine's own measured 679 MB did not fit in, and a workload that
//!   filled `/tmp` and `/dev/shm` to its bound ran the whole machine out of
//!   memory -- its pages no process's, so the kernel's killer killed the
//!   base's resolver and DHCP server once the workload's processes were
//!   gone (decision 0152 §5, amended 2026-12-27);
//! - **the workload's bound**, `MemoryMax=`: the memory less the greater of
//!   what the floor, the room and the other slices keep together and what
//!   the machine holds of its own, and less the workload's swap whole, where
//!   the kernel kills inside the workload and nowhere else;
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
//! The claims `layers:floor` and `layers:workload_bounded` work the same
//! numbers out on the machine, and a test holds these constants to
//! `atomos_config::layers`'s.

/// The text of the drop-in over the base's slice, under the image's root,
/// as the unit module writes it: its floor left for this to fill in. An
/// image without it has no layers.
pub const BASE_MEMORY_TEXT: &str = "usr/lib/atomos/layers/base-memory.conf";

/// The text of the drop-in over the workload's slice, under the root: its
/// bounds left for this to fill in.
pub const WORKLOAD_MEMORY_TEXT: &str = "usr/lib/atomos/layers/workload-memory.conf";

/// What the image carries of what its own services, its system and its
/// kernel hold of a machine's memory while it runs, under its root: the
/// layers module writes it from the requirements (`atomos_config::layers::Own`),
/// a line of words for each number, and comments.
pub const OWN_MEMORY_TEXT: &str = "usr/lib/atomos/layers/own-memory";

/// Where the base's floor is laid, under the root: a drop-in of this boot
/// alone (`slot::RUNTIME_UNITS`).
pub const BASE_MEMORY: &str = "run/systemd/system/base.slice.d/50-atomos-memory.conf";

/// Where the workload's bounds are laid, under the root.
pub const WORKLOAD_MEMORY: &str = "run/systemd/system/workload.slice.d/50-atomos-memory.conf";

/// The least the floor is, in bytes.
pub const FLOOR_LEAST: u64 = 128 << 20;

/// The most the floor is, in bytes.
pub const FLOOR_MOST: u64 = 1 << 30;

/// The floor is one part of the memory in this many.
pub const FLOOR_PARTS: u64 = 8;

/// The room kept is at least one part of the memory in this many.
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

/// Where the image declares its units and the drop-ins over them, under its
/// root: the slices' floors and protections [`kept`] reads among them.
pub const UNITS: &str = "etc/systemd/system";

/// What a machine's own services, its system and its kernel hold of its
/// memory while it runs, as the image carries it ([`OWN_MEMORY_TEXT`]),
/// and reckoned within a machine's `MemTotal` here: the rule of
/// `atomos_config::layers::Own`, which a test holds this to, number for
/// number and to the byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    /// What they hold whatever the memory, in bytes.
    pub held: u64,
    /// The shares of the installed memory they keep besides: one part in
    /// the first number, and at least the second, in bytes.
    pub kept: Vec<(u64, u64)>,
    /// What they hold besides where the installed memory is more than the
    /// first number: the second, in bytes.
    pub above: (u64, u64),
    /// What the kernel keeps of the installed memory before `MemTotal`: so
    /// many bytes, so many 2048ths of it, and so many bytes more above
    /// [`Own::above`]'s first number.
    pub before: (u64, u64, u64),
}

impl Own {
    /// Read from `text`, as the image carries it: `held <bytes>`, `kept
    /// <parts> <least>` for each share, `above <size> <bytes>` and `before
    /// <bytes> <parts> <bytes>`, each once but `kept`, and lines empty or
    /// begun with `#`.
    ///
    /// # Errors
    ///
    /// [`Unowned`], naming the line that is none of these, or the word
    /// that is missing.
    pub fn read(text: &str) -> Result<Self, Unowned> {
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
        Ok(Self {
            held: held.ok_or(Unowned::Missing("held"))?,
            kept,
            above: above.ok_or(Unowned::Missing("above"))?,
            before: before.ok_or(Unowned::Missing("before"))?,
        })
    }

    /// The installed memory of a machine whose `MemTotal` is `total` bytes:
    /// what the kernel keeps before `MemTotal` added back -- of each whole
    /// 2048 bytes installed it keeps [`Own::before`]'s second number, and of
    /// the rest, less than 2048, nothing. Where several sizes give the
    /// `MemTotal`, the one whose own hold the most within it: above
    /// [`Own::above`]'s size rather than below it, and the least size
    /// otherwise, as of each byte more installed they hold a share alone.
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
        back(bounced)
            .find(|installed| *installed > self.above.0)
            .or_else(|| back(0).next())
            .unwrap_or(total)
    }

    /// What they hold of a machine of `installed` bytes: what they hold
    /// whatever the memory, each share of it, and what they hold above
    /// [`Own::above`]'s size.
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
    /// of the memory installed, less what the kernel keeps of it before
    /// `MemTotal`.
    #[must_use]
    pub fn within(&self, total: u64) -> u64 {
        let installed = self.installed(total);
        self.of_installed(installed)
            .saturating_sub(installed.saturating_sub(total))
    }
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

/// The memory of the layers on one machine, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memory {
    /// What the machine has.
    pub total: u64,
    /// The base's floor.
    pub floor: u64,
    /// What the image's other slices keep ([`kept`]).
    pub kept: u64,
    /// What the machine holds of its own within its memory ([`Own::within`]).
    pub own: u64,
    /// Where the workload is throttled.
    pub high: u64,
    /// Where the workload is stopped.
    pub most: u64,
    /// What the workload may swap.
    pub swap: u64,
    /// The most tasks the workload may hold: as many processes as half of
    /// its throttle holds, each at [`PROCESS_COST`], and one where that is
    /// none, as systemd ignores a `TasksMax=` of 0 and bounds nothing.
    pub tasks: u64,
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

/// The memory of the layers on a machine of `total` bytes, whose image's
/// other slices keep `kept` percent of it ([`kept`]) and which holds `own`
/// bytes of its own within it ([`Own::within`]): the workload's bound what
/// the memory leaves beside the greater of what the floor, the room and the
/// other slices keep together and what the machine holds of its own, and
/// beside the workload's swap -- nothing where they leave nothing, which
/// the build refuses for every size an image starts on
/// (`atomos_config::requirements`).
#[must_use]
pub fn of(total: u64, kept: u8, own: u64) -> Memory {
    let quarter = total / 4;
    let floor = (total / FLOOR_PARTS)
        .clamp(FLOOR_LEAST, FLOOR_MOST)
        .min(quarter);
    let swap = total / SWAP_PARTS;
    let room = (total / HEADROOM_PARTS).max(HEADROOM_LEAST.min(quarter));
    // A hundredth of the memory at a time, so that no product overflows.
    let kept = total / 100 * u64::from(kept) + total % 100 * u64::from(kept) / 100;
    // What the floor, the room and the other slices keep are protections of
    // what the machine holds of its own: the greater of the two is left.
    let reserve = floor.saturating_add(room).saturating_add(kept).max(own);
    let most = total.saturating_sub(reserve).saturating_sub(swap);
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

/// What the image under `root` carries of what the machine holds of its own
/// ([`OWN_MEMORY_TEXT`]), read.
///
/// # Errors
///
/// [`Disowned`], naming the file, where it cannot be read or its text says
/// no number of it ([`Own::read`]).
pub fn own(root: &std::path::Path) -> Result<Own, Disowned> {
    let path = root.join(OWN_MEMORY_TEXT);
    let disowned = |source| Disowned {
        path: path.display().to_string(),
        source,
    };
    let text = std::fs::read_to_string(&path).map_err(|error| disowned(OwnUnread::File(error)))?;
    Own::read(&text).map_err(|error| disowned(OwnUnread::Text(error)))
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
/// carries filled in ([`Memory::filled`]) and written where systemd reads it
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
        let mut filled = Vec::with_capacity(2);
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
            let text = memory.filled(&written).map_err(|source| Unlaid::Unfilled {
                path: named(),
                source,
            })?;
            filled.push((path, text));
        }
        for (path, filled) in filled {
            let path = root.join(path);
            path.parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(&path, filled))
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
                 holds {} of its own, and the workload is throttled at {} and stopped at {} of \
                 {}, and holds at most {} tasks\n",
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
        BASE_MEMORY, BASE_MEMORY_TEXT, FLOOR_LEAST, FLOOR_MOST, HEADROOM_LEAST, Memory,
        OWN_MEMORY_TEXT, Own, UNITS, Unfilled, Unkept, Unowned, Unworked, WORKLOAD_MEMORY,
        WORKLOAD_MEMORY_TEXT, kept, lay, memory, of, told,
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

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// the breakwaits review's figures.
    ///
    /// Moves the machine from 1.25 to 64 GiB, with and without a seat's
    /// share, and to none: a 1.25 GiB seat machine holds 163 tasks, a
    /// 16 GiB one 9,586, and one whose throttle is nothing one.
    #[test]
    fn the_workload_holds_the_processes_half_of_its_throttle_holds() {
        for gibibytes in [5_u64, 8, 12, 16, 24, 32, 64, 256] {
            let total = gibibytes * GIB / 4;
            for kept in [0, 38] {
                let laid = of(total, kept, 0);
                assert_eq!(
                    laid.tasks,
                    laid.high / super::TASKS_OF_THE_THROTTLE / super::PROCESS_COST,
                    "{total}, {kept}%"
                );
                assert!(laid.tasks > 0, "{total}, {kept}%");
                // A bomb that fills it stays below the throttle, with half
                // of it left beside.
                assert!(
                    laid.tasks * super::PROCESS_COST <= laid.high / 2,
                    "{total}, {kept}%"
                );
            }
        }
        assert_eq!(of(5 * GIB / 4, 38, 0).tasks, 163);
        assert_eq!(of(16 * GIB, 38, 0).tasks, 9_586);
        assert_eq!(of(16 * GIB, 0, 0).tasks, 20_971);
        // No floor but the one systemd needs to read a bound at all: a
        // machine whose throttle is nothing holds one task there.
        assert_eq!(of(0, 0, 0).tasks, 1);
        assert_eq!(of(16 * GIB, 100, 0).tasks, 1);
        let filled = of(16 * GIB, 0, 0)
            .filled("[Slice]\nTasksMax=\n")
            .expect("filled");
        assert_eq!(filled, "[Slice]\nTasksMax=20971\n");
    }

    /// Verifies: REQ-BOOT-220. Technique: boundary value, at the flagship's
    /// `MemTotal`. Oracle: the
    /// rule worked out apart, by hand in Python, for 700 MB held and a 39th
    /// of the memory: 1,342,064,763 bytes installed, 627,590,162 of its own
    /// within 1,235,243,008, a bound of 453,247,470 and 682 tasks -- where
    /// the floor with the room alone left 617,621,504.
    #[test]
    fn the_workload_s_bound_leaves_what_the_machine_holds_of_its_own() {
        let own = Own::read(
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
        let flagship = 1_235_243_008;
        assert_eq!(own.installed(flagship), 1_342_064_763);
        assert_eq!(own.within(flagship), 627_590_162);
        let memory = memory("MemTotal:        1206292 kB\n", 0, &own).expect("worked out");
        assert_eq!(memory, of(flagship, 0, 627_590_162));
        assert_eq!(memory.own, 627_590_162);
        assert_eq!(memory.most, 453_247_470);
        assert_eq!(memory.tasks, 682);
        assert_eq!(of(flagship, 0, 0).most, 617_621_504);
        // Where it holds less than the floor and the room, the rule is as
        // it was, and nothing held reads as nothing.
        assert_eq!(
            of(16 * GIB, 0, own.within(16 * GIB)).most,
            of(16 * GIB, 0, 0).most
        );
        assert_eq!(NOTHING.within(flagship), 0);
        assert_eq!(Own::read(NOTHING_TEXT), Ok(NOTHING));
        // Shares summed, a part rounded up and its least kept.
        let shared = Own {
            held: 0,
            kept: vec![(3, 0), (1 << 40, 5)],
            above: (u64::MAX, 7),
            before: (0, 0, 0),
        };
        assert_eq!(shared.of_installed(10), 4 + 5);
        assert_eq!(shared.installed(10), 10);
    }

    /// Verifies: REQ-BOOT-220. Technique: equivalence partitioning of the
    /// text's lines. Oracle: specification, [`Own::read`]'s words.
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
            assert_eq!(Own::read(text), Err(unowned), "{text}");
        }
        let read = Own::read("  held 1  \nkept 2 3\nkept 4 5\nabove 6 7\nbefore 8 2047 9\n")
            .expect("read");
        assert_eq!(read.kept, [(2, 3), (4, 5)]);
        assert_eq!(read.before, (8, 2047, 9));
    }

    #[test]
    fn a_machine_of_one_gibibyte_keeps_its_least_floor_and_a_quarter_as_room() {
        let one = of(GIB, 0, 0);
        assert_eq!(one.floor, FLOOR_LEAST);
        assert_eq!(one.swap, GIB / 8);
        assert_eq!(one.most, GIB - FLOOR_LEAST - GIB / 4 - GIB / 8);
        assert_eq!(one.high, one.most - GIB / 20);
    }

    #[test]
    fn the_floor_is_an_eighth_between_its_least_and_its_most() {
        assert_eq!(of(4 * GIB, 0, 0).floor, 512 * MIB);
        assert_eq!(
            of(4 * GIB, 0, 0).most,
            4 * GIB - 512 * MIB - GIB - 512 * MIB
        );
        assert_eq!(of(16 * GIB, 0, 0).floor, FLOOR_MOST);
        assert_eq!(of(256 * GIB, 0, 0).floor, FLOOR_MOST);
        // The room is a twentieth where that is more than a gibibyte.
        assert_eq!(
            of(256 * GIB, 0, 0).most,
            256 * GIB - GIB - 256 * GIB / 20 - 32 * GIB
        );
    }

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

    #[test]
    fn whatever_the_memory_the_floor_and_the_workload_s_bound_fit_in_it() {
        for total in [
            0,
            1,
            MIB,
            300 * MIB,
            GIB,
            3 * GIB,
            64 * GIB,
            u64::MAX / 2,
            u64::MAX,
        ] {
            for kept in [0, 38, 100] {
                let memory = of(total, kept, 0);
                assert!(memory.floor <= total / 4, "{memory:?}");
                assert!(memory.high <= memory.most, "{memory:?}");
                assert!(memory.kept <= total, "{memory:?}");
                assert!(
                    memory.floor + memory.most + memory.swap <= total,
                    "the base's floor and the workload's most exceed {total}: {memory:?}"
                );
                assert!(
                    memory.most
                        <= total
                            .saturating_sub(memory.floor)
                            .saturating_sub(memory.swap)
                            .saturating_sub(memory.kept),
                    "the workload's most leaves no room for what the other slices keep: \
                     {memory:?}"
                );
                assert!(HEADROOM_LEAST.min(total / 4) <= total - memory.floor - memory.most);
            }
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
        // Memory in binary units, as a module is sold (§5d rule 54).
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
                     machine holds {} of its own, and the workload is throttled at {} and \
                     stopped at {} of {}, and holds at most {} tasks\n",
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
