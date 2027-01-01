// SPDX-License-Identifier: Apache-2.0

//! Pools and the datasets mounted from them.
//!
//! ZFS only ([decision 0054]), and no swap. The root filesystem is the
//! system's read-only image in its slot, with a writable layer in memory over
//! it, and is not described here at all: this block is about the data that
//! has to survive an image being replaced. What a pool holds is
//! a dataset, `datasets` in the configuration, mounted where atomos mounts
//! it (`mountpoint=legacy`).
//!
//! **No device paths and no serial numbers.** A pool says how many disks it
//! needs; which disks those are is decided by the installer against the machine
//! in front of it, and recorded in the settings file on disk. A configuration
//! that named `/dev/sda` would be a configuration for one machine.
//!
//! [decision 0054]: ../../../../../docs/decisions/0054-zfs-the-one-filesystem.md

use std::borrow::Cow;

use atomos_hardware::redundancy::{self, Layout};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};
use role::Role;

pub mod role;
pub mod zfs;

/// A set of disks managed as one ZFS pool.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    /// Pool name. Becomes the ZFS pool's name, which `zpool import` finds it
    /// by, and is how the installer and the settings file refer to it.
    pub name: Spanned<String>,

    /// How many disks this pool needs. The installer refuses an assignment
    /// with fewer.
    pub disks: Spanned<u32>,

    /// How many of its disks the pool may lose and keep its data: atomos's
    /// standard (decision 0100), the decision table's number for its count
    /// of disks and their medium ([`atomos_hardware::redundancy`]; Q-509: a
    /// three-way mirror at three disks, RAIDZ2 from four rotational ones),
    /// and written only below it: a weakening, held until acknowledged
    /// ([`crate::warnings::POOL_REDUNDANCY_LOWERED`]); the standard itself,
    /// or more, is refused (storage design §5.1). Read it through
    /// [`Pool::survives`].
    #[serde(default)]
    pub survives: Option<Spanned<u8>>,

    /// Which of the pool's work its machine's faster disks take
    /// (zfs-tuning §4.2, §10): each written `true`, required -- the
    /// installation refuses a machine without the disks for it -- or
    /// `false`, never; absent, the installation's plan decides by the disks
    /// it finds. Refused until that plan is built (`not_built`).
    #[serde(default)]
    pub accelerate: Option<Spanned<Accelerate>>,

    /// ZFS's own encryption (Q-369): `aes-256-gcm`, with a key of the
    /// pool's own derived from the vault (Q-131), loaded as a credential and
    /// written nowhere. Off unless asked for. Kept with where it was written,
    /// so that a claim about it can point there; read it through
    /// [`Pool::is_encrypted`].
    #[serde(default)]
    pub encrypted: Option<Spanned<bool>>,

    /// The share of the pool kept free of every dataset, its headroom
    /// (Q-509): atomos's standard, a tenth of a pool of rotational disks
    /// and a twentieth of one of flash, read of its members' disks where it
    /// is made ([`atomos_hardware::headroom`]); written only below the most
    /// of those, a weakening held until acknowledged
    /// ([`crate::warnings::POOL_HEADROOM_LOWERED`]); the most itself, or
    /// more, is refused, as a written `survives` is. Read it through
    /// [`Pool::headroom`].
    #[serde(default)]
    pub headroom: Option<Spanned<super::units::Share>>,

    /// Whether the pool's members may be on a disk anybody can take out --
    /// USB, an SD card, Thunderbolt, IEEE 1394 (Q-370). Off unless asked
    /// for: the image carries the answer, signed with it, and the machine
    /// refuses a member found on such a disk of a pool that does not say
    /// so, whatever the list on the ESP says of it. Kept with where it was
    /// written, for the warning it raises; read it through
    /// [`Pool::is_external`].
    #[serde(default)]
    pub external: Option<Spanned<bool>>,

    /// What is mounted from this pool, and where.
    #[serde(default)]
    pub datasets: Vec<Dataset>,

    /// The room the pool's partition offers, on a virtual machine's disk,
    /// which the build makes (Q-070) -- sparse, so that it costs the host
    /// what is written alone: required there, as only the operator knows
    /// what the machine will hold, and refused on any other target, whose
    /// pools are as large as the disks the installer finds.
    #[serde(default)]
    pub capacity: Option<Spanned<super::units::Size>>,

    /// What the pool holds besides its datasets: a set of [`Holds`], each
    /// word at most once (`holds: [builds, tests]`, decision 0282 S1 and
    /// S4: one shape, a list), and one word at least where it is written.
    /// Nothing unless written; read it through [`Pool::held`].
    #[serde(default)]
    pub holds: Option<Spanned<Vec<Spanned<Holds>>>>,

    /// How its file writes `holds`, where it does: read with the file
    /// (`project::image`), so that a line proposed in its place takes the
    /// place of all of it and keeps what stands beside it. Never in the
    /// file.
    #[serde(skip)]
    pub holds_written: Option<HoldsWritten>,
}

/// How a pool's `holds` is written in its file, whatever its shape -- in
/// brackets or a block, over one line or several, on its pool's `- ` line
/// or in braces: the lines it takes, from its key's to its value's last,
/// what stands on them beside it, and the comments among them, which a
/// line written in its place keeps (decision 0282 C1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HoldsWritten {
    /// The line of its key, and the line its value ends on.
    pub lines: (u64, u64),
    /// What the first line holds before the key: the indent, a `- `, a
    /// brace's other entries.
    pub before: String,
    /// What the last line holds after the value, its comment taken off: a
    /// brace's other entries, a `}`.
    pub after: String,
    /// Each comment written on those lines, what follows its `#`.
    pub comments: Vec<String>,
}

/// Each of `pools`' `holds` as `source`, the text they were read from,
/// writes it ([`HoldsWritten`]).
pub(crate) fn lay_out_holds(source: &str, pools: &mut [Pool]) {
    let events = atomos_yaml::events::read(source).unwrap_or_default();
    let lines = atomos_text_location::Lines::of(source);
    for pool in pools {
        pool.holds_written = pool
            .holds
            .as_ref()
            .and_then(|list| holds_written(source, (&lines, &events), list.defined.offset()));
    }
}

/// How `source` writes the list that begins at `offset` and the key before
/// it, by its events.
fn holds_written(
    source: &str,
    (lines, events): (
        &atomos_text_location::Lines<'_>,
        &[(atomos_yaml::events::Event<'_>, atomos_text_location::Span)],
    ),
    offset: usize,
) -> Option<HoldsWritten> {
    use atomos_yaml::events::Event;
    let start = events.iter().position(|(event, span)| {
        matches!(event, Event::SequenceStart(_)) && span.start == offset
    })?;
    // The key: the last scalar before the list, comments passed over.
    let key = events[..start]
        .iter()
        .rev()
        .find(|(event, _)| matches!(event, Event::Scalar { .. }))?
        .1;
    // The value's end: where the end of the list that starts it stands.
    let mut depth = 0_usize;
    let end = events[start..].iter().find_map(|(event, span)| {
        match event {
            Event::SequenceStart(_) | Event::MappingStart(_) => depth += 1,
            Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
            _ => {}
        }
        (depth == 0).then_some(span.end)
    })?;
    let first = source[..key.start].rfind('\n').map_or(0, |at| at + 1);
    let last = end.saturating_sub(1);
    let line_end = source[last..]
        .find('\n')
        .map_or(source.len(), |at| last + at);
    let mut comments: Vec<(usize, &str)> = events
        .iter()
        .filter_map(|(event, span)| match event {
            Event::Comment(text) if (first..line_end).contains(&span.start) => {
                Some((span.start, *text))
            }
            _ => None,
        })
        .collect();
    comments.sort_unstable();
    // What follows the value on its last line, to its comment.
    let cut = comments
        .iter()
        .map(|(at, _)| *at)
        .find(|at| *at >= end)
        .unwrap_or(line_end);
    Some(HoldsWritten {
        lines: (
            lines.location(key.start).line(),
            lines.location(last).line(),
        ),
        before: source[first..key.start].to_owned(),
        after: source
            .get(end..cut)
            .unwrap_or_default()
            .trim_end()
            .to_owned(),
        comments: comments
            .iter()
            .map(|(_, text)| text.trim().to_owned())
            .filter(|text| !text.is_empty())
            .collect(),
    })
}

/// What a pool holds besides its datasets: each a choice of decision 0100,
/// written on the pool where its consequence lands -- the disks that keep
/// it (ms-refinement §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Holds {
    /// The backups of its site's machines: its machine is the site's hub
    /// (Q-454, decision 0058). A choice, written on one pool of a site
    /// (Q-518): the site's `backup.every` and `backup.keep` follow it.
    Backups,
    /// The machine's own state -- its journal, its device vault, what its
    /// services keep -- where it has several pools: a choice, written on
    /// one of them (Q-518). On a machine with one pool, its state is there,
    /// which follows.
    State,
    /// The project's builds: the cache of tens of gibibytes its images are
    /// built from lives here, so its machine builds them (Q-472), each in the
    /// one sealed build environment on the machine's own kernel, never in a
    /// VM (decision 0056 as amended 2026-12-30). A choice, written by hand
    /// as every powerful role is (Q-394): a builder's compromise is an
    /// image's. Refused in an image project, where the administrator's
    /// computer builds, on a class and on a router pair. In a managed
    /// project, once the plane's scheduler is built (roadmap M9.24,
    /// [`crate::project::placement::UNPLACED`]), a pool of a single machine
    /// holds it, or it is a choice not written naming the machine the
    /// placement model recommends (roadmap M9.35).
    Builds,
    /// The project's tests: `atomos test`'s simulation of the whole
    /// infrastructure runs here, and the newest real backups are restored
    /// into it (Q-386) -- production data, which is why it is a choice of
    /// its own beside `builds`, taken knowingly. As `builds`: refused in an
    /// image project, on a class and on a router pair, required in a
    /// managed project once the plane's scheduler is built.
    Tests,
}

impl Holds {
    /// The word a file writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Backups => "backups",
            Self::State => "state",
            Self::Builds => "builds",
            Self::Tests => "tests",
        }
    }
}

impl Shaped for Holds {
    const SHAPE: Shape = {
        let (Some(Self::Backups | Self::State | Self::Builds | Self::Tests) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "backups",
                help: "The backups of its site's machines: its machine is the site's hub (Q-454, \
                    decision 0058). A choice, written on one pool of a site (Q-518): the site's \
                    `backup.every` and `backup.keep` follow it.",
            },
            Word {
                word: "state",
                help: "The machine's own state -- its journal, its device vault, what its \
                    services keep -- where it has several pools: a choice, written on one of them \
                    (Q-518). On a machine with one pool, its state is there, which follows.",
            },
            Word {
                word: "builds",
                help: "The project's builds: the cache its images are built from lives here, so \
                    its machine builds them (Q-472). A choice, written by hand as every powerful \
                    role is (Q-394); refused in an image project, on a class and on a router \
                    pair.",
            },
            Word {
                word: "tests",
                help: "The project's tests: `atomos test`'s simulation of the whole \
                    infrastructure runs here, and the newest real backups are restored into it \
                    (Q-386) -- production data, a choice of its own beside `builds`. Refused in \
                    an image project, on a class and on a router pair.",
            },
        ]))
    };
}

impl Described for Pool {
    const BLOCK: &'static Block = {
        let (
            name,
            disks,
            survives,
            accelerate,
            encrypted,
            headroom,
            external,
            datasets,
            capacity,
            holds,
        ) = match None::<&Self> {
            Some(Self {
                name,
                disks,
                survives,
                accelerate,
                encrypted,
                headroom,
                external,
                datasets,
                capacity,
                holds,
                holds_written: _,
            }) => (
                Some(name),
                Some(disks),
                Some(survives),
                Some(accelerate),
                Some(encrypted),
                Some(headroom),
                Some(external),
                Some(datasets),
                Some(capacity),
                Some(holds),
            ),
            None => (None, None, None, None, None, None, None, None, None, None),
        };
        &Block {
            name: "Pool",
            help: "A set of disks managed as one ZFS pool.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the pool's name, which the installer and the settings name it by",
                    ),
                    "Pool name. Becomes the ZFS pool's name, which `zpool import` finds it by, and \
                        is how the installer and the settings file refer to it.",
                ),
                Field::of(
                    disks,
                    "disks",
                    Kind::Fact,
                    Absence::Refused(
                        "how many disks; a wrong count silently changes what the pool keeps (D4)",
                    ),
                    "How many disks this pool needs. The installer refuses an assignment with \
                        fewer.",
                ),
                Field::of(
                    survives,
                    "survives",
                    Kind::Standard,
                    Absence::Standard(
                        "the decision table's number for its disks and medium (decision 0100)",
                    ),
                    "How many of its disks the pool may lose and keep its data: atomos's \
                        number for its count of disks and their medium -- a three-way mirror at \
                        three disks, RAIDZ2 from four rotational ones -- written only below it, \
                        as a weakening held until acknowledged; that number itself, or more, is \
                        refused.",
                ),
                Field::of(
                    accelerate,
                    "accelerate",
                    Kind::Part,
                    Absence::Nothing("the installation's plan decides by the disks it finds"),
                    "Which of the pool's work its machine's faster disks take: each written \
                        `true`, required -- the installation refuses a machine without the disks \
                        for it -- or `false`, never. Refused until the installation's plan is \
                        built.",
                ),
                Field::of(
                    encrypted,
                    "encrypted",
                    Kind::Standard,
                    Absence::Standard(
                        "false, until the vault opens at boot by a TPM and encryption is the \
                            standard (M8.4)",
                    ),
                    "ZFS's own encryption (Q-369): `aes-256-gcm`, with a key of the pool's own \
                        derived from the vault (Q-131), loaded as a credential and written \
                        nowhere. Off unless asked for. Kept with where it was written, so that a \
                        claim about it can point there; read it through `Pool::is_encrypted`.",
                ),
                Field::of(
                    headroom,
                    "headroom",
                    Kind::Standard,
                    Absence::Standard(
                        "a tenth of a pool of rotational disks, a twentieth of one of flash, read \
                            of its members' disks where it is made (Q-509)",
                    ),
                    "The share of the pool kept free of every dataset, its headroom (Q-509): \
                        atomos's standard, a tenth of a pool of rotational disks and a twentieth \
                        of one of flash, read of its members' disks where it is made; written \
                        only below the most of those, a weakening held until acknowledged \
                        (`pool-headroom-lowered`); the most itself, or more, is refused, as a \
                        written `survives` is. Read it through `Pool::headroom`.",
                ),
                Field::of(
                    external,
                    "external",
                    Kind::Fact,
                    Absence::Filled("false"),
                    "Whether the pool's members may be on a disk anybody can take out -- USB, an \
                        SD card, Thunderbolt, IEEE 1394 (Q-370). Off unless asked for: the image \
                        carries the answer, signed with it, and the machine refuses a member found \
                        on such a disk of a pool that does not say so, whatever the list on the \
                        ESP says of it. Kept with where it was written, for the warning it raises; \
                        read it through `Pool::is_external`.",
                ),
                Field::of(
                    datasets,
                    "datasets",
                    Kind::List,
                    Absence::Nothing("none: no dataset of the operator's own on it"),
                    "What is mounted from this pool, and where.",
                ),
                Field::of(
                    capacity,
                    "capacity",
                    Kind::Fact,
                    Absence::Nothing(
                        "none; on a virtual machine, refused: the room its partition offers, which \
                            only the operator knows the machine will need; written nowhere else",
                    ),
                    "The room the pool's partition offers, on a virtual machine's disk, which the \
                        build makes (Q-070) -- sparse, so that it costs the host what is written \
                        alone: required there, as only the operator knows what the machine will \
                        hold, and refused on any other target, whose pools are as large as the \
                        disks the installer finds.",
                ),
                Field::of(
                    holds,
                    "holds",
                    Kind::Fact,
                    Absence::Nothing(
                        "nothing but its datasets; `atomos validate` refuses it missing, with the \
                            line to copy and the pool recommended, where a machine has several \
                            pools and none holds `state`, and in a managed project where no single \
                            machine's pool holds `builds` and `tests`; `backups` makes its machine \
                            the backup hub of its site, which pulls every single machine there with \
                            a pool (Q-454)",
                    ),
                    "What the pool holds besides its datasets: `backups`, which makes its machine \
                        the backup hub of its site (Q-454, decision 0058). Nothing unless written.",
                ),
            ],
        }
    };
}

impl Pool {
    /// The words its `holds` writes: none where it writes none.
    #[must_use]
    pub fn held(&self) -> &[Spanned<Holds>] {
        self.holds
            .as_ref()
            .map_or(&[], |list| list.value.as_slice())
    }

    /// Where the pool says it holds `what`, if it does.
    #[must_use]
    pub fn holding(&self, what: Holds) -> Option<&Spanned<Holds>> {
        self.held().iter().find(|held| held.value == what)
    }

    /// Whether the pool holds `what`.
    #[must_use]
    pub fn holds(&self, what: Holds) -> bool {
        self.holding(what).is_some()
    }

    /// Whether the pool is encrypted, written or defaulted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
            .as_ref()
            .is_some_and(|encrypted| encrypted.value)
    }

    /// Whether the pool's members may be on a disk anybody can take out,
    /// written or defaulted.
    #[must_use]
    pub fn is_external(&self) -> bool {
        self.external
            .as_ref()
            .is_some_and(|external| external.value)
    }

    /// How many of its disks the pool survives: as written, or the most
    /// the table says of its count of disks over every medium they may be
    /// ([`redundancy::bounds`]) -- what the machine creates it for until
    /// the installation's plan reads the disks' medium (M19.17), which is
    /// never below the standard of any.
    #[must_use]
    pub fn survives(&self) -> u8 {
        self.survives.as_ref().map_or_else(
            || redundancy::bounds(self.disks.value).1,
            |written| written.value,
        )
    }

    /// How the machine lays the pool's members out
    /// ([`redundancy::Layout`]), as `atomos-pools` gives them to `zpool
    /// create`: every member in one top-level device that survives
    /// [`Self::survives`] of them, or each its own where it survives none.
    #[must_use]
    pub fn layout(&self) -> Layout {
        Layout::of(self.disks.value, self.survives())
    }

    /// The share of the pool its headroom keeps, in whole per cent, where
    /// it is written; none for the standard, which the machine reads of
    /// its members' disks ([`atomos_hardware::headroom::share`]).
    #[must_use]
    pub fn headroom(&self) -> Option<u8> {
        self.headroom
            .as_ref()
            .map(|written| written.value.percent())
    }

    /// The most share of the pool its headroom may keep, in whole per cent:
    /// as written, or the most any medium keeps
    /// ([`atomos_hardware::headroom::MOST`]), as `validate`, which knows
    /// no pool's medium, plans its room by it.
    #[must_use]
    pub fn headroom_most(&self) -> u8 {
        self.headroom().unwrap_or(atomos_hardware::headroom::MOST)
    }
}

impl super::Config {
    /// What `pool` is to this machine ([`Role`]): the first role that holds
    /// of it.
    #[must_use]
    pub fn role(&self, pool: &Pool) -> Role {
        Role::of(
            pool.is_external(),
            self.state_holder()
                .is_some_and(|state| state.name.value == pool.name.value),
            pool.holds(Holds::Backups),
        )
    }
}

/// Which of a pool's work its machine's faster disks take (zfs-tuning
/// §4.2): each key `true`, required, or `false`, never; absent, as the
/// installation's plan decides by the disks it finds.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accelerate {
    /// A special vdev, a mirror on flash with one leg more than the pool
    /// survives: its metadata, its small blocks, its databases whole and
    /// the intent log. The plan's own on rotational disks wherever flash is
    /// assigned, and required for dRAID.
    #[serde(default)]
    pub metadata: Option<Spanned<bool>>,
    /// Synchronous writes on flash that keeps what it acknowledged through
    /// a power cut: on the special vdev, else a log of their own. The
    /// plan's own where log-grade flash and sync-heavy data meet.
    #[serde(default)]
    pub sync: Option<Spanned<bool>>,
    /// A cache of what is read, L2ARC: never the plan's own, as it costs
    /// memory and helps only where the ARC's ghost lists show it would hit
    /// -- written `true` alone.
    #[serde(default)]
    pub reads: Option<Spanned<bool>>,
}

impl Described for Accelerate {
    const BLOCK: &'static Block = {
        let (metadata, sync, reads) = match None::<&Self> {
            Some(Self {
                metadata,
                sync,
                reads,
            }) => (Some(metadata), Some(sync), Some(reads)),
            None => (None, None, None),
        };
        &Block {
            name: "Accelerate",
            help: "Which of a pool's work its machine's faster disks take: each key `true`, \
                required, or `false`, never; one not written as the installation's plan decides \
                by the disks it finds.",
            closed: true,
            fields: &[
                Field::of(
                    metadata,
                    "metadata",
                    Kind::Standard,
                    Absence::Standard("the installation's plan's, by the disks it finds"),
                    "A special vdev, a mirror on flash with one leg more than the pool survives: \
                        its metadata, its small blocks, its databases whole and the intent log. \
                        The plan's own on rotational disks wherever flash is assigned, and \
                        required for dRAID.",
                ),
                Field::of(
                    sync,
                    "sync",
                    Kind::Standard,
                    Absence::Standard("the installation's plan's, by the disks it finds"),
                    "Synchronous writes on flash that keeps what it acknowledged through a power \
                        cut: on the special vdev, else a log of their own. The plan's own where \
                        log-grade flash and sync-heavy data meet.",
                ),
                Field::of(
                    reads,
                    "reads",
                    Kind::Fact,
                    Absence::Nothing("none: never the plan's own"),
                    "A cache of what is read, L2ARC: never the plan's own, as it costs memory and \
                        helps only where the ARC's ghost lists show it would hit -- written `true` \
                        alone.",
                ),
            ],
        }
    };
}

/// What a dataset holds, which its properties follow (zfs-tuning §5.2):
/// none written for files of every kind, the general case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Workload {
    /// Large files read and written whole: video, pictures, music.
    Media,
    /// Written once, read rarely.
    Archive,
    /// A database's pages, small and written in place.
    Database,
    /// A virtual machine's data.
    Vm,
    /// Logs, appended to.
    Logs,
}

impl Workload {
    /// The word a file writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Media => "media",
            Self::Archive => "archive",
            Self::Database => "database",
            Self::Vm => "vm",
            Self::Logs => "logs",
        }
    }
}

impl Shaped for Workload {
    const SHAPE: Shape = {
        let (Some(Self::Media | Self::Archive | Self::Database | Self::Vm | Self::Logs) | None) =
            None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "media",
                help: "Large files read and written whole: video, pictures, music.",
            },
            Word {
                word: "archive",
                help: "Written once, read rarely.",
            },
            Word {
                word: "database",
                help: "A database's pages, small and written in place.",
            },
            Word {
                word: "vm",
                help: "A virtual machine's data.",
            },
            Word {
                word: "logs",
                help: "Logs, appended to.",
            },
        ]))
    };
}

/// One dataset of a pool and its mount point: `<pool>/<name>`, mounted at
/// `path`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dataset {
    /// The dataset's name inside the pool.
    pub name: Spanned<String>,

    /// Absolute path it is mounted at: `path`, as a mount's is.
    pub path: Spanned<String>,

    /// What it holds, where that is not files of every kind: a fact of the
    /// data, which atomos cannot know, its properties following it. Refused
    /// until the profiles per workload are built (M19.20, `not_built`).
    #[serde(default)]
    pub holds: Option<Spanned<Workload>>,

    /// ZFS's own properties, for a workload atomos has no word for: an
    /// allow-list ([`zfs`]), set on the machine once the profiles per
    /// workload are built (M19.20) and refused until then (`not_built`).
    #[serde(default)]
    pub zfs: Option<Spanned<zfs::Properties>>,
}

impl Described for Dataset {
    const BLOCK: &'static Block = {
        let (name, path, holds, zfs) = match None::<&Self> {
            Some(Self {
                name,
                path,
                holds,
                zfs,
            }) => (Some(name), Some(path), Some(holds), Some(zfs)),
            None => (None, None, None, None),
        };
        &Block {
            name: "Dataset",
            help: "One dataset of a pool and its mount point: `<pool>/<name>`, mounted at `path`.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the dataset's name, `<pool>/<name>`"),
                    "The dataset's name inside the pool.",
                ),
                Field::of(
                    path,
                    "path",
                    Kind::Fact,
                    Absence::Refused("where it is mounted; nothing else says it"),
                    "Absolute path it is mounted at: `path`, as a mount's is.",
                ),
                Field::of(
                    holds,
                    "holds",
                    Kind::Fact,
                    Absence::Nothing("files of every kind, the general case"),
                    "What it holds, where that is not files of every kind -- which only its \
                        operator knows of the data, and its properties follow. Refused until the \
                        profiles per workload are built.",
                ),
                Field::of(
                    zfs,
                    "zfs",
                    Kind::Part,
                    Absence::Standard("ZFS's own, as its workload's profile sets it"),
                    "ZFS's own properties, for a workload atomos has no word for: an \
                        allow-list, set on the machine once the profiles per workload are built, \
                        and refused until then.",
                ),
            ],
        }
    };
}

/// The field that says where a dataset is mounted.
pub const DATASET_PATH: &str = "pools.datasets.path";

/// The cipher every encrypted dataset is written with (Q-369): AES-256 in
/// Galois/Counter Mode, which authenticates what it decrypts.
pub const ENCRYPTION: &str = "aes-256-gcm";

/// ZFS's event daemon's unit, as OpenZFS names it: what says in the journal
/// what the pools go through.
pub const ZED: &str = "zfs-zed.service";

/// The runtime directory systemd makes for [`ZED`] under `/run`, and the
/// run-state directory OpenZFS is built with (`--runstatedir`): `zed`
/// keeps its process ID (`zed.pid`) and its state (`zed.state`) there, the
/// rest of `/run` being read-only around it, so that its unit starts it by
/// OpenZFS's own command.
pub const ZED_RUNTIME: &str = "zfs-zed";

/// The unit that writes the ARC's most at every start, once ZFS is loaded
/// and before any pool is created or imported (decision 0054): one name for
/// the storage module that writes it and the exposure ceiling that holds it.
pub const ARC_UNIT: &str = "atomos-zfs-arc.service";

/// The unit that writes the machine's host ID to `/etc/hostid` at every
/// start, of its machine ID, before any pool is created or imported
/// (decision 0054): one name for the storage module that writes it and the
/// claims that hold its profile enforced.
pub const HOSTID_UNIT: &str = "atomos-zfs-hostid.service";

/// The unit that creates the pool `pool` at the machine's first start
/// (Q-370): on the partitions the build or the installer marked as its
/// members, once `atomos-init` found every one there and empty; and at every
/// later start, nothing -- the pool is there.
#[must_use]
pub fn create_unit(pool: &str) -> String {
    format!("atomos-pool-create-{pool}.service")
}

/// Where an image with a pool carries `atomos-pools` (Q-370): what the
/// creating unit asks whether every member of a pool is there and empty,
/// and how the pool is laid out on them, and gives the GUID of the pool it
/// created to keep; and what the import asks for that GUID.
pub const CHECKER: &str = atomos_programs::POOLS.path;

/// Where `atomos-pools` keeps the GUID of each pool the machine created
/// (Q-370), a line each, `<pool> <guid>`: on the ESP, where `atomos-init`
/// mounts it for the running machine. Its directory is what the creating
/// unit may write; the pool's import and its claim hold the pool to it.
pub const RECORD: &str = "/efi/EFI/ATOMOS/pools.id";

/// How long a pool's partition's name may make the pool's: a GPT entry holds
/// 36 characters, and a member's name is the pool's, a colon and its number
/// (Q-370).
pub const LONGEST_POOL_NAME: usize = 32;

/// The name of the partition that is the `number`th member of the pool
/// `pool`, counted from one (Q-370): the pool's name, a colon, the number --
/// as the build and the installer name it (`atomos_image::disk::member`)
/// and the machine finds it (`atomos_pools_model::member`), held to this by a
/// test of the engine's, which reaches all three; and as a
/// claim finds it on the running machine, which numbers partitions by
/// their place in a table the slots make longer.
#[must_use]
pub fn member(pool: &str, number: u32) -> String {
    format!("{pool}:{number}")
}

/// What every pool is created with, of the pool's own properties (decision
/// 0054): no cache file, which a root in memory would not keep, and the
/// features of OpenZFS 2.4 alone,
/// the series the image carries: `zpool create` otherwise enables every
/// feature of the release that runs it, and the image before a change of
/// series could no longer import a pool the newer one made, where 0054
/// keeps falling back possible. OpenZFS's own feature set by that name,
/// shipped in `/usr/share/zfs/compatibility.d` (`storage:compatibility`);
/// raised only by the migration of a change of series (decision 0054,
/// roadmap M19.24). Its block shift is not among them: the creating act
/// takes its members' disks' (`atomos_pools_model::ashift`, decision 0054
/// as amended 2026-12-24).
pub const POOL_PROPERTIES: &[(&str, &str)] =
    &[("cachefile", "none"), ("compatibility", COMPATIBILITY)];

/// The feature set every pool is created with ([`POOL_PROPERTIES`]'
/// `compatibility`): OpenZFS's own file of that name in
/// `/usr/share/zfs/compatibility.d`, which the claim
/// `storage:compatibility` finds, so that both move together at a change of
/// series.
pub const COMPATIBILITY: &str = "openzfs-2.4";

/// What every pool's root dataset is given, and every dataset of it
/// inherits (decision 0054): LZ4, which costs less than it saves on
/// anything that compresses at all; no access times, which would turn every
/// read into a write; extended attributes and POSIX ACLs kept beside the
/// file, as Linux reads them; no set-user-ID or set-group-ID bit and no
/// device node that takes effect, however a dataset is mounted -- atomos's
/// own mounts say `nosuid,nodev` (atomos-modules' `systemd::mounts`), and a
/// person's `zfs mount`, a check's `mount -t zfs` and a copy restored
/// inherit these instead (zfsprops(7): what a mount's options do not say,
/// the dataset's property does) --; and mounted by atomos's units alone
/// (`mountpoint=legacy`), the root itself never. Programs run from a
/// dataset as they do now: `exec` stays on.
pub const ROOT_PROPERTIES: &[(&str, &str)] = &[
    ("compression", "lz4"),
    ("atime", "off"),
    ("xattr", "sa"),
    ("acltype", "posixacl"),
    ("setuid", "off"),
    ("devices", "off"),
    ("mountpoint", "legacy"),
    ("canmount", "off"),
];

/// The unit that imports the pool `pool` (decision 0054): of its own, with a
/// time limit, never forced.
#[must_use]
pub fn import_unit(pool: &str) -> String {
    format!("atomos-pool-import-{pool}.service")
}

/// The unit that loads the key of the encrypted pool `pool` (Q-369), given
/// to it as a credential by the keyring.
#[must_use]
pub fn key_unit(pool: &str) -> String {
    format!("atomos-pool-key-{pool}.service")
}

/// The unit without root that says each dataset the pool `pool` lost
/// (roadmap M19.68): `atomos-pools lost`.
#[must_use]
pub fn lost_unit(pool: &str) -> String {
    format!("atomos-pool-lost-{pool}.service")
}

/// The unit that reserves room on the state pool `pool` for the datasets
/// the machine cannot do without -- the journal's and the device vault's
/// -- so that nothing else filling the pool takes it (Q-287).
#[must_use]
pub fn reserve_unit(pool: &str) -> String {
    format!("atomos-pool-reserve-{pool}.service")
}

/// The room the device vault's dataset keeps, in bytes: the device vault
/// is a file of a few kilobytes, rewritten whole beside itself by its one
/// writer, the keyring -- the room of one writer at a time
/// ([`crate::state::room`]), as every place's.
pub const KEYRING_RESERVATION: u64 = crate::state::room(1);

/// What a pool's metadata takes before anything is written to it, in bytes,
/// beyond what [`reservable`] models exactly: the meta-object set with its
/// three copies, the root dataset, the datasets atomos makes and the space
/// maps of every metaslab -- a few mebibytes on a new pool, kept eight times
/// over.
pub const POOL_METADATA: u64 = 32 << 20;

/// The OpenZFS release whose arithmetic [`pool_size`] and [`reservable`]
/// reproduce: the one atomos builds. A different release is a model to
/// derive again -- 2.4.5 itself halved a small device's metaslabs against
/// 2.4.4 -- which a test holds the module that builds OpenZFS to.
pub const MODELLED_OPENZFS: &str = "2.4.5";

/// The parts of OpenZFS's own arithmetic that decide the room of a new
/// pool, as [`MODELLED_OPENZFS`] has them (`include/sys/vdev_impl.h`,
/// `module/zfs/vdev.c`, `module/zfs/spa_misc.c`, `module/zfs/spa.c`):
/// `spa_max_slop` since a 2.0 release, the embedded log since 2.1, a
/// small device's metaslab halved since 2.4.5.
mod openzfs {
    /// A label: `sizeof (vdev_label_t)`, to which a device's size is cut.
    pub(super) const LABEL: u64 = 256 << 10;
    /// What precedes the allocatable space: two labels and the boot region,
    /// `VDEV_LABEL_START_SIZE`.
    pub(super) const BEFORE: u64 = 2 * LABEL + (7 << 19);
    /// What follows it: two labels, `VDEV_LABEL_END_SIZE`.
    pub(super) const AFTER: u64 = 2 * LABEL;
    /// `zfs_vdev_default_ms_shift`: metaslabs of 512 MiB on a mid-sized device.
    pub(super) const DEFAULT_SHIFT: u32 = 29;
    /// `zfs_vdev_min_ms_count`: at least sixteen metaslabs.
    pub(super) const LEAST_COUNT: u64 = 16;
    /// `zfs_vdev_default_ms_count`: at most two hundred at the default size.
    pub(super) const DEFAULT_COUNT: u64 = 200;
    /// `SPA_MAXBLOCKSHIFT`: no metaslab smaller than a block of 16 MiB.
    pub(super) const LEAST_SHIFT: u32 = 24;
    /// `zfs_vdev_max_ms_shift`: no metaslab larger than 16 GiB...
    pub(super) const MOST_SHIFT: u32 = 34;
    /// ...unless there would be more than `zfs_vdev_ms_count_limit`.
    pub(super) const COUNT_LIMIT: u64 = 128 << 10;
    /// `zfs_embedded_slog_min_ms`: a device of more metaslabs than this --
    /// `vdev_metaslab_init` asks for more, not as many -- gives one to the
    /// embedded log class, out of the pool's normal space.
    pub(super) const EMBEDDED_LOG_PAST: u64 = 64;
    /// `spa_slop_shift`: the pool keeps back a thirty-second of itself...
    pub(super) const SLOP_SHIFT: u32 = 5;
    /// ...at least `spa_min_slop`, 128 MiB, but no more than half of it...
    pub(super) const SLOP_LEAST: u64 = 128 << 20;
    /// ...and at most `spa_max_slop`, 128 GiB.
    pub(super) const SLOP_MOST: u64 = 128 << 30;
}

/// What one top-level device on a partition of `partition` bytes gives a
/// new pool, as OpenZFS makes it: its normal class's space, and the space
/// of the metaslab it gives the embedded log class, if any. The partition
/// is cut to a whole label, its labels and boot region taken off
/// (`vdev_open`), and what is left divided into metaslabs as
/// `vdev_metaslab_set_size` sizes them -- its `highbit64` is the width of
/// a number in bits: only whole metaslabs are space. A mirror's device is
/// its smallest member's.
fn device_space(partition: u64) -> (u64, u64) {
    use openzfs::{
        AFTER, BEFORE, COUNT_LIMIT, DEFAULT_COUNT, DEFAULT_SHIFT, EMBEDDED_LOG_PAST, LABEL,
        LEAST_COUNT, LEAST_SHIFT, MOST_SHIFT,
    };
    let allocatable = (partition / LABEL * LABEL).saturating_sub(BEFORE + AFTER);
    let count = allocatable >> DEFAULT_SHIFT;
    let mut shift = if count < LEAST_COUNT {
        // One less, so that there are at least sixteen (2.4.5).
        (allocatable / LEAST_COUNT).bit_width().saturating_sub(1)
    } else if count > DEFAULT_COUNT {
        (allocatable / DEFAULT_COUNT).bit_width()
    } else {
        DEFAULT_SHIFT
    };
    if shift < LEAST_SHIFT {
        shift = LEAST_SHIFT;
    } else if shift > MOST_SHIFT {
        shift = MOST_SHIFT;
        if allocatable >> shift > COUNT_LIMIT {
            shift = (allocatable / COUNT_LIMIT).bit_width();
        }
    }
    let metaslabs = allocatable >> shift;
    let embedded = if metaslabs > EMBEDDED_LOG_PAST {
        1 << shift
    } else {
        0
    };
    ((metaslabs << shift) - embedded, embedded)
}

/// What a new pool of `devices` top-level devices, each on a partition of
/// `partition` bytes, is: its normal class's space and its embedded log
/// class's, every device's together.
fn pool_space(partition: u64, devices: u64) -> (u64, u64) {
    let (normal, embedded) = device_space(partition);
    (
        normal.saturating_mul(devices),
        embedded.saturating_mul(devices),
    )
}

/// What `zpool get size` says of a new pool of `devices` members' room
/// ([`Layout::sized_members`]), each on a partition of `partition` bytes:
/// the space of its metaslabs, the embedded log's with the rest's
/// (`spa_prop_get_config`), before OpenZFS keeps any back.
#[must_use]
pub fn pool_size(partition: u64, devices: u64) -> u64 {
    let (normal, embedded) = pool_space(partition, devices);
    normal.saturating_add(embedded)
}

/// The room the datasets of a new pool of `devices` top-level devices,
/// each on a partition of `partition` bytes, have between them, as its
/// root dataset says it, `used` and `available` together: its normal
/// class's space -- the embedded log's is no dataset's -- less what OpenZFS
/// keeps back of every pool, its slop (`spa_get_slop_space`). What a
/// headroom is a share of ([`atomos_hardware::headroom::bytes`]).
#[must_use]
pub fn pool_room(partition: u64, devices: u64) -> u64 {
    use openzfs::{SLOP_LEAST, SLOP_MOST, SLOP_SHIFT};
    let (space, embedded) = pool_space(partition, devices);
    let mut slop = (space >> SLOP_SHIFT).min(SLOP_MOST);
    slop -= embedded.min(slop >> 1);
    let slop = slop.max((space >> 1).min(SLOP_LEAST));
    space.saturating_sub(slop)
}

/// The bytes the datasets of a new pool of `devices` top-level devices,
/// each on a partition of `partition` bytes, can reserve between them: its
/// room ([`pool_room`]), which no reservation takes the slop of, less
/// [`POOL_METADATA`]. A `zfs set reservation` past it is refused.
#[must_use]
pub fn reservable(partition: u64, devices: u64) -> u64 {
    pool_room(partition, devices).saturating_sub(POOL_METADATA)
}

/// The least whole number of mebibytes a partition is, from
/// [`super::vm::MINIMUM_POOL`] up, on which a pool of `devices` top-level
/// devices, each on such a partition, holds what `reserved` says its
/// datasets reserve there. Where none does, the most whole mebibytes a
/// `u64` says, which no disk is.
fn least_holding(devices: u64, reserved: impl Fn(u64) -> u64) -> u64 {
    const MEBIBYTE: u64 = 1 << 20;
    const MOST: u64 = u64::MAX / MEBIBYTE;
    let holds = |mebibytes: u64| {
        let partition = mebibytes * MEBIBYTE;
        reservable(partition, devices) >= reserved(partition)
    };
    let mut low = super::vm::MINIMUM_POOL / MEBIBYTE;
    if holds(low) {
        return low * MEBIBYTE;
    }
    // Doubled until it holds, then halved back to the least that does:
    // what a pool holds grows with its partitions.
    let mut high = low * 2;
    while !holds(high) {
        if high == MOST {
            return MOST * MEBIBYTE;
        }
        low = high;
        high = high.saturating_mul(2).min(MOST);
    }
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if holds(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high * MEBIBYTE
}

/// ZFS's one device, through which every act on a pool is asked of the
/// kernel: an `ioctl(2)` on a descriptor of it, which the kernel judges by
/// the caller's capabilities and by the delegations stored on the dataset.
pub const ZFS_DEVICE: &str = "/dev/zfs";

/// atomos's own rule of `udev` that makes [`ZFS_DEVICE`] root's alone,
/// `0600 root:root` (attack-r35-1, roadmap M19.76), laid by the storage
/// module: read after OpenZFS's own `90-zfs.rules`, which opens it to
/// everybody (`MODE="0666"`), and final (`:=`), so that no rule read later
/// opens it again. A static node, as OpenZFS's line says it is
/// (`static_node=zfs`): `systemd-udevd` gives the node the owner and mode
/// of every such line in their order each time it starts, before any event
/// of the device's -- ours last -- so a restart of udev leaves it root's
/// alone too, where OpenZFS's line alone would open it again until the
/// device's next event.
pub const ZFS_DEVICE_RULE: &str = "/etc/udev/rules.d/91-atomos-zfs.rules";

/// [`ZFS_DEVICE_RULE`]'s text.
pub const ZFS_DEVICE_RULE_TEXT: &str = "\
# ZFS's device, root's alone (attack-r35-1): no account but root opens it,
# so no delegation stored on a dataset -- which lies outside its encryption
# and is set without its key -- is any other account's to use.
KERNEL==\"zfs\", SUBSYSTEM==\"misc\", MODE:=\"0600\", OWNER:=\"root\", GROUP:=\"root\", \
OPTIONS+=\"static_node=zfs\"
";

/// Who may open [`ZFS_DEVICE`] on a machine with a pool ([`super::Config::zfs_device`]).
///
/// The kernel judges an act a process asks through the device by its
/// capabilities, and an act ZFS delegates -- `snapshot`, `send`,
/// `rollback`, `destroy` ... -- by the grants stored on the dataset, which
/// lie outside its encryption: whoever holds the disk sets one without any
/// key (attack-r35-1, proven on OpenZFS 2.4.5). A process that cannot open
/// the device asks nothing at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZfsDevice {
    /// Root's alone, `0600 root:root`, by [`ZFS_DEVICE_RULE`]: every unit
    /// of atomos's that acts on a pool runs as root
    /// (the unit module's `Root::Storage` and `Root::PoolUpkeep`), and a
    /// delegation stored on a dataset is nobody's to use.
    RootsAlone,
    /// Open to every account, as OpenZFS's own rule leaves it (`0666`): the
    /// machine's backup's accounts act on its pools as themselves, through
    /// the delegations its backup grants them, which they can use through
    /// the device alone (roadmap M10.24) -- and so can every other account
    /// a delegation planted on a dataset names. Until those accounts act
    /// through a service of root's that grants each act by a declared right
    /// (00-backupzfsright), which takes this case away; said meanwhile by
    /// `zfs-device-open` and by the claim `storage:zfs_device`, not built.
    OpenForTheBackup,
}

impl super::Config {
    /// Who may open [`ZFS_DEVICE`] here: root alone, but where the
    /// machine's backup's accounts open it as themselves -- a machine its
    /// hub pulls, and a hub ([`super::Config::backup_carried`]). None
    /// without a pool, where no image carries ZFS.
    #[must_use]
    pub fn zfs_device(&self) -> Option<ZfsDevice> {
        self.pools.first()?;
        Some(if self.backup_carried().is_some() {
            ZfsDevice::OpenForTheBackup
        } else {
            ZfsDevice::RootsAlone
        })
    }
}

/// The unit that loads the early key (Q-399) into the datasets an encrypted
/// state pool holds for what starts before the vault opens -- the device
/// vault's and the journal's -- given to it as a credential by the early
/// unit, [`super::vault::EARLY_UNIT`].
pub const EARLY_KEY_UNIT: &str = "atomos-early-key.service";

/// The dataset `name` of the pool `pool`, as ZFS names it.
#[must_use]
pub fn dataset(pool: &str, name: &str) -> String {
    format!("{pool}/{name}")
}

/// A dataset of a pool's that atomos mounts at boot: one the configuration
/// declares, one of atomos's own (the journal's, the device vault's and
/// the services' places), or a service's of the project's.
#[derive(Debug)]
pub struct MountedDataset<'a> {
    /// The pool it is in.
    pub pool: &'a Pool,
    /// Its name inside the pool.
    pub name: &'a str,
    /// Where it is mounted.
    pub path: Cow<'a, str>,
    /// Whether nothing on it is run: what atomos keeps there is read, never
    /// executed.
    pub noexec: bool,
    /// The key ZFS encrypts it with, where its pool is encrypted: the
    /// pool's own for every dataset but the journal's, which has the
    /// machine's early key (Q-399).
    pub encrypted: Option<Key>,
    /// Who its root directory belongs to on the running machine, and its
    /// mode.
    pub owner: Owner<'a>,
    /// Why it is mounted, in one line.
    pub because: String,
    /// Whether it holds people's files -- a dataset the configuration
    /// declares -- and not programs' data, whose names may be any bytes:
    /// what it is made with follows (the owner's D-20261224-0145, -0146;
    /// `atomos_pools_model::datasets::made_with`).
    pub people_s: bool,
}

/// Who the root directory of a dataset atomos makes belongs to on the
/// running machine, and its mode: [`MADE`], as ZFS makes it for the unit
/// that makes it -- root, never a user of the moment -- unless the module
/// whose dataset it is gives it to another, as the journal's is, or the
/// dataset is a person's home, which is the person's ([`Owner::person`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner<'a> {
    /// The user, by name.
    pub user: &'a str,
    /// The group, by name.
    pub group: &'a str,
    /// The permission bits, the setgid bit among them.
    pub mode: u32,
}

impl<'a> Owner<'a> {
    /// A person's home's: the person's, in the group of their own every
    /// account has, of the mode every home has ([`super::HOME_MODE`]) --
    /// as the start's rules make it, which a dataset of an encrypted pool,
    /// mounted after them, does not get: it stays root's until roadmap
    /// M6.39's open item (`unbuilt-encrypted-home`).
    #[must_use]
    pub const fn person(name: &'a str) -> Self {
        Self {
            user: name,
            group: name,
            mode: super::HOME_MODE,
        }
    }
}

/// A dataset atomos makes, as [`super::Config::made`] gives it.
#[derive(Debug, Clone)]
pub struct Made<'a> {
    /// The pool it is on.
    pub pool: &'a Pool,
    /// Its name, as ZFS names it: `<pool>/<name>`.
    pub name: String,
    /// Where it is mounted.
    pub path: Cow<'a, str>,
    /// Who its root directory belongs to, and its mode.
    pub owner: Owner<'a>,
}

/// What a dataset's root directory is as ZFS makes it for the units that
/// make every dataset, which run as root: root's and root's group's, `0755`.
pub const MADE: Owner<'static> = Owner {
    user: "root",
    group: "root",
    mode: 0o755,
};

/// The rules of each person's home a pool's dataset holds
/// ([`super::Config::held_homes`]), as `tmpfiles.d(5)` reads a `d`, applied
/// at every start once the local filesystems are mounted. A home below a
/// dataset's top, as a dataset at `/home` holds every home
/// ([`super::Config::homes_below`]): made where it is not there yet, its
/// mode, user and group marked `:` -- the person's and closed, as the image
/// makes a home -- and left as it is found where it is (D-20261223-0423-2).
/// A dataset's top that is the home, root's as ZFS makes it ([`MADE`];
/// [`super::Config::dataset_homes`]): given to its person at every start,
/// until roadmap M6.39's dataset homes are made the measured way.
pub const HOMES_MADE: &str = "/etc/tmpfiles.d/atomos-homes.conf";

/// What the root directory of a dataset only root's programs keep is --
/// k3s's, of a member of a site's cluster (decision 0148): root's, and
/// nobody else's to enter.
pub const ROOT_ALONE: Owner<'static> = Owner {
    user: "root",
    group: "root",
    mode: 0o700,
};

/// The key a dataset of an encrypted pool is encrypted with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// The pool's own, derived from the vault (Q-131, Q-369): given by the
    /// keyring once the vault is open.
    Pool,
    /// The machine's early key (Q-399): for the datasets of the state pool
    /// that are needed before the vault is open -- the device vault's,
    /// which the keyring opens the vault beside, and the journal's, which
    /// journald writes to before the keyring starts. Derived at every start
    /// from the unlock key that opens the vault, by HKDF, and kept nowhere.
    Early,
}

impl Key {
    /// The word for it, as a step's input carries it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Pool => "pool",
            Self::Early => "early",
        }
    }
}

impl MountedDataset<'_> {
    /// Its name as ZFS says it: `<pool>/<name>`.
    #[must_use]
    pub fn zfs_name(&self) -> String {
        dataset(&self.pool.name.value, self.name)
    }
}

/// A dataset, and the path it is mounted at: where its own `path` says.
#[derive(Debug)]
pub struct Mounted<'a> {
    /// The pool it is in.
    pub pool: &'a Pool,
    /// The dataset.
    pub dataset: &'a Dataset,
    /// Where it is mounted.
    pub path: String,
    /// Where the configuration says so, in [`DATASET_PATH`].
    pub said: crate::error::Location,
}

impl super::Config {
    /// Every dataset the configuration declares, with where it is mounted.
    #[must_use]
    pub fn mounted(&self) -> Vec<Mounted<'_>> {
        self.pools
            .iter()
            .flat_map(|pool| {
                pool.datasets.iter().map(move |dataset| Mounted {
                    pool,
                    dataset,
                    path: dataset.path.value.clone(),
                    said: at(&dataset.path),
                })
            })
            .collect()
    }
}

impl super::Config {
    /// Every dataset atomos mounts at boot, pool by pool: each one the
    /// configuration declares, at its `path`; and on the state pool, each
    /// place atomos keeps the machine's state at ([`Self::kept`]): the
    /// journal's (Q-136), a cluster member's k3s's, each place the machine's
    /// services keep state in (decision 0094) and each service of the
    /// project's, none of which anything runs from but k3s's. Each encrypted
    /// where its pool is, with the pool's key -- but the journal's, k3s's
    /// and the places', with the early key
    /// ([`Key::Early`]): journald moves the journal onto it while the
    /// machine starts, before the keyring that gives the pool its key can,
    /// and Kea and the threat feeds' fetcher, which the vault's secrets do
    /// not concern, keep state on the other without waiting for it.
    /// Not the device vault's, which the keyring's unit mounts (Q-128), and
    /// which has the early key too ([`Self::early_datasets`]). A declared
    /// dataset at a person's home is the person's, `0700`
    /// ([`Owner::person`]): the home the image makes is hidden under it --
    /// save on an encrypted pool, whose dataset is mounted after the
    /// start's rules give it to the person, and stays root's until roadmap
    /// M6.39's open item ([`Self::encrypted_home`]).
    #[must_use]
    pub fn datasets(&self) -> Vec<MountedDataset<'_>> {
        self.datasets_by_kind()
            .into_iter()
            .map(|(_, one)| one)
            .collect()
    }

    /// Each of [`Self::datasets`], in its order, with the place of
    /// [`Self::kept`] it holds: none for a dataset the configuration
    /// declares.
    fn datasets_by_kind(&self) -> Vec<(Option<Kept<'_>>, MountedDataset<'_>)> {
        let mut out: Vec<(Option<Kept<'_>>, MountedDataset<'_>)> = self
            .pools
            .iter()
            .flat_map(|pool| {
                pool.datasets.iter().map(move |dataset| {
                    let one = MountedDataset {
                        pool,
                        name: &dataset.name.value,
                        path: Cow::Borrowed(dataset.path.value.as_str()),
                        noexec: false,
                        encrypted: pool.is_encrypted().then_some(Key::Pool),
                        owner: self
                            .person_at(&dataset.path.value)
                            .map_or(MADE, |person| Owner::person(&person.name.value)),
                        because: format!(
                            "The dataset {} of the pool {}",
                            dataset.name.value, pool.name.value
                        ),
                        people_s: true,
                    };
                    (None, one)
                })
            })
            .collect();
        // The places atomos keeps the machine's state at, each a dataset of
        // the pool that holds it.
        if let Some(pool) = self.state_holder() {
            out.extend(
                self.kept()
                    .into_iter()
                    .map(|kept| (Some(kept), kept.on(pool))),
            );
        }
        out
    }

    /// Every place atomos keeps this machine's state at, in the order
    /// [`Self::datasets`] mounts them where the machine has a pool -- each
    /// a dataset of the pool that holds the state ([`Self::state_holder`])
    /// -- and whatever holds it: the journal's (Q-136), a cluster member's
    /// k3s's (decision 0148), each place the machine's services keep state
    /// in (decision 0094), and each service of the project's (M3.22). The
    /// one list both the datasets and the check of a service's state
    /// directory ([`Self::state_directories_beside`]) are read from.
    #[must_use]
    pub fn kept(&self) -> Vec<Kept<'_>> {
        let mut out = vec![Kept::Journal];
        if let Some(cluster) = &self.cluster {
            out.push(Kept::Cluster(&cluster.name));
        }
        out.extend(self.state_places().into_iter().map(Kept::Place));
        out.extend(
            self.services
                .iter()
                .map(|service| Kept::Service(&service.name.value)),
        );
        out
    }

    /// Every directory this machine keeps state in but the project's
    /// service `service`'s own: the image's own places and atomos's on every
    /// machine, which no mount may hide either; each place of [`Self::kept`] -- the datasets
    /// [`Self::datasets`] mounts -- a second service's among them, and a
    /// cluster member's k3s's; what k3s keeps beside it
    /// ([`crate::project::K3S_BESIDE`]); and every other state directory a
    /// unit of an image names ([`crate::state::REBUILT`],
    /// [`crate::state::OWN_DATASETS`], [`crate::state::GAPS`]).
    #[must_use]
    pub fn state_directories_beside(&self, service: &str) -> Vec<String> {
        let unit = |unkept: &crate::state::Unkept| format!("/var/lib/{}", unkept.directory);
        system_paths()
            .chain(self.cluster.iter().flat_map(|_| crate::project::K3S_BESIDE))
            .map(str::to_owned)
            .chain(
                self.kept()
                    .into_iter()
                    .filter(|kept| !matches!(kept, Kept::Service(name) if *name == service))
                    .map(|kept| kept.path().into_owned()),
            )
            .chain(crate::state::REBUILT.iter().map(unit))
            .chain(crate::state::OWN_DATASETS.iter().map(unit))
            .chain(crate::state::GAPS.iter().map(unit))
            .collect()
    }
}

/// A place atomos keeps a machine's state at ([`super::Config::kept`]): a
/// dataset of the pool that holds the machine's state where it has one
/// ([`Kept::on`]), memory where it has none (decision 0094).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept<'a> {
    /// The journal's (Q-136).
    Journal,
    /// A cluster member's k3s's (decision 0148), of the cluster named.
    Cluster(&'a str),
    /// A place the machine's services keep state in (decision 0094).
    Place(&'static crate::state::Place),
    /// What a service of the project's keeps, by its name (M3.22).
    Service(&'a str),
}

impl<'a> Kept<'a> {
    /// Where it is, and its dataset is mounted.
    #[must_use]
    pub fn path(self) -> Cow<'a, str> {
        match self {
            Self::Journal => Cow::Borrowed(super::journal::DIRECTORY),
            Self::Cluster(_) => Cow::Borrowed(crate::project::CLUSTER_DATA),
            Self::Place(place) => Cow::Borrowed(place.path),
            Self::Service(name) => Cow::Owned(super::services::state_of(name)),
        }
    }

    /// Whether the backup sends its dataset to the hub
    /// ([`super::Config::backed_up`]; the coordinator's K7 (a),
    /// D-20261230-0806-14). Decided here by its kind alone, so that a kind
    /// added is decided where it is added.
    const fn sent(self) -> bool {
        match self {
            // The journal is sent as it always was; a cluster member's
            // k3s's until a cluster is shown to come back whole without it;
            // what a service of the project's keeps is the project's data,
            // as a dataset it declares is.
            Self::Journal | Self::Cluster(_) | Self::Service(_) => true,
            // What the machine's own services keep -- the clock's last
            // synchronised time, the bonds, the scanners' pins, the leases
            // -- is never sent: taken back, a copy would roll that state
            // back, which is an attack, and a machine made anew makes its
            // own.
            Self::Place(_) => false,
        }
    }

    /// Its dataset on `pool`, the pool that holds the machine's state.
    #[must_use]
    pub fn on(self, pool: &'a Pool) -> MountedDataset<'a> {
        let on = &pool.name.value;
        let (name, noexec, key, owner, because) = match self {
            Self::Journal => (
                super::journal::DATASET,
                true,
                Key::Early,
                // As systemd's own rule of tmpfiles.d makes it, setgid.
                Owner {
                    user: "root",
                    group: super::journal::GROUP,
                    mode: 0o2755,
                },
                format!("The journal, in a dataset of its own on the pool {on}"),
            ),
            Self::Cluster(cluster) => (
                crate::project::CLUSTER_DATASET,
                // k3s runs what it unpacks of itself there, and containerd
                // the images' files it unpacks beside them.
                false,
                // In the early key's domain, as the journal's and the
                // services' places are: made and given its room at every
                // start before the keyring is asked anything (Q-399,
                // Q-287), and its owner's by the rule every place's is.
                Key::Early,
                ROOT_ALONE,
                format!(
                    "The cluster {cluster}'s state -- etcd's data, k3s's own files and the \
                     images' -- in a dataset of its own on the pool {on} (decision 0148)"
                ),
            ),
            Self::Place(place) => (
                place.dataset,
                true,
                // Neither Kea nor the threat feeds' fetcher waits for the
                // vault, whose secrets are not theirs.
                Key::Early,
                // Its service's state directory, which systemd gives the
                // unit's account and mode as it starts it.
                Owner {
                    user: place.user,
                    group: place.group,
                    mode: place.mode,
                },
                format!(
                    "{}, in a dataset of its own on the pool {on} (decision 0094)",
                    place.holds
                ),
            ),
            // Its state directory a dataset named by it (decision 0094,
            // M3.22): what it writes there outlives a start, under the
            // pool's own key, as the person's data is.
            Self::Service(name) => (
                name,
                true,
                Key::Pool,
                // Its own account's, its own alone to enter, as systemd gives
                // the service its state directory at each start
                // (`StateDirectoryMode=0700`).
                Owner {
                    user: name,
                    group: name,
                    mode: 0o700,
                },
                format!(
                    "What the service {name} keeps, in a dataset named by it on the pool {on} \
                     (decision 0094)"
                ),
            ),
        };
        MountedDataset {
            pool,
            name,
            path: self.path(),
            noexec,
            encrypted: pool.is_encrypted().then_some(key),
            owner,
            because,
            // Programs' data: the journal's, a place's, a service's, a
            // cluster's images'.
            people_s: false,
        }
    }
}

impl super::Config {
    /// Every dataset atomos makes, pool by pool: each of [`Self::datasets`],
    /// and the device vault's where the machine keeps one (Q-128), which
    /// the keyring's unit mounts, among the machine's own filesystems.
    #[must_use]
    pub fn made(&self) -> Vec<Made<'_>> {
        let mut out: Vec<Made<'_>> = self
            .datasets()
            .into_iter()
            .map(|one| Made {
                pool: one.pool,
                name: dataset(&one.pool.name.value, one.name),
                path: one.path,
                owner: one.owner,
            })
            .collect();
        if let Some(pool) = self.device_vault_pool() {
            out.push(Made {
                pool,
                name: dataset(&pool.name.value, super::vault::DEVICE_VAULT_DATASET),
                path: Cow::Borrowed(super::vault::DEVICE_VAULT_MOUNT),
                owner: MADE,
            });
        }
        out
    }

    /// The datasets of the pool `pool` its backup sends to the hub (M19.6),
    /// each with where it is mounted, in the order [`Self::datasets`] gives
    /// them: each the configuration declares there, and of the places atomos
    /// keeps the machine's state at, where they are on it, the journal's, a
    /// cluster member's k3s's and each of the project's services'
    /// (`Kept::sent`). Never sent, on any pool: a place of the machine's
    /// own state (decision 0094's places -- the clock's, the bonds', the
    /// scanners' pins and every other service's of the machine's own) and
    /// the device vault (Q-128): what counters, seals and state places hold,
    /// rolled back from a copy, is an attack, and a machine made anew makes
    /// its own (the coordinator's K7 (a), D-20261230-0806-14; the device
    /// vault, D-20261230-0900). None for a pool the configuration does not
    /// declare.
    #[must_use]
    pub fn backed_up(&self, pool: &str) -> Vec<(&str, Cow<'_, str>)> {
        self.sent_from(pool)
            .into_iter()
            .map(|one| (one.name, one.path))
            .collect()
    }

    /// The datasets of the pool `pool` its backup sends, whole
    /// ([`Self::backed_up`]).
    fn sent_from(&self, pool: &str) -> Vec<MountedDataset<'_>> {
        self.datasets_by_kind()
            .into_iter()
            .filter(|(kept, one)| one.pool.name.value == pool && kept.is_none_or(Kept::sent))
            .map(|(_, one)| one)
            .collect()
    }

    /// The names of the datasets of the pool `pool` a restore puts back:
    /// those it backs up ([`Self::backed_up`]) of the pool's own key
    /// ([`Key::Pool`]) -- never the early key's, the journal's or a cluster
    /// member's k3s's (REQ-BACKUP-162). Read by the rule the pool's key unit
    /// is ([`Self::pool_key_unit`]): a pool a restore puts anything back on
    /// has one. None on a pool whose datasets backed up are the early key's
    /// alone, a router's state pool, or a plain pool: a restore there has
    /// nothing to put back, and none is claimed of it.
    #[must_use]
    pub fn restored(&self, pool: &str) -> Vec<&str> {
        self.sent_from(pool)
            .into_iter()
            .filter(|one| one.encrypted == Some(Key::Pool))
            .map(|one| one.name)
            .collect()
    }

    /// The pool whose early key opens the datasets needed before the vault
    /// is (Q-399): the first, where it is encrypted. None where it is not,
    /// or where there is none.
    #[must_use]
    pub fn early_key_pool(&self) -> Option<&Pool> {
        self.journal_pool().filter(|pool| pool.is_encrypted())
    }

    /// The unit that loads the pool `pool`'s own key ([`key_unit`],
    /// Q-369), where the image has one: the pool holds a dataset of that
    /// key ([`Key::Pool`] among [`Self::datasets`]) -- one the
    /// configuration declares, or a project service's place -- which only
    /// an encrypted pool's are. None where each of its datasets is the
    /// early key's (a router's state pool, which keeps the journal and the
    /// services' places alone, Q-399), where it is plain, and where the
    /// configuration declares no such pool. The one answer to whether a
    /// pool has a key unit: storage lays the unit by it, the backup orders
    /// its acts after a pool's key by it, and the claims read it.
    #[must_use]
    pub fn pool_key_unit(&self, pool: &str) -> Option<String> {
        self.datasets()
            .iter()
            .any(|one| one.pool.name.value == pool && one.encrypted == Some(Key::Pool))
            .then(|| key_unit(pool))
    }

    /// The datasets of the state pool that keep room of their own (Q-287),
    /// as ZFS names them, and how much: the journal's, none of its own here,
    /// which the machine sizes by the pool, [`atomos_journal::room::reservation`]
    /// (decision 0100: no field) -- the
    /// device vault's where the machine keeps one, [`KEYRING_RESERVATION`],
    /// and each place the services keep state in,
    /// its own ([`crate::state::Place::reservation`], decision 0094). None
    /// without a pool.
    #[must_use]
    pub fn reserved(&self) -> Vec<(String, Option<u64>)> {
        let Some(pool) = self.journal_pool() else {
            return Vec::new();
        };
        let name = &pool.name.value;
        let mut out = vec![(dataset(name, super::journal::DATASET), None)];
        if self.device_vault_pool().is_some() {
            out.push((
                dataset(name, super::vault::DEVICE_VAULT_DATASET),
                Some(KEYRING_RESERVATION),
            ));
        }
        out.extend(self.state_places().into_iter().map(|place| {
            let room = crate::state::room(self.writers(place));
            (
                dataset(name, place.dataset),
                Some(place.reservation.max(room)),
            )
        }));
        if self.cluster.is_some() {
            out.push((
                dataset(name, crate::project::CLUSTER_DATASET),
                Some(crate::project::CLUSTER_RESERVATION),
            ));
        }
        out
    }

    /// How many write in `place` at once on this machine: Kea's leases one
    /// for each network it hands addresses out on, each network's Kea its
    /// own process ([`crate::state::LEASES`]); every other place its own
    /// count ([`crate::state::Place::writers`]).
    #[must_use]
    pub fn writers(&self, place: &crate::state::Place) -> u64 {
        if place.keeper != crate::state::Keeper::Leases {
            return place.writers;
        }
        u64::try_from(self.handing_out().count())
            .unwrap_or(u64::MAX)
            .max(place.writers)
    }

    /// How many journals journald may rotate at once on this machine:
    /// [`atomos_journal::room::TESTED_JOURNALS`] and one for each person it
    /// declares, whose programs' entries journald keeps in a file of their
    /// own (`SplitMode=uid`); a service's account has a system id, whose
    /// entries are the system's.
    #[must_use]
    pub fn journals(&self) -> u64 {
        let persons = self.users.iter().filter(|user| !user.service.value).count();
        atomos_journal::room::TESTED_JOURNALS
            .saturating_add(u64::try_from(persons).unwrap_or(u64::MAX))
    }

    /// The bytes [`Self::reserved`] keeps on a state pool created on
    /// partitions of `partition` bytes: what each dataset is sized to, and
    /// the journal's [`atomos_journal::room::reservation`] of the pool, where the machine
    /// sizes it so -- as the unit that sets them works it out from `zpool
    /// get size`, [`pool_size`]. Nought without a pool.
    #[must_use]
    pub fn reserved_on(&self, partition: u64) -> u64 {
        let Some(first) = self.journal_pool() else {
            return 0;
        };
        let journal = atomos_journal::room::reservation(
            pool_size(partition, u64::from(first.layout().sized_members())),
            self.journals(),
        );
        self.reserved()
            .iter()
            .map(|(_, size)| size.unwrap_or(journal))
            .fold(0, u64::saturating_add)
    }

    /// The least partition each member of the pool `pool` is, in bytes, so
    /// that the machine can create it and keep what it reserves there
    /// (Q-287) beside its headroom (Q-509): [`super::vm::MINIMUM_POOL`] --
    /// and of the state pool, the least whole mebibytes on which its
    /// [`reservable`] room, every member that size, holds
    /// [`Self::reserved_on`] it and the most headroom its members' medium
    /// may ask of its room ([`Pool::headroom_most`]): a mirror's room is a
    /// member's, a stripe's the room of all its devices, each member held
    /// to its share; where no partition does, one no disk is. What a virtual
    /// machine's partition is held to by `validate`, what `atomos install`
    /// holds every disk of the pool to, and what each disk `atomos test`
    /// stands in for a member is made.
    #[must_use]
    pub fn least_member(&self, pool: &str) -> u64 {
        match self.journal_pool() {
            Some(first) if first.name.value == pool => {
                let devices = u64::from(first.layout().data_members());
                least_holding(devices, |partition| {
                    let headroom = atomos_hardware::headroom::bytes(
                        pool_room(partition, devices),
                        first.headroom_most(),
                    );
                    self.reserved_on(partition).saturating_add(headroom)
                })
            }
            _ => super::vm::MINIMUM_POOL,
        }
    }

    /// The datasets the early key opens (Q-399), as ZFS names them: the
    /// journal's, each place the services keep state in (decision 0094), and the
    /// device vault's, which a machine with an encrypted pool always keeps,
    /// as only a vault gives a pool its keys (`coherence::vault`), and a
    /// cluster member's k3s's (decision 0148), which keeps room of its own as
    /// they do -- each needed before the vault is open. None where no pool
    /// has an early key.
    #[must_use]
    pub fn early_datasets(&self) -> Vec<String> {
        let Some(pool) = self.early_key_pool() else {
            return Vec::new();
        };
        let name = &pool.name.value;
        let mut out = vec![dataset(name, super::journal::DATASET)];
        out.extend(
            self.state_places()
                .into_iter()
                .map(|place| dataset(name, place.dataset)),
        );
        out.push(dataset(name, super::vault::DEVICE_VAULT_DATASET));
        if self.cluster.is_some() {
            out.push(dataset(name, crate::project::CLUSTER_DATASET));
        }
        out
    }
}

/// Paths the image owns, with everything inside them. The root filesystem is
/// the system's read-only squashfs in its slot, read through dm-verity
/// (decision 0061), and mounting data over any of these hides the
/// system that is running -- dpkg's database among it, which every package's
/// record and every claim about one is read from. atomos's own places
/// beside them are read from where they are said ([`system_paths`]).
const SYSTEM_PATHS: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/proc",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var/lib/dpkg",
    // Where systemd keeps the state of every unit of a user of the moment
    // (`DynamicUser=`, `StateDirectory=`), Kea's naming unit's among them:
    // root's, `0700`, and no service's to be mounted over.
    "/var/lib/private",
];

/// The image's own paths ([`SYSTEM_PATHS`]) and the places atomos keeps
/// on every machine that may have them, each read from where it is said:
/// the journal's (Q-136), the keyring's with the device vault in it
/// (Q-128), and each place the services keep state in (decision 0094,
/// [`crate::state::PLACES`]) -- whether this machine runs their service or
/// not, so that what one machine keeps no machine's data lies over.
pub(crate) fn system_paths() -> impl Iterator<Item = &'static str> {
    SYSTEM_PATHS
        .iter()
        .copied()
        .chain([super::journal::DIRECTORY, super::vault::KEYRING_DIRECTORY])
        .chain(crate::state::PLACES.iter().map(|place| place.path))
}

/// Directories that hold the image's own files and room for data beside
/// them: a directory below one is a place for a mount, the directory itself
/// is not. A mount at /var/lib hides dpkg's database as surely as one at
/// /var/lib/dpkg.
const SYSTEM_PARENTS: &[&str] = &["/", "/var", "/var/lib"];

/// The path of the image's a mount at `mount` would hide, and whether the
/// mount is that path itself rather than inside it; `None` for a place data
/// may be mounted.
pub(crate) fn hides_the_system(mount: &str) -> Option<(&'static str, bool)> {
    if let Some(parent) = SYSTEM_PARENTS.iter().find(|parent| **parent == mount) {
        return Some((parent, true));
    }
    system_paths().find_map(|system| match mount.strip_prefix(system) {
        Some("") => Some((system, true)),
        Some(rest) if rest.starts_with('/') => Some((system, false)),
        _ => None,
    })
}

/// Whether a directory at `one` would be the directory `other`, lie in it,
/// or lie over it: the two meet.
pub(crate) fn meet(one: &str, other: &str) -> bool {
    let below = |inner: &str, outer: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    below(one, other) || below(other, one)
}

/// Check every pool on its own terms.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, pools: &[Pool]) -> Result<(), Error> {
    for pool in pools {
        validate_pool_name(path, &pool.name)?;
        validate_disk_count(path, pool)?;
        validate_holds(path, pool)?;
        validate_survives(path, pool)?;
        validate_headroom(path, pool)?;
        if let Some(accelerate) = &pool.accelerate {
            validate_accelerate(path, accelerate)?;
        }
        for dataset in &pool.datasets {
            validate_dataset_name(path, &dataset.name)?;
            let mounted_at = &dataset.path;
            super::validate_absolute_path(path, mounted_at, DATASET_PATH)?;
            super::mounts::validate_mount_point(path, mounted_at, DATASET_PATH)?;
            if let Some(block) = &dataset.zfs {
                zfs::validate(path, block)?;
            }
        }
    }
    Ok(())
}

/// The table's numbers for a pool of `disks`, as a message says them: each
/// medium's, or one where the count alone decides.
#[must_use]
pub fn the_table_says(disks: u32) -> String {
    let standards = redundancy::standards(disks);
    match standards.as_slice() {
        [(_, first), rest @ ..] if rest.iter().all(|(_, other)| other == first) => {
            format!("{} ({})", first.survives, first.shape)
        }
        _ => standards
            .iter()
            .map(|(medium, standard)| {
                format!(
                    "{} on {} ({})",
                    standard.survives,
                    medium.word(),
                    standard.shape
                )
            })
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// A written `survives` below what atomos applies by itself -- the most the
/// table says of the pool's count of disks over every medium and size
/// ([`redundancy::bounds`]): written only below it, and acknowledged
/// (storage design §5.1, Q-509, decision 0100). Equal to it, it is the
/// standard written; above it, a number the file would freeze while the
/// standard moves on, which atomos takes from nobody.
fn validate_survives(path: &str, pool: &Pool) -> Result<(), Error> {
    let Some(written) = &pool.survives else {
        return Ok(());
    };
    let disks = pool.disks.value;
    let standard = redundancy::bounds(disks).1;
    let problem = match written.value.cmp(&standard) {
        std::cmp::Ordering::Less => return Ok(()),
        std::cmp::Ordering::Equal => format!(
            "the standard, written: a pool of {disks} disk(s) survives {standard} by itself"
        ),
        std::cmp::Ordering::Greater => format!(
            "only below the table: a pool of {disks} disk(s) survives {standard} by itself, and \
             `survives` is written only to lower that"
        ),
    };
    let expected = if standard == 0 {
        format!(
            "no `survives`: the table's number is {}, and nothing is below it",
            the_table_says(disks)
        )
    } else {
        format!(
            "no `survives`, for the table's number, {}; or one from 0 to {}, below it",
            the_table_says(disks),
            standard - 1
        )
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(written),
        field: "pools.survives".to_owned(),
        problem,
        expected,
        found: written.value.to_string(),
        remedy: "take the line out for the standard, which atomos keeps current: `survives` is \
                 written only below the table, and acknowledged as pool-redundancy-lowered \
                 (storage design §5.1, Q-509, decision 0100)"
            .to_owned(),
    }
    .at())
}

/// A written `headroom` below what atomos keeps by itself -- the most any
/// medium keeps ([`atomos_hardware::headroom::MOST`]), as `validate` knows
/// no pool's medium: written only below it, and acknowledged (Q-509, the
/// storage design's C4, decision 0100). At it, it is the standard written;
/// above it, a share the file would freeze while the standard moves on.
fn validate_headroom(path: &str, pool: &Pool) -> Result<(), Error> {
    let Some(written) = &pool.headroom else {
        return Ok(());
    };
    let most = atomos_hardware::headroom::MOST;
    let percent = written.value.percent();
    if percent < most {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(written),
        field: "pools.headroom".to_owned(),
        problem: format!(
            "only below the standard: a pool keeps {}% of itself free on rotational disks and {}% \
             on flash by itself, and `headroom` is written only to lower that",
            atomos_hardware::headroom::ROTATIONAL,
            atomos_hardware::headroom::SOLID_STATE,
        ),
        expected: format!(
            "no `headroom`, for the standard; or a share from 1% to {}%",
            most - 1
        ),
        found: format!("{percent}%"),
        remedy: "take the line out for the standard, which atomos keeps current: `headroom` is \
                 written only below it, and acknowledged as pool-headroom-lowered (Q-509, \
                 decision 0100)"
            .to_owned(),
    }
    .at())
}

/// An `accelerate` that says something: a key at least, and no `reads:
/// false`, which no plan departs from -- a read cache is never its own.
fn validate_accelerate(path: &str, block: &Spanned<Accelerate>) -> Result<(), Error> {
    let accelerate = &block.value;
    let (location, problem, found) =
        if let Some(reads) = accelerate.reads.as_ref().filter(|reads| !reads.value) {
            (
                at(reads),
                "the standard written: no read cache is laid out unless asked for",
                "reads: false",
            )
        } else if accelerate.metadata.is_none()
            && accelerate.sync.is_none()
            && accelerate.reads.is_none()
        {
            (at(block), "an empty accelerate says nothing", "{}")
        } else {
            return Ok(());
        };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: "pools.accelerate".to_owned(),
        problem: problem.to_owned(),
        expected: "metadata, sync or reads, each true (required) or false (never); reads true \
                   alone"
            .to_owned(),
        found: found.to_owned(),
        remedy: "write a key only to depart from what the installation's plan decides by the \
                 disks it finds (zfs-tuning §4.2, decision 0100)"
            .to_owned(),
    }
    .at())
}

/// What no block builds yet, refused where it is written: a pool the
/// decision table lays out in several top-level devices, a pool's
/// `accelerate`, and a dataset's `holds` and `zfs` (CONTRIBUTING §6a: what
/// nothing builds is refused, never accepted with a warning). Their readers
/// and types stay, each held to its own rules first -- this runs once the
/// whole file holds -- and each refusal goes with the block that builds
/// what it refuses: the layouts and `accelerate` with 05-poollayouts
/// (roadmap M19.17, M19.18), `holds` and `zfs` with 04-poolproperties
/// (roadmap M19.20).
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(crate) fn not_built(path: &str, pools: &[Pool]) -> Result<(), Error> {
    for pool in pools {
        a_layout_not_built(path, pool)?;
        if let Some(accelerate) = &pool.accelerate {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(accelerate),
                field: "pools.accelerate".to_owned(),
                problem: "`accelerate` is not built yet: nothing lays a special vdev, a log or a \
                          read cache out until the installation's plan reads each disk's medium \
                          (roadmap M19.17, M19.18) -- a pool is created today on its members \
                          alone, as a pool without `accelerate` says"
                    .to_owned(),
                expected: "no `accelerate`: the pool on its members alone".to_owned(),
                found: "accelerate".to_owned(),
                remedy: "take `accelerate` out until the installation's plan lays faster disks \
                         out (roadmap M19.18)"
                    .to_owned(),
            }
            .at());
        }
        for dataset in &pool.datasets {
            dataset_properties_not_built(path, dataset)?;
        }
    }
    Ok(())
}

/// A pool the decision table lays out in several top-level devices for
/// what it survives ([`redundancy::spread`]), which the machine would
/// create in one ([`Layout`]).
fn a_layout_not_built(path: &str, pool: &Pool) -> Result<(), Error> {
    let disks = pool.disks.value;
    let survives = pool.survives();
    let Some((_, standard)) = redundancy::spread(disks, survives) else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&pool.disks),
        field: "pools.disks".to_owned(),
        problem: format!(
            "`disks: {disks}` surviving {survives} is laid out by the standard as {}, in several \
             top-level devices, which nothing creates yet: a pool is created today in one \
             top-level device alone, which the standard is for one to three disks, four \
             surviving two, five to eight, and eleven surviving three -- or any count written to \
             survive none",
            standard.shape
        ),
        expected: "a count of disks the standard lays out in one top-level device".to_owned(),
        found: format!("{disks} disks surviving {survives}"),
        remedy: "keep the pool to such a count, or its disks to pools of such counts, until the \
                 installation's plan lays several top-level devices out (roadmap M19.18)"
            .to_owned(),
    }
    .at())
}

/// A dataset's `holds` or `zfs`, whose properties nothing sets but its
/// pool root's.
fn dataset_properties_not_built(path: &str, dataset: &Dataset) -> Result<(), Error> {
    if let Some(holds) = &dataset.holds {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(holds),
            field: "pools.datasets.holds".to_owned(),
            problem: "a dataset's `holds` is not built yet: nothing sets a workload's properties \
                      until the profiles per workload are built (roadmap M19.20) -- a dataset \
                      has its pool root's properties today, as a dataset without `holds` says"
                .to_owned(),
            expected: "no `holds`: files of every kind, on the pool root's properties".to_owned(),
            found: format!("holds: {}", holds.value.word()),
            remedy: "take `holds` out until the profiles per workload are built (roadmap M19.20)"
                .to_owned(),
        }
        .at());
    }
    let Some(properties) = &dataset.zfs else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(properties),
        field: "pools.datasets.zfs".to_owned(),
        problem: "a dataset's `zfs` is not built yet: nothing sets a dataset's own properties \
                  until the profiles per workload are built (roadmap M19.20) -- a dataset has \
                  its pool root's properties today, as a dataset without `zfs` says"
            .to_owned(),
        expected: "no `zfs`: the pool root's properties".to_owned(),
        found: "zfs".to_owned(),
        remedy: "take `zfs` out until the profiles per workload are built (roadmap M19.20)"
            .to_owned(),
    }
    .at())
}

/// The name becomes the pool's, which ZFS allows more characters than this
/// grammar and 255 of them -- kept to one grammar and much shorter here so it
/// stays readable in `zpool list`, and to [`LONGEST_POOL_NAME`], so that each
/// member's partition can be named for it (Q-370). Not one of the words ZFS reads as a kind
/// of device in a pool's layout, nor a name that begins with one, nor one
/// that begins as a Solaris disk's (`c0`): `zpool create` refuses each.
fn validate_pool_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    super::units::named(
        path,
        "pools.name",
        name,
        LONGEST_POOL_NAME,
        "becomes the pool's name, in zpool list, and its disks' partitions are named for it, \
         which a GPT holds 36 characters of; name the pool by what it holds",
    )?;
    let word = &name.value;
    let reserved = RESERVED_POOL_NAMES
        .iter()
        .find(|reserved| word.starts_with(**reserved))
        .map(|reserved| format!("a name ZFS keeps: it begins with {reserved:?}"))
        .or_else(|| {
            (word.len() > 1 && word.starts_with('c') && word.as_bytes()[1].is_ascii_digit()).then(
                || "a name ZFS keeps: it begins as a Solaris disk's, c and a digit".to_owned(),
            )
        })
        .or_else(|| (word == "log").then(|| "a name ZFS keeps for a pool's log".to_owned()));
    let Some(problem) = reserved else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "pools.name".to_owned(),
        problem,
        expected: "a name that is no word of a pool's layout and does not begin with one"
            .to_owned(),
        found: format!("{word:?}"),
        remedy: "zpool create refuses the words of a pool's layout as a pool's name; name the \
                 pool by what it holds"
            .to_owned(),
    }
    .at())
}

/// The words of a pool's layout, which ZFS refuses as the start of a pool's
/// name.
const RESERVED_POOL_NAMES: &[&str] = &["mirror", "raidz", "draid", "spare"];

/// A name by the one grammar, and none of atomos's own: the journal and the
/// device vault keep datasets named `atomos-` on the state pool.
fn validate_dataset_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    super::units::named(
        path,
        "pools.datasets.name",
        name,
        atomos_brake::kept::NAME,
        "names the dataset <pool>/<name>, which is mounted",
    )?;
    if !name.value.starts_with("atomos-") {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "pools.datasets.name".to_owned(),
        problem: "a name atomos keeps for its own datasets".to_owned(),
        expected: "a name that does not begin with atomos-".to_owned(),
        found: format!("{:?}", name.value),
        remedy: "atomos keeps the journal and the device vault in datasets named \
                 atomos- on the pool that holds the state; name this one by what it holds"
            .to_owned(),
    }
    .at())
}

/// A pool's `holds`: each word once, and one at least -- a list of none
/// says nothing, which no `holds` says already (rules.md, §11b).
fn validate_holds(path: &str, pool: &Pool) -> Result<(), Error> {
    let Some(list) = &pool.holds else {
        return Ok(());
    };
    if list.value.is_empty() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(list),
            field: "pools.holds".to_owned(),
            problem: "a list of nothing".to_owned(),
            expected: "one word at least: backups, state, builds or tests".to_owned(),
            found: "[]".to_owned(),
            remedy: "take it out: a pool that holds nothing but its datasets writes no `holds`"
                .to_owned(),
        }
        .at());
    }
    // Each word as the file writes it, for the refusal to say.
    let words: Vec<Spanned<&str>> = list
        .value
        .iter()
        .map(|word| Spanned::new(word.value.word(), word.defined))
        .collect();
    super::once(path, &words, "pools.holds", "word")
}

/// One disk is a pool. Zero is not, and a number large enough to be a typo is
/// more likely a typo than a plan.
fn validate_disk_count(path: &str, pool: &Pool) -> Result<(), Error> {
    const MAX_DISKS: u32 = 64;
    if (1..=MAX_DISKS).contains(&pool.disks.value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&pool.disks),
        field: "pools.disks".to_owned(),
        problem: if pool.disks.value == 0 {
            "a pool with no disks".to_owned()
        } else {
            "more disks than a machine plausibly has".to_owned()
        },
        expected: format!("between 1 and {MAX_DISKS}"),
        found: pool.disks.value.to_string(),
        remedy: "this is the minimum the installer will accept when assigning real disks, not \
                 a description of any particular machine"
            .to_owned(),
    }
    .at())
}

#[cfg(test)]
mod tests {
    use atomos_journal::room::{FILLED_MOST, TESTED_JOURNALS, reservation};
    use proptest::prelude::{prop_assert, proptest};

    use super::{
        KEYRING_RESERVATION, MODELLED_OPENZFS, hides_the_system, least_holding, pool_size,
        reservable,
    };
    use crate::state::LEAST_ROOM;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    #[test]
    fn no_dataset_is_mounted_over_a_place_the_services_keep_state_in() {
        // Decision 0094: every place's dataset is the image's, and one a
        // configuration declares there would hide what a service keeps.
        for place in crate::state::PLACES {
            let path = place.path;
            assert!(
                hides_the_system(path).is_some_and(|(hidden, itself)| hidden == path && itself),
                "{path}"
            );
            assert!(
                hides_the_system(&format!("{path}/below")).is_some(),
                "{path}"
            );
        }
    }

    /// A machine whose state pool is `data`, of `disks` members surviving
    /// `survives` where it is written -- the table's number where not --
    /// and, where `vault` says, encrypted with a key of the vault's, opened
    /// at boot, so that it keeps the device vault there too.
    fn pooled((disks, survives): (u32, Option<u8>), vault: bool) -> crate::schema::Config {
        let encrypted = if vault { "    encrypted: true\n" } else { "" };
        let survives = survives.map_or_else(String::new, |survives| {
            format!("    survives: {survives}\n")
        });
        let mut source = format!(
            "pools:\n  - name: data\n    disks: {disks}\n{survives}{encrypted}    holds: \
             [state]\n    datasets:\n      - name: srv\n        path: /srv\n  - name: tank\n    \
             disks: 1\n    datasets:\n      - name: more\n        path: /more\n"
        );
        if vault {
            source.push_str("vault:\n  unlock: passphrase\n");
        }
        crate::recommended::alone("gw.atomos.yaml", "gw", &source).expect("the fixture reads")
    }

    /// [`pooled`] of one disk.
    fn config(vault: bool) -> crate::schema::Config {
        pooled((1, None), vault)
    }

    /// Verifies: REQ-STORAGE-353, REQ-BACKUP-214. Requirement: a pool has
    /// a key unit exactly where it holds a dataset of its own key.
    /// Technique: partition -- an encrypted pool with a declared dataset,
    /// one with a project service's place alone, one whose datasets are
    /// the early key's alone (the state pool of a router), a plain pool
    /// beside an encrypted one, and a pool the configuration does not
    /// declare. Oracle: specification (Q-369, Q-399: the journal's and the
    /// places' datasets are the early key's, a declared dataset's and a
    /// service's the pool's own).
    #[test]
    fn a_pool_has_a_key_unit_where_it_holds_a_dataset_of_its_own_key() {
        let declared = config(true);
        assert_eq!(
            declared.pool_key_unit("data").as_deref(),
            Some("atomos-pool-key-data.service")
        );
        // Plain, beside the encrypted state pool.
        assert_eq!(declared.pool_key_unit("tank"), None);
        assert_eq!(declared.pool_key_unit("none"), None);
        assert_eq!(config(false).pool_key_unit("data"), None);
        let alone = |source: &str| {
            crate::recommended::alone("gw.atomos.yaml", "gw", source).expect("the fixture reads")
        };
        let early_alone = alone(
            "pools:\n  - name: state\n    disks: 2\n    encrypted: true\n    holds: [state]\n  - \
             name: tank\n    disks: 1\n    datasets:\n      - name: more\n        path: /more\nvault:\n  \
             unlock: passphrase\n",
        );
        assert!(
            early_alone
                .datasets()
                .iter()
                .filter(|one| one.pool.name.value == "state")
                .all(|one| one.encrypted == Some(super::Key::Early)),
            "the case's state pool's datasets are the early key's alone"
        );
        assert_eq!(early_alone.pool_key_unit("state"), None);
        assert_eq!(early_alone.pool_key_unit("tank"), None);
        // A service of the project's keeps what it writes on the pool's own
        // key (decision 0094, M3.22).
        let served = alone(
            "pools:\n  - name: state\n    disks: 2\n    encrypted: true\n    holds: [state]\n  - \
             name: tank\n    disks: 1\n    datasets:\n      - name: more\n        path: /more\nvault:\n  \
             unlock: passphrase\nservices:\n  - name: notes\n    command: [/usr/bin/true]\n",
        );
        assert_eq!(
            served.pool_key_unit("state").as_deref(),
            Some("atomos-pool-key-state.service")
        );
    }

    /// Verifies: REQ-BACKUP-162, REQ-STORAGE-353. Requirement: a restore
    /// puts back the datasets of the pool's own key it backs up, read by the
    /// one rule of that key ([`Key::Pool`]) the key unit is laid by -- so a
    /// pool a restore puts anything back on is one with a key unit, and none
    /// is said of a plain pool, which has no key at all. Technique:
    /// partition -- the cases of the key unit's test, each pool, and a plain
    /// pool holding the journal. Oracle: specification (Q-369, Q-399).
    #[test]
    fn a_restore_puts_back_the_pool_s_own_key_s_datasets_alone() {
        let alone = |source: &str| {
            crate::recommended::alone("gw.atomos.yaml", "gw", source).expect("the fixture reads")
        };
        let pools = "pools:\n  - name: state\n    disks: 2\n    encrypted: true\n    holds: \
                     [state]\n  - name: tank\n    disks: 1\n    encrypted: true\n    datasets:\n      \
                     - name: more\n        path: /more\nvault:\n  unlock: passphrase\n";
        let early_alone = alone(pools);
        let served = alone(&format!(
            "{pools}services:\n  - name: notes\n    command: [/usr/bin/true]\n"
        ));
        assert_eq!(early_alone.restored("state"), Vec::<&str>::new());
        assert_eq!(early_alone.restored("tank"), ["more"]);
        assert_eq!(served.restored("state"), ["notes"]);
        // A plain pool's datasets, the journal among them, have no key of
        // the pool's to be put back under.
        let plain = config(false);
        assert!(!plain.backed_up("data").is_empty(), "the journal is sent");
        assert_eq!(plain.restored("data"), Vec::<&str>::new());
        for (config, pool) in [
            (&early_alone, "state"),
            (&early_alone, "tank"),
            (&served, "state"),
            (&plain, "data"),
            (&config(true), "data"),
        ] {
            assert_eq!(
                !config.restored(pool).is_empty(),
                config.pool_key_unit(pool).is_some(),
                "{pool}"
            );
        }
    }

    #[test]
    fn a_pool_s_room_is_what_openzfs_leaves_of_its_partition() {
        // Worked by hand from OpenZFS 2.4.5's arithmetic: 512 MiB less
        // 4.5 MiB of labels is thirty-one metaslabs of 16 MiB -- the
        // sixteenth's width less one -- less the slop's 128 MiB and the
        // metadata's 32 MiB.
        assert_eq!(MODELLED_OPENZFS, "2.4.5");
        assert_eq!(pool_size(512 * MIB, 1), 496 * MIB);
        assert_eq!(reservable(512 * MIB, 1), 336 * MIB);
        // A gibibyte: thirty-one of 32 MiB.
        assert_eq!(pool_size(GIB, 1), 992 * MIB);
        assert_eq!(reservable(GIB, 1), 832 * MIB);
        // The disk `atomos test` stood in for a member until now, a GiB with
        // its table: the same thirty-one, so 832 MiB -- where a journal
        // sized 1 GiB was refused its reservation (stage 3 at 6004d425).
        let stood_in = 2_095_071 * 512;
        assert_eq!(reservable(stood_in, 1), 832 * MIB);
        // 64 MiB: metaslabs of 2 MiB would make sixteen, but none is less
        // than a block of 16 MiB: three of them, half of it the slop's.
        assert_eq!(pool_size(64 * MIB, 1), 48 * MIB);
        assert_eq!(reservable(64 * MIB, 1), 0);
        // Sixty-four metaslabs of 512 MiB give the embedded log none: only
        // a device of more does. A thirty-second of the pool kept back.
        let sixty_four = 32 * GIB + 4608 * 1024;
        assert_eq!(pool_size(sixty_four, 1), 32 * GIB);
        assert_eq!(reservable(sixty_four, 1), 32 * GIB - GIB - 32 * MIB);
        // Sixty-five: one is the embedded log's, counted in the size `zpool`
        // says, no dataset's, and half the slop is given back for it.
        let sixty_five = sixty_four + 512 * MIB;
        assert_eq!(pool_size(sixty_five, 1), 32 * GIB + 512 * MIB);
        assert_eq!(
            reservable(sixty_five, 1),
            32 * GIB - (GIB - 512 * MIB) - 32 * MIB
        );
        // 100 GiB: 199 metaslabs of 512 MiB, one the embedded log's, and a
        // thirty-second of the rest kept back, less half the log's.
        assert_eq!(pool_size(100 * GIB, 1), 199 * 512 * MIB);
        assert_eq!(
            reservable(100 * GIB, 1),
            198 * 512 * MIB - (198 * 512 / 32 - 512) * MIB - 32 * MIB
        );
        // 4 PiB: past 131,072 metaslabs of 16 GiB, 131,071 of 32 GiB, one
        // the embedded log's; the slop at its most, 128 GiB, less the log.
        let large = 1u64 << 52;
        assert_eq!(pool_size(large, 1), large - 32 * GIB);
        assert_eq!(
            reservable(large, 1),
            large - 64 * GIB - (128 * GIB - 32 * GIB) - 32 * MIB
        );
        assert!(pool_size(1 << 62, 1) > (1 << 62) / 100 * 99);
        // Nothing is no pool, and a partition smaller than its labels none.
        assert_eq!(reservable(0, 1), 0);
        assert_eq!(reservable(4 * MIB, 1), 0);
    }

    #[test]
    fn a_pool_s_room_is_counted_by_its_layout() {
        // Two devices of 512 MiB: sixty-two metaslabs, the slop kept once.
        assert_eq!(pool_size(512 * MIB, 2), 992 * MIB);
        assert_eq!(reservable(512 * MIB, 2), 832 * MIB);
        // As `atomos-pools` lays members out (`Layout`): `zpool get size`
        // counts a stripe's and a RAIDZ's every member, a mirror's one; the
        // datasets have a stripe's every member, a mirror's one, a RAIDZ's
        // all but its parity.
        for (disks, survives, sized, room) in [
            (1, None, 1, 1),
            (3, Some(0), 3, 3),
            (2, None, 1, 1),
            (3, None, 1, 1),
            (3, Some(1), 3, 2),
            (4, None, 4, 2),
            (6, Some(1), 6, 5),
        ] {
            let config = pooled((disks, survives), false);
            let layout = config.journal_pool().expect("a pool").layout();
            assert_eq!(
                (layout.sized_members(), layout.data_members()),
                (sized, room),
                "{disks} {survives:?}"
            );
        }
        // The journal's tenth and the device vault's 64 MiB: whatever the
        // layout, the least partition a pool is keeps them.
        for (layout, devices) in [((2, None), 1), ((2, Some(0)), 2), ((4, None), 2)] {
            let kept = pooled(layout, true);
            let least = crate::schema::vm::MINIMUM_POOL;
            assert_eq!(kept.least_member("data"), least, "{layout:?}");
            assert!(reservable(least, devices) >= kept.reserved_on(least));
        }
        // The size `zpool` says is every device's: the journal's with it,
        // and the least room each of the clock's saved time and the timers'
        // records keeps.
        assert_eq!(
            pooled((2, Some(0)), false).reserved_on(512 * MIB),
            reservation(992 * MIB, TESTED_JOURNALS) + 2 * LEAST_ROOM
        );
    }

    #[test]
    fn the_journal_s_tenth_fits_the_least_partition_a_pool_is() {
        // The second pool keeps nothing of the journal's.
        assert_eq!(
            config(true).least_member("tank"),
            crate::schema::vm::MINIMUM_POOL
        );
        // A journal sized by the pool -- what journald fills, a tenth, at
        // most 4 GiB, and the room of its writes above it -- fits in the
        // least partition a pool is, and with it the device vault's, and
        // the least room each of the clock's saved time and the timers'
        // records keeps, which every machine keeps.
        let tenth = config(true);
        assert_eq!(tenth.least_member("data"), crate::schema::vm::MINIMUM_POOL);
        assert_eq!(
            tenth.reserved_on(512 * MIB),
            reservation(496 * MIB, TESTED_JOURNALS) + KEYRING_RESERVATION + 2 * LEAST_ROOM
        );
        assert_eq!(
            tenth.reserved_on(1 << 50),
            4 * GIB + 512 * MIB + KEYRING_RESERVATION + 2 * LEAST_ROOM
        );
        assert_eq!(
            config(false).reserved_on(512 * MIB),
            reservation(496 * MIB, TESTED_JOURNALS) + 2 * LEAST_ROOM
        );
        // Without a pool, nothing is reserved and any pool is the least.
        let none = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("reads");
        assert_eq!(none.reserved_on(GIB), 0);
        assert_eq!(none.least_member("data"), crate::schema::vm::MINIMUM_POOL);
        // And a reservation no partition holds is said as one no disk is.
        assert_eq!(least_holding(1, |_| u64::MAX), u64::MAX / MIB * MIB);
        // A reservation the least partition does not hold is searched for:
        // the partition found holds it, and one mebibyte less does not.
        let reserved = |_| 3 * GIB;
        let least = least_holding(1, reserved);
        assert!(least > crate::schema::vm::MINIMUM_POOL);
        assert!(least.is_multiple_of(MIB));
        assert!(reservable(least, 1) >= reserved(least));
        assert!(reservable(least - MIB, 1) < reserved(least - MIB));
    }

    #[test]
    fn a_pool_s_backup_takes_its_own_datasets_and_never_the_device_vault() {
        // M19.6: every dataset the configuration declares on the pool, and
        // never the device vault, not even from the pool that keeps it
        // (Q-128, D-20261230-0900: a vault rolled back from a copy is an
        // attack) -- nor anything from a pool the configuration does not
        // declare.
        let vault = (
            crate::schema::vault::DEVICE_VAULT_DATASET,
            std::borrow::Cow::Borrowed(crate::schema::vault::DEVICE_VAULT_MOUNT),
        );
        let srv = ("srv", std::borrow::Cow::Borrowed("/srv"));
        let (plain, kept) = (config(false), config(true));
        for config in [&plain, &kept] {
            assert_eq!(
                config.backed_up("tank"),
                [("more", std::borrow::Cow::Borrowed("/more"))]
            );
            assert_eq!(config.backed_up("absent"), []);
            let data = config.backed_up("data");
            assert!(data.contains(&srv) && !data.contains(&vault), "{data:?}");
        }
        assert!(
            kept.device_vault_pool().is_some(),
            "the vault is kept on a pool"
        );
    }

    #[test]
    fn a_machine_seals_its_host_key_with_ssh_on_and_no_device_vault_on_a_pool() {
        // Decision 0065: the key sealed to the TPM on the ESP where no pool
        // keeps a device vault; Q-128: kept in that vault where one does.
        let ssh = "users:\n  - name: nick\n    service: false\nnetworks:\n  - network: lan\nssh:\n  \
                   reachable_from: [lan]\n  users:\n    - user: nick\n      keys: [generate]\n";
        let pool = "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
                    encrypted: true\n    datasets:\n      - name: srv\n        \
                    path: /srv\n";
        let read = |source: &str| {
            crate::recommended::on("networks:\n  - name: lan\n    internet: none\n", source)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        assert!(read(ssh).seals_its_host_key());
        let vaulted = read(&format!("{ssh}{pool}"));
        assert!(vaulted.device_vault_pool().is_some());
        assert!(!vaulted.seals_its_host_key());
        assert!(!config(false).seals_its_host_key(), "no SSH");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_larger_partition_never_holds_less(
            smaller in 0u64..(1 << 44),
            more in 0u64..(1 << 44),
            devices in 1u64..=64,
        ) {
            // What the search for the least partition stands on.
            let larger = smaller + more;
            prop_assert!(pool_size(smaller, devices) <= pool_size(larger, devices));
            prop_assert!(reservable(smaller, devices) <= reservable(larger, devices));
        }

        #[test]
        fn the_least_partition_holds_what_is_reserved_and_one_mebibyte_less_does_not(
            mebibytes in 0u64..(64 << 10),
            devices in 1u64..=8,
        ) {
            // The journal's tenth and as much again as a place keeps.
            let reserved = |partition: u64| {
                (pool_size(partition, devices) / 10).min(FILLED_MOST)
                    + mebibytes * MIB
            };
            let least = least_holding(devices, reserved);
            prop_assert!(least.is_multiple_of(MIB));
            prop_assert!(reservable(least, devices) >= reserved(least));
            prop_assert!(
                least == crate::schema::vm::MINIMUM_POOL
                    || reservable(least - MIB, devices) < reserved(least - MIB)
            );
        }

        #[test]
        fn the_least_member_of_a_pool_that_keeps_the_journal_holds_it(
            vault: bool,
            disks in 1u32..=8,
            survives in proptest::option::of(0u8..=3),
        ) {
            // Every number below the table's, which is all a file writes,
            // and the table's -- but where the table lays the disks out in
            // several devices, which `validate` refuses ([`not_built`]).
            let survives = survives.filter(|survives| {
                *survives < atomos_hardware::redundancy::bounds(disks).1
                    && atomos_hardware::redundancy::spread(disks, *survives).is_none()
            });
            let kept = pooled((disks, survives), vault);
            let devices = u64::from(kept.journal_pool().expect("a pool").layout().data_members());
            let least = kept.least_member("data");
            prop_assert!(reservable(least, devices) >= kept.reserved_on(least));
        }
    }
}
