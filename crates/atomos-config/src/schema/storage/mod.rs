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
/// and the machine finds it (`atomos_pool_members::member`), held to this by a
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
/// dataset as they do now: `exec` stays on. A snapshot OpenZFS mounts
/// under `.zfs/snapshot` is not such a place: its own `mount -i` reads none
/// of them, and the storage module's switch of the OpenZFS module holds its
/// set-ID files there instead (decision 0325, amended 2026-12-30).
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

/// The OpenZFS release whose space arithmetic [`pool_size`] and
/// [`pool_room`] model, from its zfs(4) and zpoolprops(7) and, where
/// those say nothing, from what it said of new pools in a test guest
/// (`data/openzfs/new-pools.txt`, which a test holds both to): the one
/// atomos builds. A different release is a model to derive again -- 2.4.5
/// itself halved a small device's metaslabs against 2.4.4 -- which a test
/// holds the module that builds OpenZFS to.
pub const MODELLED_OPENZFS: &str = "2.4.5";

/// What one vdev label takes, in bytes: 256 KiB, of which every device
/// carries four, two at its start and two at its end (the ZFS On-Disk
/// Specification).
const LABEL: u64 = 256 << 10;

/// What the boot block takes, in bytes: 3.5 MiB, reserved after the two
/// labels at a device's start (the ZFS On-Disk Specification).
const BOOT_BLOCK: u64 = 7 << 19;

/// What of each device no metaslab has, in bytes: its four labels and its
/// boot block, 4.5 MiB.
const LABELLED: u64 = 4 * LABEL + BOOT_BLOCK;

/// How many metaslabs a new top-level device is given, aimed at:
/// zfs(4)'s `zfs_vdev_default_ms_count`, 200 by default -- as OpenZFS
/// does it (`data/openzfs/new-pools.txt`), at most that many, of the
/// smallest metaslab that gives no more -- but of metaslabs of 1 GiB or
/// more, at most one fewer.
const DEFAULT_MS_COUNT: u64 = 200;

/// The power of two below which a metaslab is not made by default:
/// zfs(4)'s `zfs_vdev_default_ms_shift`, 29 (512 MiB) by default -- a
/// default limit, which a device too small for
/// [`MIN_MS_COUNT`] metaslabs of it goes below, down to
/// [`LEAST_MS_SHIFT`].
const DEFAULT_MS_SHIFT: u32 = 29;

/// The power of two no metaslab is below, whatever the device: 24 (16
/// MiB). No parameter of zfs(4) says it; OpenZFS shows it
/// (`data/openzfs/new-pools.txt`), where a partition of 64 MiB is three
/// metaslabs of 16 MiB, fewer than [`MIN_MS_COUNT`].
const LEAST_MS_SHIFT: u32 = 24;

/// The power of two above which a metaslab is not made by default:
/// zfs(4)'s `zfs_vdev_max_ms_shift`, 34 (16 GiB) by default. A default
/// limit, as zfs(4) words it -- the word it gives
/// [`DEFAULT_MS_SHIFT`], which a small device goes below -- which a
/// device too large for [`MS_COUNT_LIMIT`] metaslabs of it goes above.
/// No test guest can create a pool that large, so
/// `data/openzfs/new-pools.txt` does not show it.
const MAX_MS_SHIFT: u32 = 34;

/// The fewest metaslabs a top-level device is created with: zfs(4)'s
/// `zfs_vdev_min_ms_count`, 16 by default -- but of no metaslab below
/// [`LEAST_MS_SHIFT`].
const MIN_MS_COUNT: u64 = 16;

/// The most metaslabs a top-level device is created with: zfs(4)'s
/// `zfs_vdev_ms_count_limit`, 131072 by default. Modelled as zfs(4) reads
/// alone, the man page read so: the limit binds only past 2 PiB a device,
/// and atomos never built a pool of 2 PiB a device or more -- the pools
/// kept (`data/openzfs/new-pools.txt`) end at 64 TiB a device, one of
/// 1 PiB was measured once, and one of 2 PiB leaves a test guest no
/// memory. As zfs(4) calls [`MAX_MS_SHIFT`] a default limit, a device
/// larger than this many metaslabs of it has metaslabs larger by the least
/// power of two that leaves no more, and stays the pool's whole: the
/// pool's size never falls there. The room may, at each such doubling,
/// once the intent log's metaslabs pass half the most slop
/// ([`pool_room`]).
const MS_COUNT_LIMIT: u64 = 131_072;

/// The count of metaslabs a device has more than of which one is given to
/// the intent log: zfs(4)'s `zfs_embedded_slog_min_ms`, 64 by default.
/// zfs(4) disables it for fewer; OpenZFS disables it for that many too
/// (`data/openzfs/new-pools.txt`: a device of 64 metaslabs gives none,
/// one of 65 gives one).
const EMBEDDED_SLOG_MIN_MS: u64 = 64;

/// The share no write takes of a pool's space without its intent logs'
/// metaslabs, the slop, as a power of two's fraction: zfs(4)'s
/// `spa_slop_shift`, 5 (a thirty-second) by default.
const SLOP_SHIFT: u32 = 5;

/// The least slop, in bytes: 128 MiB. zfs(4) names no parameter for it;
/// OpenZFS shows it (`data/openzfs/new-pools.txt`).
const LEAST_SLOP: u64 = 128 << 20;

/// The most slop, in bytes: 128 GiB. zfs(4) names no parameter for it;
/// OpenZFS shows it (`data/openzfs/new-pools.txt`).
const MOST_SLOP: u64 = 128 << 30;

/// The exponent of the smallest power of two of which `space` holds no
/// more than `most` whole.
fn no_more_than(space: u64, most: u64) -> u32 {
    (space / (most + 1))
        .checked_ilog2()
        .map_or(0, |shift| shift + 1)
}

/// How many metaslabs a new top-level device on a partition of `partition`
/// bytes has, and the power of two each is: what its labels and boot block
/// leave ([`LABELLED`]) cut into whole metaslabs, at most
/// [`DEFAULT_MS_COUNT`] of them, of [`DEFAULT_MS_SHIFT`] to
/// [`MAX_MS_SHIFT`] -- but never fewer than [`MIN_MS_COUNT`] nor more than
/// [`MS_COUNT_LIMIT`], which those default limits give way to -- and never
/// one below [`LEAST_MS_SHIFT`]. None of a partition that holds no such
/// metaslab past its labels.
fn metaslabs(partition: u64) -> (u64, u32) {
    let space = partition.saturating_sub(LABELLED);
    // Of 512 MiB, 200 where they fit; of more, one fewer.
    let most = if no_more_than(space, DEFAULT_MS_COUNT) > DEFAULT_MS_SHIFT {
        DEFAULT_MS_COUNT - 1
    } else {
        DEFAULT_MS_COUNT
    };
    let aimed = no_more_than(space, most).clamp(DEFAULT_MS_SHIFT, MAX_MS_SHIFT);
    let limited = no_more_than(space, MS_COUNT_LIMIT);
    // The largest metaslab the space holds the fewest of.
    let least = (space / MIN_MS_COUNT).checked_ilog2().unwrap_or(0);
    let shift = aimed.max(limited).min(least).max(LEAST_MS_SHIFT);
    (space >> shift, shift)
}

/// What `zpool get -p size` says of a new pool of `devices` top-level
/// devices ([`Layout::sized_members`]), each on a partition of `partition`
/// bytes: every metaslab of every device, the intent log's among them. A
/// device's metaslabs are what its four labels and its boot block leave,
/// 4.5 MiB less than its partition, cut into whole metaslabs of one power
/// of two, as zfs(4) sizes them: aimed at `zfs_vdev_default_ms_count` of
/// them -- at most that many, of the smallest that gives no more, and of
/// 1 GiB or more at most one fewer, as OpenZFS does it -- each of
/// `zfs_vdev_default_ms_shift` to `zfs_vdev_max_ms_shift`, but never fewer
/// than `zfs_vdev_min_ms_count` nor more than `zfs_vdev_ms_count_limit`;
/// and, as OpenZFS shows and zfs(4) does not say, never one below 16 MiB,
/// however few that leaves. Past `zfs_vdev_ms_count_limit` of 16 GiB, the
/// metaslab grows beyond `zfs_vdev_max_ms_shift`, which zfs(4) calls a
/// default limit. What is left past the last is no part of the pool. Held
/// to what OpenZFS said of new pools (`data/openzfs/new-pools.txt`), but
/// for `zfs_vdev_ms_count_limit`, which no pool a test guest can create
/// reaches. Saturates where no `u64` says it.
#[must_use]
pub fn pool_size(partition: u64, devices: u64) -> u64 {
    let (count, shift) = metaslabs(partition);
    (count << shift).saturating_mul(devices)
}

/// The room the datasets of a new pool of `devices` top-level devices,
/// each on a partition of `partition` bytes, have between them, as its
/// root dataset says it right after creation, `used` and `available`
/// together; what a headroom is a share of
/// ([`atomos_hardware::headroom::bytes`]). The pool's size
/// ([`pool_size`]) less its slop, which zfs(4) and zpoolprops(7) keep from
/// every write: `spa_slop_shift`'s fraction -- a thirty-second -- rounded
/// down, of the pool's space without the metaslab zfs(4) gives the intent
/// log on each device of more than `zfs_embedded_slog_min_ms`; and, as
/// OpenZFS shows (`data/openzfs/new-pools.txt`) and the rendered zfs(4)
/// names no parameter for, never less than 128 MiB, never more than
/// 128 GiB and never more than half the pool's size. The intent log's
/// metaslabs are a part of the room up to half the slop, and only that
/// far (`data/openzfs/new-pools.txt`): beyond it, which only the most slop
/// leaves, the room is the pool's size less them and less half the most
/// slop. Of up to 64 devices, the most a pool has, the room grows with the
/// partition up to 2 PiB a device; past it, where the metaslabs grow
/// beyond `zfs_vdev_max_ms_shift` for `zfs_vdev_ms_count_limit`, it may
/// fall at each doubling of them, by as much as the intent log's metaslabs
/// grow -- and so it may of more devices where their metaslabs first grow
/// past 512 MiB. `least_holding` may try a partition past 2 PiB a device,
/// but its answer can be other than the least only for datasets that
/// reserve more than a pool of 2 PiB a device holds; it then holds them
/// still. Saturates where no `u64` says it.
#[must_use]
pub fn pool_room(partition: u64, devices: u64) -> u64 {
    let (count, shift) = metaslabs(partition);
    // Worked out in 128 bits, so that what no `u64` says is cut once, at
    // the end.
    let devices = u128::from(devices);
    let size = u128::from(count << shift) * devices;
    let logs = (u128::from(count > EMBEDDED_SLOG_MIN_MS) << shift) * devices;
    let slop = ((size - logs) >> SLOP_SHIFT)
        .clamp(u128::from(LEAST_SLOP), u128::from(MOST_SLOP))
        .min(size / 2);
    let room = (size - slop).saturating_sub(logs.saturating_sub(slop / 2));
    u64::try_from(room).unwrap_or(u64::MAX)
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
    // what a pool holds grows with its partitions up to 2 PiB a device.
    // Past it, where it may fall at a doubling of the metaslabs
    // ([`pool_room`]), the partition found holds but may not be the least.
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
    /// -- and whatever holds it: the journal's (Q-136), the diagnostic
    /// record's where the image raises detail (decision 0352), a cluster member's
    /// k3s's (decision 0148), each place the machine's services keep state
    /// in (decision 0094), and each service of the project's (M3.22). The
    /// one list both the datasets and the check of a service's state
    /// directory ([`Self::state_directories_beside`]) are read from.
    #[must_use]
    pub fn kept(&self) -> Vec<Kept<'_>> {
        let mut out = vec![Kept::Journal];
        if self.diagnostics.is_some() {
            out.push(Kept::Record);
        }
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
    /// The diagnostic record's, journald's namespace `atomos-record`, where
    /// the image raises detail (decision 0352).
    Record,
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
            Self::Record => Cow::Borrowed(super::journal::RECORD_DIRECTORY),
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
            // own. The diagnostic record is personal detail, kept on the
            // machine for its days alone (decision 0352): a backup would
            // keep it for the backups'.
            Self::Place(_) | Self::Record => false,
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
            Self::Record => (
                super::journal::RECORD_DATASET,
                true,
                // Its journald listens from the start, as the journal's.
                Key::Early,
                Owner {
                    user: "root",
                    group: super::journal::GROUP,
                    mode: 0o2755,
                },
                format!(
                    "The diagnostic record, in a dataset of its own on the pool {on} (decision \
                     0352)"
                ),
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
        self.datasets_by_kind()
            .into_iter()
            .filter(|(kept, one)| one.pool.name.value == pool && kept.is_none_or(Kept::sent))
            .map(|(_, one)| (one.name, one.path))
            .collect()
    }

    /// The pool whose early key opens the datasets needed before the vault
    /// is (Q-399): the first, where it is encrypted. None where it is not,
    /// or where there is none.
    #[must_use]
    pub fn early_key_pool(&self) -> Option<&Pool> {
        self.journal_pool().filter(|pool| pool.is_encrypted())
    }

    /// The datasets of the state pool that keep room of their own (Q-287),
    /// as ZFS names them, and how much: the journal's, none of its own here,
    /// which the machine sizes by the pool, [`atomos_journal::room::reservation`]
    /// (decision 0100: no field) -- the diagnostic record's where the image
    /// raises detail, [`super::journal::RECORD_ROOM`] (decision 0352), the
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
        if self.diagnostics.is_some() {
            out.push((
                dataset(name, super::journal::RECORD_DATASET),
                Some(super::journal::RECORD_ROOM),
            ));
        }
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

    /// The datasets of the state pool bounded by a quota of their own, as
    /// ZFS names them, and how much: the diagnostic record's, where the
    /// image raises detail (decision 0352), at its room. None without a
    /// pool.
    #[must_use]
    pub fn bounded(&self) -> Vec<(String, u64)> {
        self.journal_pool()
            .filter(|_| self.diagnostics.is_some())
            .map(|pool| {
                (
                    dataset(&pool.name.value, super::journal::RECORD_DATASET),
                    super::journal::RECORD_ROOM,
                )
            })
            .into_iter()
            .collect()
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
    /// journal's, the diagnostic record's where the image raises detail,
    /// each place the services keep state in (decision 0094), and the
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
        if self.diagnostics.is_some() {
            out.push(dataset(name, super::journal::RECORD_DATASET));
        }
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
        KEYRING_RESERVATION, MODELLED_OPENZFS, hides_the_system, least_holding, metaslabs,
        pool_room, pool_size, reservable,
    };
    use crate::state::LEAST_ROOM;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    /// What a device's labels and boot block take, as the ZFS On-Disk
    /// Specification lays them: four labels of 256 KiB and 3.5 MiB.
    const LABELS: u64 = 4 * (MIB / 4) + 3 * MIB + MIB / 2;

    /// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: specification.
    ///
    /// A small device's metaslabs: zfs(4)'s `zfs_vdev_min_ms_count`, 16,
    /// under its default lower limit of 512 MiB, in what the labels and the
    /// boot block leave -- but, as OpenZFS showed
    /// (`data/openzfs/new-pools.txt`), none below 16 MiB, however few that
    /// leaves.
    #[test]
    fn a_small_device_has_sixteen_metaslabs_at_least_and_none_below_16_mib() {
        // 64 MiB after the labels: 4 metaslabs of 16 MiB, not 16 of 4 MiB.
        assert_eq!(pool_size(64 * MIB + LABELS, 1), 64 * MIB);
        assert_eq!(pool_size(64 * MIB + LABELS - 1, 1), 48 * MIB);
        // Less than one metaslab of 16 MiB after the labels: none.
        assert_eq!(pool_size(16 * MIB + LABELS, 1), 16 * MIB);
        assert_eq!(pool_size(16 * MIB + LABELS - 1, 1), 0);
        // From 256 MiB after the labels, 16 metaslabs of 16 MiB or more.
        assert_eq!(pool_size(256 * MIB + LABELS - 1, 1), 15 * 16 * MIB);
        assert_eq!(pool_size(256 * MIB + LABELS, 1), 256 * MIB);
        // 512 MiB: 507.5 MiB after the labels, 31 metaslabs of 16 MiB; a
        // stripe's every device's.
        assert_eq!(pool_size(512 * MIB, 1), 496 * MIB);
        assert_eq!(pool_size(512 * MIB, 2), 992 * MIB);
        // Below 8 GiB after the labels, a metaslab under the default lower
        // limit; from there on, 512 MiB.
        assert_eq!(pool_size(8 * GIB + LABELS - 1, 1), 31 * 256 * MIB);
        assert_eq!(pool_size(8 * GIB + LABELS, 1), 8 * GIB);
    }

    /// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: specification.
    ///
    /// A larger device's metaslabs: aimed at zfs(4)'s
    /// `zfs_vdev_default_ms_count`, 200 -- at most that many, of the
    /// smallest metaslab that gives no more, as OpenZFS showed
    /// (`data/openzfs/new-pools.txt`) -- each of its
    /// `zfs_vdev_default_ms_shift` (512 MiB) to `zfs_vdev_max_ms_shift`
    /// (16 GiB), never more than `zfs_vdev_ms_count_limit`, 131072.
    #[test]
    fn a_device_s_metaslabs_are_aimed_at_two_hundred_within_their_limits() {
        // Up to 200 metaslabs of 512 MiB; at the room of a 201st, 1 GiB:
        // 101 of them, not 203 of 512 MiB.
        assert_eq!(pool_size(100 * GIB + LABELS - 1, 1), 199 * 512 * MIB);
        assert_eq!(pool_size(100 * GIB + LABELS, 1), 100 * GIB);
        assert_eq!(pool_size(201 * 512 * MIB + LABELS - 1, 1), 100 * GIB);
        assert_eq!(pool_size(203 * 512 * MIB + LABELS, 1), 101 * GIB);
        // Past 1608 GiB, no metaslab above 16 GiB: 401 of them, not 200 of
        // 32 GiB.
        assert_eq!(pool_size(6416 * GIB + LABELS, 1), 6416 * GIB);
        // 131072 metaslabs of 16 GiB at most; a 131073rd's room makes them
        // 65536 of 32 GiB, the default upper limit giving way.
        let limit = 131_072 * 16 * GIB;
        assert_eq!(pool_size(limit + LABELS - 1, 1), limit - 16 * GIB);
        assert_eq!(pool_size(limit + LABELS, 1), limit);
        assert_eq!(pool_size(limit + 16 * GIB + LABELS, 1), limit);
        assert_eq!(pool_size(limit + 32 * GIB + LABELS, 1), limit + 32 * GIB);
    }

    /// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: specification.
    ///
    /// A device past zfs(4)'s `zfs_vdev_ms_count_limit` metaslabs of
    /// `zfs_vdev_max_ms_shift`, a default upper limit, has larger
    /// metaslabs, and is the pool's nearly whole: of 4 EiB, all but one
    /// metaslab of 32 TiB, its room less that of its intent log's past half
    /// the most slop.
    #[test]
    fn a_very_large_device_is_nearly_all_pool() {
        let partition: u64 = 1 << 62;
        let size = pool_size(partition, 1);
        assert_eq!(size, partition - (1 << 45));
        assert!(size > partition / 100 * 99);
        assert_eq!(pool_room(partition, 1), size - (1 << 45) - 64 * GIB);
        assert!(pool_room(partition, 1) > partition / 100 * 99);
    }

    /// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: reference
    /// (OpenZFS 2.4.5's behaviour, data/openzfs/new-pools.txt).
    ///
    /// Of metaslabs of 512 MiB a device has 200 where they fit; of 1 GiB or
    /// more, 199 at most: room for 200 of 1 GiB is 100 of 2 GiB, whose
    /// intent log's metaslab is the larger one.
    #[test]
    fn a_device_s_metaslabs_of_a_gibibyte_or_more_are_199_at_most() {
        assert_eq!(pool_size(100 * GIB + LABELS, 1), 100 * GIB);
        assert_eq!(pool_room(100 * GIB + LABELS, 1), 100 * GIB - 199 * 16 * MIB);
        assert_eq!(pool_size(200 * GIB + LABELS, 1), 200 * GIB);
        assert_eq!(pool_room(200 * GIB + LABELS, 1), 200 * GIB - 99 * 64 * MIB);
    }

    /// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: specification.
    ///
    /// The datasets' room: the pool's size less its slop, a thirty-second
    /// (zfs(4)'s `spa_slop_shift`) of the size without the metaslab zfs(4)
    /// gives the intent log on a device of more than
    /// `zfs_embedded_slog_min_ms`, 64 -- and, as OpenZFS showed
    /// (`data/openzfs/new-pools.txt`), no less than 128 MiB, no more than
    /// 128 GiB and no more than half the size.
    #[test]
    fn the_datasets_have_the_pool_less_its_slop() {
        // 496 MiB: a thirty-second is 15.5 MiB, the least slop 128 MiB.
        assert_eq!(pool_room(512 * MIB, 1), 368 * MIB);
        assert_eq!(pool_room(512 * MIB, 2), 864 * MIB);
        // 4 GiB: a thirty-second is the least slop.
        assert_eq!(pool_size(4 * GIB + LABELS, 1), 4 * GIB);
        assert_eq!(pool_room(4 * GIB + LABELS, 1), 4 * GIB - 128 * MIB);
        // 64 MiB: half of it is less than the least slop.
        assert_eq!(pool_room(64 * MIB + LABELS, 1), 32 * MIB);
        // 63 and 64 metaslabs of 512 MiB: no log, a thirty-second of all.
        assert_eq!(
            pool_room(63 * 512 * MIB + LABELS, 1),
            63 * 512 * MIB - 63 * 16 * MIB
        );
        assert_eq!(pool_room(32 * GIB + LABELS, 1), 31 * GIB);
        // 65: one is the log's, which the slop is no share of, and which is
        // no less the room's.
        let sixty_five = 65 * 512 * MIB;
        assert_eq!(pool_size(sixty_five + LABELS, 1), sixty_five);
        assert_eq!(pool_room(sixty_five + LABELS, 1), sixty_five - GIB);
        assert_eq!(pool_room(sixty_five + LABELS, 3), 3 * sixty_five - 3 * GIB);
        // 10 TiB: a thirty-second is past the most slop, 128 GiB.
        let ten = 10 << 40;
        assert_eq!(pool_size(ten + LABELS, 1), ten);
        assert_eq!(pool_room(ten + LABELS, 1), ten - 128 * GIB);
        // Five such: their logs' 80 GiB are past half the most slop, and
        // the room's only up to it.
        assert_eq!(pool_room(ten + LABELS, 5), 5 * ten - 80 * GIB - 64 * GIB);
        assert_eq!(pool_room(ten + LABELS, 4), 4 * ten - 128 * GIB);
    }

    /// What OpenZFS said of new pools, measured in a test guest by
    /// atomos-cli's `new_pools::` QEMU test: a comment's lines, the
    /// release's line `openzfs <release>`, and a line each pool
    /// `pool <partition> <devices> size <bytes> used <bytes> available
    /// <bytes>`.
    const OPENZFS_SAID: &str = include_str!("../../../data/openzfs/new-pools.txt");

    /// The release `said` names, and each of its lines the model differs
    /// from, or that is of neither form or holds a word that is no number,
    /// said as the test that fails on it says it.
    fn differing_from(said: &str) -> (Option<&str>, Vec<String>) {
        let mut release = None;
        let mut differing = Vec::new();
        for line in said.lines().filter(|line| !line.starts_with('#')) {
            let words: Vec<&str> = line.split(' ').collect();
            match words[..] {
                ["openzfs", said] => release = Some(said),
                [
                    "pool",
                    partition,
                    devices,
                    "size",
                    size,
                    "used",
                    used,
                    "available",
                    available,
                ] => {
                    let numbers = [partition, devices, size, used, available]
                        .map(|word| word.parse::<u64>().ok());
                    let [
                        Some(partition),
                        Some(devices),
                        Some(size),
                        Some(used),
                        Some(available),
                    ] = numbers
                    else {
                        differing.push(format!("{line}: a word is no number"));
                        continue;
                    };
                    let room = used.saturating_add(available);
                    let modelled = (pool_size(partition, devices), pool_room(partition, devices));
                    if modelled != (size, room) {
                        differing.push(format!(
                            "{line}: OpenZFS's size {size} and room {room}, the model's {} and {}",
                            modelled.0, modelled.1
                        ));
                    }
                }
                _ => differing.push(format!("{line}: a line of neither form")),
            }
        }
        (release, differing)
    }

    /// Verifies: REQ-STORAGE-316. Technique: equivalence partitioning, a
    /// pool the model agrees with, one it differs from, a word that is no
    /// number and a line of neither form. Oracle: specification (the
    /// golden's header).
    #[test]
    fn a_pool_the_model_differs_from_is_said() {
        let (release, differing) = differing_from(
            "# a comment\n\
             openzfs 9.9\n\
             pool 1 1 size 0 used 0 available 0\n\
             pool 1 1 size 1 used 0 available 0\n\
             pool x 1 size 0 used 0 available 0\n\
             zpool 1\n",
        );
        assert_eq!(release, Some("9.9"));
        assert_eq!(
            differing,
            [
                "pool 1 1 size 1 used 0 available 0: OpenZFS's size 1 and room 0, \
                 the model's 0 and 0",
                "pool x 1 size 0 used 0 available 0: a word is no number",
                "zpool 1: a line of neither form",
            ]
        );
    }

    /// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: reference
    /// (OpenZFS 2.4.5's answers, kept in data/openzfs/new-pools.txt).
    ///
    /// For every pool OpenZFS was asked to create, the size `zpool get`
    /// said is the model's [`pool_size`], and its root dataset's `used`
    /// and `available` together are the model's [`pool_room`]; the
    /// release that said them is the one the model names. Every line that
    /// differs is said before the test fails.
    #[test]
    fn a_new_pool_s_size_and_room_are_what_openzfs_said_of_it() {
        let (release, differing) = differing_from(OPENZFS_SAID);
        assert_eq!(
            release,
            Some(MODELLED_OPENZFS),
            "the release that was asked"
        );
        assert!(
            differing.is_empty(),
            "the model differs from OpenZFS:\n{}",
            differing.join("\n")
        );
    }

    /// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: invariant.
    ///
    /// Each of the model's steps up to 2 PiB a device -- the least
    /// metaslab, the least metaslab count, the least slop, the default
    /// lower limit, the intent log, the aim of 200, the upper limit, the
    /// most slop -- is one where a larger partition still has as much as a
    /// smaller, of as many devices as a pool may have. At the step past it,
    /// where the metaslabs first grow for `zfs_vdev_ms_count_limit`, the
    /// size still does not fall of any count of devices, nor the room of
    /// one or two, whose intent logs stay within half the most slop; of 64
    /// it may ([`super::pool_room`]).
    #[test]
    fn a_pool_s_size_and_room_never_shrink_at_a_step_of_the_model() {
        for step in [
            16 * MIB,
            256 * MIB,
            4 * GIB,
            8 * GIB,
            32 * GIB,
            65 * 512 * MIB,
            201 * 512 * MIB,
            1608 * GIB,
            4096 * GIB,
        ] {
            for devices in [1, 2, 64] {
                let (below, at) = (step + LABELS - 1, step + LABELS);
                assert!(
                    pool_size(below, devices) <= pool_size(at, devices),
                    "{step}"
                );
                assert!(
                    pool_room(below, devices) <= pool_room(at, devices),
                    "{step}"
                );
            }
        }
        let past = 131_073 * 16 * GIB + LABELS;
        assert_eq!(metaslabs(past - 1), (131_072, 34));
        assert_eq!(metaslabs(past), (65_536, 35));
        for devices in [1, 2, 3, 64] {
            assert!(
                pool_size(past - 1, devices) <= pool_size(past, devices),
                "{devices}"
            );
        }
        for devices in [1, 2] {
            assert!(
                pool_room(past - 1, devices) <= pool_room(past, devices),
                "{devices}"
            );
        }
    }

    /// Verifies: REQ-STORAGE-316. Technique: boundary. Oracle: invariant.
    ///
    /// No partition and no count of devices makes the model panic: what no
    /// `u64` says saturates, and nothing of a partition the labels fill is
    /// the pool's.
    #[test]
    fn a_pool_s_size_and_room_are_said_of_every_partition_and_count() {
        for partition in [0, LABELS] {
            assert_eq!(pool_size(partition, 64), 0);
            assert_eq!(pool_room(partition, 64), 0);
        }
        assert_eq!(pool_size(512 * MIB, 0), 0);
        assert_eq!(pool_room(512 * MIB, 0), 0);
        assert_eq!(pool_size(u64::MAX, u64::MAX), u64::MAX);
        assert_eq!(pool_room(u64::MAX, u64::MAX), u64::MAX);
        // The largest device: 131071 metaslabs of 128 TiB, its log's one
        // past half the most slop.
        let metaslab: u64 = 1 << 47;
        assert_eq!(pool_size(u64::MAX, 1), 131_071 * metaslab);
        assert_eq!(pool_room(u64::MAX, 1), 131_070 * metaslab - 64 * GIB);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-STORAGE-316. Technique: property. Oracle: invariant.
        ///
        /// Over every partition up to 2 PiB, the room never falls as the
        /// partition grows, of as many devices as a pool may have: what the
        /// search for the least partition ([`least_holding`]) stands on,
        /// past the range of its own property too. Past 2 PiB, where the
        /// metaslabs grow for `zfs_vdev_ms_count_limit`, it may
        /// ([`super::pool_room`]): the search may try a partition there,
        /// but its answer can be other than the least only for datasets
        /// that reserve more than a pool of 2 PiB a device holds.
        #[test]
        fn a_larger_partition_never_has_less_room(
            smaller in 0u64..=(2 << 50),
            more in 0u64..=(2 << 50),
            devices in 1u64..=64,
        ) {
            let larger = (smaller + more).min(2 << 50);
            prop_assert!(pool_room(smaller, devices) <= pool_room(larger, devices));
        }

        /// Verifies: REQ-STORAGE-316. Technique: property. Oracle: invariant.
        ///
        /// Over every partition a `u64` says, the pool's size never falls
        /// as the partition grows, of any count of devices: past 2 PiB a
        /// device its metaslabs grow, but hold the same bytes at each
        /// doubling.
        #[test]
        fn a_larger_partition_never_makes_a_smaller_pool(
            smaller: u64,
            more: u64,
            devices: u64,
        ) {
            let larger = smaller.saturating_add(more);
            prop_assert!(pool_size(smaller, devices) <= pool_size(larger, devices));
        }
    }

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

    #[test]
    fn a_pool_s_room_is_counted_by_its_layout() {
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

    /// Verifies: REQ-CLUSTER-322. Technique: state transition -- a
    /// machine without a seat, and with its seat laid. Oracle: the
    /// coordinator's ruling 1 on the review of sitesgroup, decision 2 (a):
    /// the member's state, whose counter counts its machine's starts and
    /// not its content, is kept out of every restore path -- a place of the
    /// machine's own state, never sent to the hub its restore takes copies
    /// from.
    #[test]
    fn the_sites_member_s_state_is_kept_on_its_pool_and_never_sent_to_be_restored() {
        use crate::project::sitesgroup::{Seat, Seated, SitesGroup};
        let member = |config: &crate::schema::Config| {
            config
                .kept()
                .into_iter()
                .any(|kept| kept == super::Kept::Place(&crate::state::SITES_MEMBER))
        };
        let sent = |config: &crate::schema::Config| {
            config.backed_up("data").iter().any(|(name, path)| {
                name.contains("atomos-sites-member") || path.contains("atomos-sites-member")
            })
        };
        let mut seated = config(true);
        assert!(!member(&seated) && !sent(&seated), "no seat, no place");
        seated.sites_group = Some(SitesGroup {
            machine: "gw".to_owned(),
            seat: Seat::Member,
            seats: vec![Seated {
                machine: "gw".to_owned(),
                site: "berlin".to_owned(),
                seat: Seat::Member,
                addresses: vec![std::net::IpAddr::from([10, 0, 0, 1])],
            }],
            laid: true,
        });
        assert!(member(&seated), "the seat's place kept on its pool");
        assert!(!sent(&seated), "and never sent to be restored");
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
