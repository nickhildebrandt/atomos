// SPDX-License-Identifier: Apache-2.0

//! The configuration's pairwise variants (round 14, analysis A1): each block
//! of the schema a factor, each with the levels a configuration may take it
//! at, and [`rows`] of them that between them hold every pair of levels of
//! every two factors -- far fewer than every combination, and every
//! interaction of two blocks in one.
//!
//! Every row is one a build takes: two levels the schema refuses together
//! are apart, in no row, and each pair of them is [`apart`], a variant of
//! its own with what its refusal says. A level brings what it names and no
//! other level has to -- a network, a resolver, a vault, a pool's size -- so
//! that what is left to disagree is what the levels themselves say.
//!
//! A block the factors do not vary says why in [`NOT_VARIED`]; a test holds
//! the two lists to the schema's blocks. Built in process by
//! `atomos-modules`' tests and booted by `atomos-cli`'s; the table is here,
//! the harness's, so that both build the same.
//!
//! The same table is the seed of the exploration's drawer of valid
//! projects ([`drawn`], roadmap M0.25, assurance-r8): every factor at a
//! level a seed draws, never two levels apart, and then what the table
//! writes at one value drawn across what `validate` states of it -- a
//! pool's name, disks and survival, size, encryption and datasets, the
//! networks' VLANs -- each condition said beside its fields, which a test
//! holds to the schema registry's; so that a drawn project is valid by
//! construction and a refusal is a find. Each protective rule of
//! `validate` is broken in a part of its domain the seed draws
//! ([`Drawn::breached`]), refused at the line that breaks it. One drawer
//! for the rows and the draws, never two.
//!
//! A variant is written as a person writes a machine (Q-271): the project of
//! the one machine it is, whose file declares its networks, its site and its
//! domain, and the machine's file, which says what it is on each network and
//! everything else it is and does.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::pairwise::{self, Pair, Unfitted};
use crate::simulation::Draws;

/// The project file's name, as `atomos_config::project::FILE` says it: the
/// harness depends on no crate whose tests it serves.
const PROJECT_FILE: &str = "atomos.project.yaml";

/// One variant: its levels, by name, and the two files they write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    /// Each factor's level, `factor=level`, in the factors' order.
    pub levels: String,
    /// The variant's name: its project's, and its one machine's.
    pub name: String,
    /// The project's file, `atomos.project.yaml`: its name, its domain, its
    /// site and its networks, and its one machine.
    pub project: String,
    /// The machine's file, `<name>.atomos.yaml`.
    pub machine: String,
}

impl Variant {
    /// The machine's file's name, `<name>.atomos.yaml`, as its entry in the
    /// project names it.
    #[must_use]
    pub fn file(&self) -> String {
        format!("{}.atomos.yaml", self.name)
    }

    /// The variant written into the directory `at`, made where it is not:
    /// its project's file and its machine's. Answers the machine's, which a
    /// command reads.
    ///
    /// # Panics
    ///
    /// Where the directory or a file cannot be written.
    #[must_use]
    pub fn write(&self, at: &Path) -> PathBuf {
        std::fs::create_dir_all(at).expect("a directory for the project");
        std::fs::write(at.join(PROJECT_FILE), &self.project).expect("the project's file");
        let machine = at.join(self.file());
        std::fs::write(&machine, &self.machine).expect("the machine's file");
        machine
    }
}

/// Two levels the schema refuses together, in a variant of their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The two, `factor=level factor=level`.
    pub pair: String,
    /// The variant: every factor's first level but these, and those the
    /// refusal needs beside them.
    pub variant: Variant,
    /// What the refusal says, in part.
    pub says: &'static str,
}

/// Every row's variant, named `v0`, `v1` and on: the rows that hold every
/// two levels, and after them a machine that provides nothing -- the first
/// row, no network served and its identity written -- the one kind of
/// machine whose `sleep` is a choice (Q-465), which no pair of levels
/// alone makes.
///
/// # Panics
///
/// Where the table's pairs apart leave a pair of levels in no variant --
/// most often two pairs apart that imply a third the table's list of pairs
/// apart does not name -- every such pair said by its factors' and levels'
/// names.
#[must_use]
pub fn rows() -> Vec<Variant> {
    let levels: Vec<usize> = FACTORS.iter().map(|factor| factor.levels.len()).collect();
    let made = pairwise::rows(&levels, &apart_by_index);
    let mut rows = made.unwrap_or_else(|error| panic!("{}", unfitted(&error)));
    let mut idle = vec![0; FACTORS.len()];
    for (factor, level) in [("networks:served", "none"), ("identity", "written")] {
        let (index, at) = level_of(factor, level);
        idle[index] = at;
    }
    rows.push(idle);
    rows.iter()
        .enumerate()
        .map(|(index, row)| drafted(row, &format!("v{index}")))
        .collect()
}

/// Which of the [`rows`] a run boots (round 14's A1, Q-189).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Booting {
    /// Every row: the release tier's, which leaves nothing out.
    Every,
    /// The row of the day `n` days after the epoch: the days counted
    /// through the rows, so that as many days in a row as there are rows
    /// boot each row once -- a merge's, which boots one.
    OfTheDay(usize),
}

/// The [`rows`] a run boots, in their order: those `booting` takes, and
/// beside them each that `asked` names -- a variant asked for again by its
/// test's name, or the day's, listed before midnight and run by its name
/// after it, which the next day's choice would leave out.
#[must_use]
pub fn booted(booting: Booting, asked: impl Fn(&Variant) -> bool) -> Vec<Variant> {
    let rows = rows();
    let of_the_day = match booting {
        Booting::Every => None,
        Booting::OfTheDay(day) => day.checked_rem(rows.len()),
    };
    rows.into_iter()
        .enumerate()
        .filter(|(index, variant)| {
            booting == Booting::Every || of_the_day == Some(*index) || asked(variant)
        })
        .map(|(_, variant)| variant)
        .collect()
}

/// Every two levels apart, each in its variant, named `apart`.
///
/// # Panics
///
/// Where the table names a factor or a level it does not have.
#[must_use]
pub fn apart() -> Vec<Refusal> {
    APART
        .iter()
        .map(|each| {
            let mut row = vec![0; FACTORS.len()];
            for (factor, level) in each.with.iter().chain(&each.pair) {
                let (index, at) = level_of(factor, level);
                row[index] = at;
            }
            let [(fa, la), (fb, lb)] = each.pair;
            Refusal {
                pair: format!("{fa}={la} {fb}={lb}"),
                variant: drafted(&row, "apart"),
                says: each.says,
            }
        })
        .collect()
}

/// A variant drawn ([`drawn`]): its levels, each factor's, and the
/// configuration they write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawn {
    /// Each factor's level, by its index, in the factors' order.
    row: Vec<usize>,
    /// The configuration, being written: the levels' and the stated
    /// conditions' draws, before what they need is filled in.
    draft: Draft,
    /// What the stated conditions drew ([`STATED`]): each dimension and its
    /// value.
    stated: Vec<(&'static str, String)>,
    /// The variant they write.
    variant: Variant,
}

impl Drawn {
    /// The variant the levels write.
    #[must_use]
    pub fn variant(&self) -> &Variant {
        &self.variant
    }

    /// What the conditions `validate` states drew beyond the levels: each
    /// dimension -- `pools`, `disks`, `survives`, `longest-pool-name`,
    /// `encrypted`, `datasets`, `vlans` -- and its value, where it drew one.
    /// `disks`, `survives` and `datasets` say one value for each pool in
    /// order, joined by `+`; `survives` says `-` for a pool that writes
    /// none and survives the table's number.
    #[must_use]
    pub fn stated(&self, dimension: &str) -> Option<&str> {
        self.stated
            .iter()
            .find(|(drawn, _)| *drawn == dimension)
            .map(|(_, value)| value.as_str())
    }

    /// The level drawn of the factor `factor`, by its name.
    ///
    /// # Panics
    ///
    /// Where no factor is so named.
    #[must_use]
    pub fn level(&self, factor: &str) -> &'static str {
        let index = FACTORS
            .iter()
            .position(|each| each.name == factor)
            .unwrap_or_else(|| panic!("no factor {factor}"));
        FACTORS[index].levels[self.row[index]].0
    }

    /// The same levels, a protective rule of `validate` -- drawn among
    /// those the table breaks -- broken beside them in a part of its domain
    /// drawn, named `name`.
    ///
    /// # Panics
    ///
    /// Where a rule of the table writes no lines it says break it: a
    /// mistake of the table.
    #[must_use]
    pub fn breached(&self, draws: &mut Draws, name: &str) -> Breach {
        let rule = &BREACHES[draws.below(BREACHES.len())];
        let mut draft = self.draft.clone();
        let part = (rule.apply)(&mut draft, draws);
        let (project, machine) = draft.written(name);
        let line = rule.broken_at(&machine);
        Breach {
            rule: rule.name,
            says: rule.says,
            part,
            variant: Variant {
                levels: format!("{} {}=broken", self.variant.levels, rule.name),
                name: name.to_owned(),
                project,
                machine,
            },
            at: rule.at,
            line,
        }
    }
}

/// A variant drawn from `draws`, named `name` (the exploration's generator
/// of valid projects, roadmap M0.25; assurance-r8): its seed of levels
/// first -- every factor at a level drawn, each as likely as the others,
/// the whole row drawn again until no two of its levels are apart
/// ([`apart`]), the table the [`rows`] are made from, so that whatever a
/// drawn variant needs a row's level brings it -- and then the values the
/// table writes at one value drawn across what `validate` states of them
/// ([`conditions`]): a pool's name, its disks and what it survives, its
/// size, its encryption, its datasets, the networks' VLANs.
#[must_use]
pub fn drawn(draws: &mut Draws, name: &str) -> Drawn {
    loop {
        let row: Vec<usize> = FACTORS
            .iter()
            .map(|factor| draws.below(factor.levels.len()))
            .collect();
        let refused = (0..row.len()).any(|earlier| {
            (earlier + 1..row.len()).any(|later| {
                Pair::of(
                    pairwise::Level {
                        factor: earlier,
                        level: row[earlier],
                    },
                    pairwise::Level {
                        factor: later,
                        level: row[later],
                    },
                )
                .is_some_and(apart_by_index)
            })
        });
        if !refused {
            let mut draft = Draft::default();
            let levels = levelled(&row, &mut draft);
            let mut stated = Vec::new();
            for condition in STATED {
                stated.extend((condition.draw)(&mut draft, draws));
            }
            let said: Vec<String> = stated
                .iter()
                .map(|(dimension, value)| format!("{dimension}={value}"))
                .collect();
            // A block drawn again is said as drawn, its factor's level no
            // longer what the variant holds.
            let mut levels = levels;
            for (index, factor) in FACTORS.iter().enumerate() {
                if stated
                    .iter()
                    .any(|(dimension, _)| *dimension == factor.name)
                {
                    let piece = format!("{}={}", factor.name, factor.levels[row[index]].0);
                    levels = levels.replacen(&format!("{piece} "), "", 1);
                }
            }
            let (project, machine) = draft.clone().written(name);
            let variant = Variant {
                levels: if said.is_empty() {
                    levels
                } else {
                    format!("{levels} {}", said.join(" "))
                },
                name: name.to_owned(),
                project,
                machine,
            };
            return Drawn {
                row,
                draft,
                stated,
                variant,
            };
        }
    }
}

/// A protective rule of `validate` broken ([`Drawn::breached`]): the rule,
/// what its refusal says, the part of its domain drawn, the variant that
/// breaks it, and the line of its machine's file it is broken at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breach {
    /// The rule, as `atomos-config`'s coherence names its function.
    pub rule: &'static str,
    /// What its refusal says, among the rest.
    pub says: &'static str,
    /// The part of its domain drawn: each dimension and what was drawn of
    /// it.
    pub part: Vec<(&'static str, String)>,
    /// The variant that breaks it.
    pub variant: Variant,
    /// The lines of the machine's file that break it, whole and in a row:
    /// its refusal names the last.
    pub at: &'static [&'static str],
    /// The line of the machine's file, as the breach wrote it, it is
    /// broken at, from one.
    pub line: usize,
}

impl Breach {
    /// The line it is broken at in `machine`, the machine's file as a
    /// command read it -- its choices written in, lines it may have moved
    /// down -- from one: none where the lines that break it are not there.
    #[must_use]
    pub fn line_in(&self, machine: &str) -> Option<usize> {
        line_of(self.at, machine)
    }
}

/// The line, from one, of the last of `at`, the lines found whole and in
/// a row in `text`, at their first place.
fn line_of(at: &[&str], text: &str) -> Option<usize> {
    let lines: Vec<&str> = text.lines().collect();
    lines
        .windows(at.len())
        .position(|window| window == at)
        .map(|index| index + at.len())
}

/// A protective rule of `validate` and how a variant breaks it: what a
/// draft is given to break it, and each dimension of its domain drawn.
struct Breaking {
    name: &'static str,
    says: &'static str,
    /// The lines of the machine's file the rule is broken at, whole and
    /// in a row: its refusal names the last.
    at: &'static [&'static str],
    apply: fn(&mut Draft, &mut Draws) -> Vec<(&'static str, String)>,
}

impl Breaking {
    /// The line of `machine` the rule is broken at: the last of its `at`.
    ///
    /// # Panics
    ///
    /// Where `machine` holds no `at`: a mistake of the table.
    fn broken_at(&self, machine: &str) -> usize {
        line_of(self.at, machine).unwrap_or_else(|| panic!("{} writes no {:?}", self.name, self.at))
    }
}

/// The ports a breaking route is drawn with: none -- every port --, or one
/// or two of TCP's and UDP's (the protective rule weakened for routes that
/// name ports passed every process of the drill: assurance-r2's F4).
const BREACHING_PORTS: &[&str] = &["", "tcp/22", "udp/53", "tcp/443, udp/443", "tcp/8080"];

/// An SSH key a breach grants: an Ed25519 key's form, the pairwise
/// variants' own.
const A_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse";

/// Every protective rule of `validate` a variant breaks, each in its
/// domain: the internet reaches services, never a network (Q-336,
/// `no_route_comes_from_the_internet`); and an account a service runs as
/// is no way in (`a_service_user_has_no_way_in`). A route's domain is of
/// one family: a network a route names is one atomos routes, IPv4 alone
/// (Q-570); SSH's spans both, as a network somebody else runs may carry
/// IPv6. Every other protective rule of the coherence modules is the
/// roadmap's remainder, each named there (M0.25).
const BREACHES: &[Breaking] = &[
    Breaking {
        name: "no_route_comes_from_the_internet",
        says: "which is a network the internet reaches into",
        at: &["    - from: wan"],
        apply: |d, draws| {
            // Into any network the machine is on but the internet's own: the
            // served, a tagged one, a tunnel's, a joined radio's.
            let mut into = vec!["lan"];
            for network in ["guests", "vpn", "shop"] {
                if d.networks
                    .iter()
                    .any(|item| item.starts_with(&format!("  - network: {network}\n")))
                {
                    into.push(network);
                }
            }
            let to = into[draws.below(into.len())];
            let ports = BREACHING_PORTS[draws.below(BREACHING_PORTS.len())];
            d.routes.push(if ports.is_empty() {
                format!("    - from: wan\n      to: {to}\n")
            } else {
                format!("    - from: wan\n      to: {to}\n      ports: [{ports}]\n")
            });
            d.needs.insert("lan");
            d.needs.insert("wan");
            vec![
                ("to", to.to_owned()),
                (
                    "ports",
                    if ports.is_empty() {
                        "every".to_owned()
                    } else {
                        ports.to_owned()
                    },
                ),
            ]
        },
    },
    Breaking {
        name: "a_service_user_has_no_way_in",
        says: "is a service user and is granted SSH access",
        at: &["  - name: svc", "    service: true"],
        apply: |d, draws| {
            d.users.push("  - name: svc\n    service: true\n".into());
            let grant = format!("    - user: svc\n      keys:\n        - {A_KEY} svc@laptop\n");
            // Beside the person the machine grants already, where it grants
            // one, or alone, reached from the network the machine serves,
            // from the internet's, or from somebody else's it joins -- the
            // one family of networks where IPv6 may be on beside IPv4
            // (Q-570, A-6); atomos serves and routes IPv4 alone.
            let beside = d.top.iter_mut().find(|block| block.starts_with("ssh:"));
            let from = if let Some(block) = beside {
                block.push_str(&grant);
                "the person's"
            } else {
                let from = ["lan", "wan", "shop"][draws.below(3)];
                d.top.push(format!(
                    "ssh:\n  reachable_from: [{from}]\n  users:\n{grant}"
                ));
                if from == "shop" {
                    d.joined();
                } else {
                    d.needs.insert(from);
                }
                from
            };
            d.needs.insert("lan");
            let family = if from == "shop" {
                "IPv4 and IPv6"
            } else {
                "IPv4"
            };
            vec![("granted", from.to_owned()), ("family", family.to_owned())]
        },
    },
];

/// A condition `validate` states of fields the table writes at one value
/// (assurance-r8: drawn from what `validate` states, not from the types
/// alone): the fields it draws, as the schema registry names them, what
/// `validate` says of them, and the draw that keeps it -- each value drawn
/// across its whole domain as `validate` bounds it, so that a refusal of a
/// drawn project is a find, of the condition as said here or of
/// `validate`.
struct Stated {
    /// The fields, each `<file>:<path>`, `image` or `project`, as the
    /// registry's paths are (`atomos_config::schema::registry`).
    fields: &'static [&'static str],
    /// What `validate` states of them, and where.
    says: &'static str,
    /// The draw, beside the levels a row drew: each dimension and its
    /// value.
    draw: fn(&mut Draft, &mut Draws) -> Vec<(&'static str, String)>,
}

/// What the drawer keeps beyond the levels ([`drawn`]): each condition
/// `validate` states, with the fields it draws, each `<file>:<path>` as
/// the schema registry names it -- what a find of a drawn project is held
/// against.
#[must_use]
pub fn conditions() -> Vec<(&'static [&'static str], &'static str)> {
    STATED
        .iter()
        .map(|condition| (condition.fields, condition.says))
        .collect()
}

/// The longest pool's name `validate` takes
/// (`atomos_config::schema::storage::LONGEST_POOL_NAME`).
const LONGEST_POOL_NAME: usize = 32;

/// The longest dataset's name `validate` takes (`atomos_brake::kept::NAME`).
const LONGEST_DATASET_NAME: usize = 63;

/// The most disks a pool has (`validate_disk_count`).
const MOST_DISKS: u32 = 64;

/// How many of `disks` disks a pool survives by itself: the most the
/// redundancy table says of the count over every medium and size
/// (`atomos_hardware::redundancy::bounds`, `Pool::survives`).
fn standard_survives(disks: u32) -> u8 {
    match disks {
        0 | 1 => 0,
        2 => 1,
        // Eleven wide in RAIDZ3, as are 22, 33 and 44 disks in vdevs of
        // eleven; dRAID3 of large disks from 48.
        11 | 22 | 33 | 44 | 48.. => 3,
        // Three to ten, and the rest to 47: RAIDZ2 or its vdevs.
        _ => 2,
    }
}

/// Whether a pool of `disks` disks that survives `survives` of them --
/// written, or the table's by itself where `None` -- is one the machine
/// creates today: no standard of the count lays it out in several
/// top-level devices for as many as it survives, or it survives none
/// (`a_layout_not_built`, `redundancy::spread`, roadmap M19.18); and a
/// written `survives` is below the table's (`validate_survives`).
fn one_device(disks: u32, survives: Option<u8>) -> bool {
    let standard = standard_survives(disks);
    let kept = survives.unwrap_or(standard);
    if survives.is_some_and(|written| written >= standard) {
        return false;
    }
    // The table's standards that spread a count over several devices, and
    // what each survives: two mirrors of four flash disks survive one;
    // RAIDZ2 vdevs of flash from nine disks and of spinning disks from 12
    // two; vdevs of eleven three; dRAID of large disks from 48 three.
    let spread = match disks {
        4 => 1,
        9 | 10 | 12.. => standard,
        11 => 2,
        _ => 0,
    };
    kept == 0 || kept > spread
}

/// Every layout of a pool of `disks` disks the machine creates today: the
/// table's own (`None`) where it is one, and each `survives` written below
/// it that is.
fn layouts(disks: u32) -> Vec<Option<u8>> {
    std::iter::once(None)
        .chain((0..standard_survives(disks)).map(Some))
        .filter(|survives| one_device(disks, *survives))
        .collect()
}

/// The words of a pool's layout, which no pool's name begins with
/// (`validate_pool_name`).
const LAYOUT_WORDS: &[&str] = &["mirror", "raidz", "draid", "spare"];

/// Every condition the drawer keeps beyond the levels. A field the table
/// writes at one value and no row of this list draws is the roadmap's
/// remainder (M0.25).
const STATED: &[Stated] = &[
    Stated {
        fields: &[
            "image:pools",
            "image:pools.name",
            "image:pools.disks",
            "image:pools.capacity",
            "image:pools.encrypted",
            "image:pools.holds",
            "image:pools.datasets",
            "image:pools.datasets.name",
            "image:pools.datasets.path",
        ],
        says: "a pool's name is a name of at most 32 characters that begins with no word of \
               a pool's layout, as no Solaris disk's (c and a digit) and is not `log` \
               (storage, validate_pool_name); it has 1 to 64 disks (validate_disk_count) and \
               survives the table's number of them or a written one below it \
               (validate_survives), laid out in one top-level device -- a count and a survival \
               the table spreads over several, or more than it spreads them for, is refused as \
               not built (a_layout_not_built, M19.18) but where the pool survives none; one \
               disk on a virtual machine, whose pool alone has a capacity (assurance-r8); several \
               pools name the one that holds the state (Q-454), written only there: a lone \
               pool's is a consequence (choices); a pool with no dataset is the one that \
               holds it, or is never mounted (pools_are_mounted_somewhere); an encrypted \
               pool's key is \
               the vault's, which then says how it opens (coherence::vault); a dataset's name \
               is a name of at most 63 characters not beginning `atomos-`, once a pool \
               (validate_dataset_name, datasets_are_named_once_per_pool), and its path is \
               absolute, hides no path of the system and meets no other dataset's \
               (mount_points_do_not_hide_the_system, mount_points_are_not_shared, \
               mount_points_do_not_cross_pools); a dataset's `holds` and `zfs` are refused as \
               not built (M19.20) and drawn by no row",
        draw: pools_drawn,
    },
    Stated {
        fields: &["project:networks.vlan"],
        says: "a network a machine provides tagged states its VLAN, 1 to 4094 \
               (networks::validate_vlan), no two networks the same \
               (coherence::networks::vlan_ids_are_unique)",
        draw: vlans_drawn,
    },
];

/// A name by `validate`'s one grammar -- lowercase letters, digits and
/// hyphens, a letter first and no hyphen last -- of 1 to `longest`
/// characters, `longest` itself as often as all the rest, for which
/// `kept` holds.
fn name_drawn(draws: &mut Draws, longest: usize, kept: impl Fn(&str) -> bool) -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const REST: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
    loop {
        let length = if draws.below(2) == 0 {
            longest
        } else {
            1 + draws.below(longest)
        };
        let mut name = String::with_capacity(length);
        name.push(char::from(LETTERS[draws.below(LETTERS.len())]));
        while name.len() < length {
            let last = name.len() + 1 == length;
            let from = if last { &REST[..36] } else { REST };
            name.push(char::from(from[draws.below(from.len())]));
        }
        if kept(&name) {
            return name;
        }
    }
}

/// Whether `name` may name a pool beside the grammar: no word of a pool's
/// layout first, not as a Solaris disk's, not `log`.
fn a_pool_s_name(name: &str) -> bool {
    let layout = LAYOUT_WORDS.iter().any(|word| name.starts_with(word));
    let solaris = name.len() > 1 && name.starts_with('c') && name.as_bytes()[1].is_ascii_digit();
    !layout && !solaris && name != "log"
}

/// The pools of a row with pools, drawn again across what `validate`
/// states of them ([`STATED`]): one pool or, on an installation, two, the
/// first holding the state; their names, disks, capacity on a virtual
/// machine, encryption and up to three datasets each, mounted below
/// `/srv/<pool>/`.
fn pools_drawn(d: &mut Draft, draws: &mut Draws) -> Vec<(&'static str, String)> {
    let Some(at) = d.top.iter().position(|block| block.starts_with("pools:")) else {
        return Vec::new();
    };
    let vm = d.top.iter().any(|block| block == "target: vm\n");
    let count = if vm { 1 } else { 1 + draws.below(2) };
    let mut block = String::from("pools:\n");
    let mut names: Vec<String> = Vec::new();
    let (mut disks, mut datasets, mut encrypted) = (Vec::new(), Vec::new(), false);
    let mut survival: Vec<String> = Vec::new();
    for index in 0..count {
        let name = name_drawn(draws, LONGEST_POOL_NAME, |name| {
            a_pool_s_name(name) && !names.iter().any(|other| other == name)
        });
        // A count up to eleven as often as one past it, and the pool's
        // survival drawn among the layouts the machine creates of it.
        let disk = if vm {
            1
        } else if draws.below(2) == 0 {
            draws.within(1..=11)
        } else {
            draws.within(12..=MOST_DISKS)
        };
        let built = layouts(disk);
        let survives = built[draws.below(built.len())];
        // Writing to a string does not fail.
        let _ = writeln!(block, "  - name: {name}\n    disks: {disk}");
        if let Some(survives) = survives {
            let _ = writeln!(block, "    survives: {survives}");
        }
        // One value for each pool, as `disks` says: `-` where the pool
        // writes none, so a find's line says which pool survives what.
        survival.push(survives.map_or_else(|| "-".to_owned(), |survives| survives.to_string()));
        if vm {
            let _ = writeln!(block, "    capacity: {}GiB", 8 << draws.below(9));
        }
        if draws.below(2) == 0 {
            block.push_str("    encrypted: true\n");
            encrypted = true;
        }
        // The first of two pools may have no dataset, as it holds the
        // state; any other pool has one at the least -- a lone pool's
        // state is a consequence, never written.
        let least = usize::from(count == 1 || index > 0);
        let mut own: Vec<String> = Vec::new();
        for _ in 0..least + draws.below(4 - least) {
            let dataset = name_drawn(draws, LONGEST_DATASET_NAME, |dataset| {
                !dataset.starts_with("atomos-") && !own.iter().any(|other| other == dataset)
            });
            own.push(dataset);
        }
        if index == 0 && count > 1 {
            block.push_str("    holds: [state]\n");
        }
        if !own.is_empty() {
            block.push_str("    datasets:\n");
            for dataset in &own {
                let _ = writeln!(
                    block,
                    "      - name: {dataset}\n        path: /srv/{name}/{dataset}"
                );
            }
        }
        datasets.push(own.len().to_string());
        disks.push(disk.to_string());
        names.push(name);
    }
    d.top[at] = block;
    d.secrets |= encrypted;
    let longest = names.iter().map(String::len).max().unwrap_or(0);
    vec![
        ("pools", count.to_string()),
        ("disks", disks.join("+")),
        ("survives", survival.join("+")),
        ("longest-pool-name", longest.to_string()),
        ("encrypted", encrypted.to_string()),
        ("datasets", datasets.join("+")),
    ]
}

/// The VLANs of the networks a row declares with one, drawn again across
/// 1 to 4094, no two the same ([`STATED`]).
fn vlans_drawn(d: &mut Draft, draws: &mut Draws) -> Vec<(&'static str, String)> {
    d.networks_needed();
    // The served network a breach may still declare keeps its own VLAN.
    let lan = d
        .declared
        .iter()
        .any(|item| item.starts_with("  - name: lan\n"));
    let kept: &[u32] = if lan { &[] } else { &[10] };
    let mut taken: Vec<u32> = Vec::new();
    for item in &mut d.declared {
        let Some(start) = item.find("    vlan: ") else {
            continue;
        };
        let end = item[start..]
            .find('\n')
            .map_or(item.len(), |end| start + end + 1);
        let vlan = vlan_apart(draws, &taken, kept);
        taken.push(vlan);
        item.replace_range(start..end, &format!("    vlan: {vlan}\n"));
    }
    if taken.is_empty() {
        return Vec::new();
    }
    let said: Vec<String> = taken.iter().map(u32::to_string).collect();
    vec![("vlans", said.join("+"))]
}

/// A VLAN drawn across 1 to 4094, none of `taken` and none of `kept`:
/// drawn again where it is.
fn vlan_apart(draws: &mut Draws, taken: &[u32], kept: &[u32]) -> u32 {
    loop {
        let vlan = draws.within(1..=4094);
        if !taken.contains(&vlan) && !kept.contains(&vlan) {
            return vlan;
        }
    }
}

/// The schema's blocks a factor varies: the first word of each factor's
/// name.
#[must_use]
pub fn varied() -> BTreeSet<&'static str> {
    FACTORS
        .iter()
        .map(|factor| factor.name.split([':', ' ']).next().unwrap_or_default())
        .flat_map(|name| {
            if name == "identity" {
                IDENTITY.to_vec()
            } else {
                vec![name]
            }
        })
        .collect()
}

/// The fields of the machine's identity, which the factor `identity` varies
/// together: each written as atomos recommends it, or each otherwise -- the
/// clock and the country its site's in the project.
const IDENTITY: &[&str] = &["timezone", "keyboard", "locale", "country", "sleep"];

/// One configuration, being written: what each level adds to it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Draft {
    /// Whole top-level blocks of the machine's file, as written.
    top: Vec<String>,
    /// The project's networks, each its item.
    declared: Vec<String>,
    /// The machine's attachments to them, each its item.
    networks: Vec<String>,
    /// The site's lines below its name, where the identity is written.
    site: &'static str,
    /// What `sleep` says where it applies, on a machine that provides
    /// nothing.
    sleep: &'static str,
    /// Whether the project names the instance's domain.
    domain: bool,
    /// Whole top-level blocks of the project's file, as written.
    project: Vec<String>,
    users: Vec<String>,
    hardware: BTreeSet<&'static str>,
    /// What a level installs: the program it runs, or the packages' level's.
    packages: BTreeSet<&'static str>,
    routes: Vec<String>,
    acknowledge: Vec<String>,
    /// How the vault opens, where something needs it to.
    unlock: &'static str,
    /// Whether something needs the vault: a level that references a
    /// secret in it, or an encrypted pool, whose key is the vault's
    /// (decision 0054).
    secrets: bool,
    /// The networks a level names and does not declare: `lan` and `wan`,
    /// declared as the served and the uplink's factors declare them where
    /// those leave them out.
    needs: BTreeSet<&'static str>,
}

/// A wireless network of somebody else's, as the wireless factor's level
/// `joined` and a breach join it.
const SHOP: (&str, &str) = (
    "  - name: shop\n    internet: none\n    wifi:\n      ssid: Shop Floor\n      passphrase: \
     vault:wifi\n",
    "  - network: shop\n    socket: 3c:22:fb:5a:10:01\n",
);

/// The served network, as the served factor and every level that names it
/// declare it: the project's network, and the machine's attachment to it.
const LAN: (&str, &str) = (
    "  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
     192.168.10.100-192.168.10.200\n",
    "  - network: lan\n    role: provider\n    socket: pci-0000:00:11.0\n    tagged: false\n",
);

/// The uplink, as a level that names it declares it: the internet reaches
/// into it, and somebody else hands the machine its address there.
const WAN: (&str, &str) = (
    "  - name: wan\n    internet: exposed\n",
    "  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n",
);

impl Draft {
    /// Joins somebody else's wireless network, which the internet is not
    /// on: one atomos neither serves nor routes, where IPv6 may be on
    /// (Q-570, A-6).
    fn joined(&mut self) {
        if self
            .declared
            .iter()
            .any(|item| item.starts_with("  - name: shop\n"))
        {
            return;
        }
        self.on(SHOP);
        self.hardware.insert("wifi");
        self.secrets = true;
    }

    /// The networks the levels name and do not declare, declared: `lan`
    /// and `wan` where a level needs them, and the served network where
    /// the machine answers names and serves none.
    fn networks_needed(&mut self) {
        for (network, both) in [("lan", LAN), ("wan", WAN)] {
            let there = self
                .networks
                .iter()
                .any(|item| item.starts_with(&format!("  - network: {network}\n")));
            if self.needs.contains(network) && !there {
                self.on(both);
            }
        }
        let answers = self.top.iter().any(|block| block.starts_with("dns:"));
        if answers
            && !self
                .networks
                .iter()
                .any(|item| item.contains("role: provider"))
        {
            self.on(LAN);
        }
    }

    /// A network: the project's, and the machine's attachment to it.
    fn on(&mut self, (declared, attached): (&str, &str)) {
        self.declared.push(declared.to_owned());
        self.networks.push(attached.to_owned());
    }

    /// The project's file of the machine `name`: its domain, its one site
    /// -- a radio's country where the site's clock does not settle it -- the
    /// free threat feeds where the machine `asks` upstream or forwards, the
    /// project's blocks, its networks, and its one machine.
    fn project_file(&self, name: &str, asks: bool) -> String {
        let mut project = format!("name: {name}\n");
        if self.domain {
            project.push_str("domain: office.example.com\n");
        }
        project.push_str("sites:\n  - name: here\n    people: 1\n");
        project.push_str(self.site);
        if self.hardware.contains("wifi") && !self.site.contains("country:") {
            project.push_str("    country: AT\n");
        }
        if asks {
            project.push_str("threats:\n  - feed: feodo\n  - feed: drop\n");
        }
        for block in &self.project {
            project.push_str(block);
        }
        if !self.declared.is_empty() {
            project.push_str("networks:\n");
            for network in &self.declared {
                project.push_str(network);
            }
        }
        project.push_str("machines:\n  - name: ");
        project.push_str(name);
        project.push_str("\n    instances: one\n");
        project
    }

    /// The configuration, whole -- the project's file and the machine's --
    /// with what its levels need and do not bring: a network one names, a
    /// network served where resolvers are declared and resolvers where one
    /// is, the domain where a network is served, a vault where a secret is
    /// referenced, a host key kept or the CA's root read, a pool's size on a
    /// virtual machine.
    fn written(&mut self, name: &str) -> (String, String) {
        self.networks_needed();
        let has = |top: &[String], start: &str| top.iter().any(|block| block.starts_with(start));
        let serves =
            |networks: &[String]| networks.iter().any(|item| item.contains("role: provider"));
        // A resolver to ask where there is a way out to ask through; a
        // machine with none answers its own names alone (Q-268).
        let out = self
            .declared
            .iter()
            .any(|item| item.contains("internet: exposed"));
        if serves(&self.networks) && !has(&self.top, "dns:") && out {
            self.top
                .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n".to_owned());
        }
        // A machine that serves a network has the instance's domain (Q-278).
        let serving = serves(&self.networks);
        self.domain |= serving;
        let pooled = has(&self.top, "pools:");
        // SSH on a machine with a pool keeps its host key in the vault, and
        // one that serves a network the CA's root its clock is certified
        // from (Q-263).
        if self.secrets || (pooled && has(&self.top, "ssh:")) || serving {
            self.top
                .push(format!("vault:\n  unlock: {}\n", self.unlock));
        }
        // A virtual machine's pool is a partition of the disk the
        // installer writes, as large as the pool says (Q-070, decision 0141).
        if pooled && has(&self.top, "target: vm") {
            for block in self
                .top
                .iter_mut()
                .filter(|block| block.starts_with("pools:") && !block.contains("    capacity: "))
            {
                *block = block.replacen(
                    "  - name: data\n",
                    "  - name: data\n    capacity: 8GiB\n",
                    1,
                );
            }
        }
        // The choices that are this generator's own (decision 0100): sleep
        // on a machine that provides nothing, the file cache's share beside
        // a pool, the threat feeds where a machine would take them -- each
        // as atomos recommends it -- and a radio's country, a fact, where
        // the site's clock does not settle it. Every other choice a variant
        // leaves out is written by whoever reads it, as atomos recommends
        // (`atomos_config::recommended`): the modules' tests in memory, the
        // CLI's into its files once its administrator is admitted.
        if !serving && !has(&self.top, "services:") {
            self.top.push(format!("sleep: {}\n", self.sleep));
        }
        if pooled {
            self.top.push("file_cache: 50%\n".to_owned());
        }
        let project = self.project_file(name, has(&self.top, "dns:") || !self.routes.is_empty());
        let mut out = String::new();
        for block in &self.top {
            out.push_str(block);
        }
        let mut list = |key: &str, items: &[String]| {
            if !items.is_empty() {
                out.push_str(key);
                out.push_str(":\n");
                for item in items {
                    out.push_str(item);
                }
            }
        };
        list("networks", &self.networks);
        list("users", &self.users);
        list("acknowledge", &self.acknowledge);
        if !self.packages.is_empty() {
            let packages: Vec<&str> = self.packages.iter().copied().collect();
            out.push_str("packages: [");
            out.push_str(&packages.join(", "));
            out.push_str("]\n");
        }
        if !self.hardware.is_empty() {
            let hardware: Vec<&str> = self.hardware.iter().copied().collect();
            out.push_str("hardware: [");
            out.push_str(&hardware.join(", "));
            out.push_str("]\n");
        }
        if !self.routes.is_empty() {
            out.push_str("firewall:\n  routes:\n");
            for route in &self.routes {
                out.push_str(route);
            }
        }
        (project, out)
    }
}

/// What a level does to a configuration.
type Level = (&'static str, fn(&mut Draft));

/// A block of the schema, and the levels a configuration may take it at:
/// the first, where there is one, is the block left out.
struct Factor {
    name: &'static str,
    levels: &'static [Level],
}

fn nothing(_: &mut Draft) {}

/// Every factor: the schema's blocks, varied.
const FACTORS: &[Factor] = &[
    Factor {
        name: "target",
        levels: &[
            // A virtual machine names the disk format its hypervisor takes
            // (decision 0100).
            ("vm", |d| {
                d.top.push("target: vm\n".into());
            }),
            ("installation", |d| {
                d.top.push("target: installation\n".into());
            }),
        ],
    },
    Factor {
        name: "networks:uplink",
        levels: &[
            ("none", nothing),
            ("dhcp", |d| d.on(WAN)),
            ("pppoe", |d| {
                d.on((
                    WAN.0,
                    "  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n    \
                     pppoe:\n      username: office@isp.example\n      password: vault:isp\n",
                ));
                d.secrets = true;
            }),
        ],
    },
    // One served network first: the first row, every factor at its first
    // level, is then a machine that serves a network with no way out and no
    // resolver -- Q-268's offline variant, which
    // `a_row_serves_networks_with_no_way_out_and_names_no_resolver` holds --
    // whatever the later factors become.
    Factor {
        name: "networks:served",
        levels: &[
            ("one", |d| {
                d.needs.insert("lan");
            }),
            ("none", nothing),
            ("two", |d| {
                d.needs.insert("lan");
                d.on((
                    "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n",
                    "  - network: guests\n    role: provider\n    socket: pci-0000:00:11.0\n    \
                     tagged: true\n",
                ));
            }),
        ],
    },
    Factor {
        name: "networks:wifi",
        levels: &[
            ("none", nothing),
            // A wireless network of somebody else's, which the internet is
            // not on.
            ("joined", Draft::joined),
        ],
    },
    Factor {
        name: "dyndns",
        levels: &[
            ("none", nothing),
            ("kept", |d| {
                d.top.push(
                    "dyndns:\n  rfc2136: ns1.example.net\n  key_name: \
                     office-update.example.net\n  key: vault:tsig\n"
                        .into(),
                );
                d.needs.insert("wan");
                d.secrets = true;
                d.domain = true;
            }),
        ],
    },
    // Written where something needs it, and only there: a vault opened for
    // nothing and a secret in none are each refused on their own, which
    // coherence's tests hold.
    Factor {
        name: "vault",
        levels: &[
            ("passphrase", |d| d.unlock = "passphrase"),
            ("hypervisor", |d| d.unlock = "hypervisor"),
            ("tpm", |d| d.unlock = "tpm"),
        ],
    },
    Factor {
        name: "pools",
        levels: &[
            ("none", nothing),
            ("one disk", |d| {
                d.top.push(
                    "pools:\n  - name: data\n    disks: 1\n    \
                     datasets:\n      - name: srv\n        \
                     path: /srv\n"
                        .into(),
                );
            }),
            ("two disks", |d| {
                d.top.push(
                    "pools:\n  - name: data\n    disks: 2\n    datasets:\n      \
                     - name: srv\n        path: /srv\n"
                        .into(),
                );
            }),
        ],
    },
    // The journal's period: the security evidence's, the project's
    // (decision 0160).
    Factor {
        name: "retention",
        levels: &[
            ("recommended", |d| {
                d.project
                    .push("retention:\n  security_evidence: 90d\n".into());
            }),
            ("kept", |d| {
                d.project
                    .push("retention:\n  security_evidence: 30d\n".into());
            }),
        ],
    },
    // The project's, written whether or not a machine of it reaches the
    // internet: where none does, its servers are its own.
    Factor {
        name: "time",
        levels: &[
            ("recommended", |d| {
                d.project.push(
                    "time:\n  servers: [ptbtime1.ptb.de, ptbtime4.ptb.de, sth1.nts.netnod.se, \
                     gbg1.nts.netnod.se, bevtime1.metrologie.at, bevtime2.metrologie.at, \
                     ntppool3.time.nl, ntppool4.time.nl, time.cloudflare.com]\n"
                        .into(),
                );
            }),
            ("servers", |d| {
                d.project
                    .push("time:\n  servers: [time.example.net]\n".into());
            }),
        ],
    },
    Factor {
        name: "dns",
        levels: &[
            ("default", nothing),
            ("upstream", |d| {
                d.top
                    .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n".into());
            }),
            ("unchecked", |d| {
                d.top
                    .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: false\n".into());
                // The framed digest (`digest::framed`, domain "atomos finding facts") of
                // "dns-without-dnssec", "", "dns.dnssec: false", as an independent implementation
                // (Python's hashlib over the length-prefixed fields) computes it.
                d.acknowledge.push(
                    "  - warning: dns-without-dnssec\n    digest: \
                     3ab8910d9335d1a26ca1ea2d7cffa877b6bf070babb704c455612eff8be0cc2e\n    \
                     because: the names of a test\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "users and ssh",
        levels: &[
            ("none", nothing),
            ("a user", |d| {
                d.users.push(
                    "  - name: ada\n    service: false\n    groups: [sudo]\n    shell: /bin/bash\n"
                        .into(),
                );
            }),
            ("ssh", |d| {
                d.users
                    .push("  - name: ada\n    service: false\n    shell: /bin/bash\n".into());
                d.top.push(
                    "ssh:\n  reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        \
                     - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n"
                        .into(),
                );
                d.needs.insert("lan");
            }),
        ],
    },
    Factor {
        name: "services",
        levels: &[
            ("none", nothing),
            // A program its package brings, answering on a port above 1024
            // from the network the machine serves.
            ("a service", |d| {
                d.top.push(
                    "services:\n  - name: echo\n    package: socat\n    command: [/usr/bin/socat, \
                     \"TCP-LISTEN:8080,fork,reuseaddr\", \"EXEC:/usr/bin/cat\"]\n    speaks: \
                     [tcp/8080]\n    reachable_from: [lan]\n"
                        .into(),
                );
                d.needs.insert("lan");
            }),
        ],
    },
    Factor {
        name: "kiosk",
        levels: &[
            ("none", nothing),
            ("console", |d| {
                d.users.push("  - name: kiosk\n    service: true\n".into());
                d.top.push(
                    "kiosk:\n  user: kiosk\n  command: [/usr/bin/top, -b]\n  display: text\n"
                        .into(),
                );
            }),
        ],
    },
    Factor {
        name: "hardware",
        levels: &[
            ("none", nothing),
            ("audio", |d| {
                d.hardware.insert("audio");
            }),
            ("graphics", |d| {
                d.hardware.insert("amd_graphics");
                d.hardware.insert("intel_graphics");
            }),
        ],
    },
    Factor {
        name: "wireguard",
        levels: &[
            ("none", nothing),
            // The network's tunnel, whose end is its provider.
            ("a network of its own", |d| {
                d.on((
                    "  - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        \
                     - name: sensor-hall\n          address: 10.99.0.2\n          key: \
                     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
                    "  - network: vpn\n    role: provider\n",
                ));
                // Reached from outside, through the public network.
                d.needs.insert("wan");
                // Its server key, which the vault holds.
                d.secrets = true;
            }),
        ],
    },
    Factor {
        name: "firewall",
        levels: &[
            ("closed", nothing),
            ("out", |d| {
                d.routes.push("    - from: lan\n      to: wan\n".into());
                d.needs.insert("lan");
                d.needs.insert("wan");
            }),
        ],
    },
    Factor {
        name: "identity",
        levels: &[
            ("recommended", |d| {
                d.site = "    timezone: UTC\n";
                d.sleep = "allowed";
                d.top.push("locale: C.UTF-8\nkeyboard: us\n".into());
            }),
            ("written", |d| {
                d.site = "    timezone: Europe/Berlin\n    country: DE\n";
                d.sleep = "never";
                d.top.push("locale: de_DE.UTF-8\nkeyboard: de\n".into());
            }),
        ],
    },
    Factor {
        name: "packages",
        levels: &[
            ("none", nothing),
            ("two", |d| {
                d.packages.insert("curl");
                d.packages.insert("jq");
            }),
        ],
    },
    Factor {
        name: "tests",
        levels: &[
            ("none", nothing),
            ("a port", |d| {
                d.top.push(
                    "tests:\n  - name: no-telnet\n    port: tcp/23\n    holds: false\n    from: \
                     lan\n"
                        .into(),
                );
                d.needs.insert("lan");
            }),
        ],
    },
];

/// The blocks of the schema the factors leave alone, each with why: what
/// they hold is a name, a text or a file, which no other block's meaning
/// turns on, or something a factor above brings with it.
pub const NOT_VARIED: &[(&str, &str)] = &[
    ("name", "every variant has one, its row's"),
    ("description", "a text nothing reads but people"),
    (
        "files",
        "a file copied in, which an in-process build has none of",
    ),
    ("bonds", "the settings' and the router's acceptance test's"),
    ("acknowledge", "said beside each level that warns"),
    (
        "diagnostics",
        "a dated, passing state, refused by a build past its day, which a variant written \
         once would outlive: the journal module's tests and the QEMU test of a raised machine \
         vary it (decision 0352)",
    ),
    (
        "pair",
        "a router pair's members, which no variant of one machine is and which are refused where \
         they would be built until the VRRP engine is and gates the failover (roadmap M21.11, \
         M5.5): the pair's own tests vary them (decision 0128)",
    ),
    (
        "allowances",
        "the project's names the threat feeds never block, taken from it as it is assembled, \
         never written by an image file: the threats tests' (decision 0089)",
    ),
    (
        "cryptographic_exceptions",
        "the project's declared exceptions for an older key exchange, taken from it as it is \
         assembled, never written by a machine's file: each held until acknowledged, which no \
         variant is; the trust module's and atomos-cryptography's tests vary them (decision \
         0066 as amended 2026-12-28)",
    ),
    (
        "threats",
        "the project's feeds, taken from it as it is assembled: every variant whose machine \
         would take one writes the free ones, as recommended, and the threats and reputation \
         tests vary them (decisions 0089, 0092, 0100)",
    ),
    (
        "telemetry",
        "the project's receiver, taken from it as it is assembled, never written by a machine's \
         file: shipping needs a receiver a test stands up, which atomos-node's own tests and its \
         acceptance test do (decision 0122)",
    ),
    (
        "file_cache",
        "written beside every pool as recommended, half: the ARC's own tests vary it",
    ),
    (
        "location",
        "the project's lookup, taken from it as it is assembled, never written by a machine's \
         file: the location service's own tests vary the lookups and the key (decision 0201)",
    ),
    (
        "project_acknowledge",
        "taken from the project's acknowledgements as it is assembled, never written",
    ),
    (
        "emergency_contacts",
        "the project's contacts, taken from it as it is assembled, never written by a machine's \
         file: they change no image, only the release document's part, which the document's \
         own tests vary (decision 0314, Q-504)",
    ),
    (
        "backup",
        "checked and not run yet: varied once the snapshot and the run are built (V6)",
    ),
    (
        "domain",
        "a name the networks' and dyndns' records are given under",
    ),
    (
        "hostname",
        "a class's, derived from its entry as it is assembled, never written; a variant is one \
         machine, named by its entry",
    ),
    ("users", "brought by the users' and the kiosk's factors"),
    (
        "desktop",
        "a desktop session's image carries the atomos Manual and the desktop's own programs, \
         built beside atomos rather than by the build, and refuses the kiosk's factor's \
         screen: its own QEMU test boots one \
         (`a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`)",
    ),
    ("ssh", "brought by the users' factor"),
    ("networks", "four factors of their own"),
    ("firewall", "a factor of its own: closed, or a route out"),
    ("machine", "the settings file's, not the configuration's"),
    (
        "derived_settings",
        "a single virtual machine's settings, derived from names as a project is assembled, \
         never written: the settings' and the project's own tests derive them (roadmap M11.8)",
    ),
    (
        "subsystem",
        "the build's, from what it was asked -- the atomos Network Manager only for `atomos \
         test`'s preview (decision 0338), which its own QEMU test boots \
         (`a_router_the_atomos_network_manager_owns_holds_every_claim_and_takes_a_late_card`) \
         -- never written",
    ),
    (
        "from_the_project",
        "recorded as a project's machine is assembled, never written",
    ),
    ("trust", "derived as a project is assembled, never written"),
    (
        "ssh_hosts",
        "the project's SSH host keys and authority, taken from it as it is assembled and bound \
         by the build, never written by a machine's file (decision 0268)",
    ),
    (
        "cluster",
        "assembled from the project's sites.cluster, never written in a machine's file; a \
         member needs its cluster's other members, which a variant of one machine has not -- \
         the project's tests and the QEMU test of three servers vary it",
    ),
    (
        "sites_group",
        "a seat of the sites' agreement group, derived as a project with a plane is assembled, \
         never written in a file (decision 0081 as amended 2026-12-31); a seat needs the group's \
         other sites, which a variant of one machine has not",
    ),
    (
        "asks",
        "taken from the project's tests as it is assembled, never written",
    ),
    (
        "management",
        "derived from the project's kind and its `plane` as it is assembled, never written by a \
         machine's file (Q-511, roadmap M9.56)",
    ),
    (
        "links",
        "derived from the project's links as it is assembled, never written",
    ),
    (
        "project",
        "taken from the project's name as it is assembled, never written; a variant's \
         project is named as its machine is",
    ),
    (
        "published",
        "taken from the project's administrators as it is assembled, never written; a variant \
         is a machine of a project that admits nobody, whom nobody pushes a version to",
    ),
    (
        "recovery",
        "taken from the project's recovery block as it is assembled, never written; a variant \
         is a machine of a project that admits nobody, so none vouches for a recovery key",
    ),
    (
        "updates",
        "how versions reach a machine an administrator pushes to, pushed or by stick alone: a \
         variant is a machine of a project that admits nobody, and the updater's own tests and \
         stage 3 vary it (decision 0098)",
    ),
    (
        "administrators",
        "taken from the administrators a project admits as it is assembled, never written; a \
         variant is a machine of a project that admits nobody, and the ssh module's tests \
         hold each holder of a right and none",
    ),
    (
        "brake",
        "the project's `brake` block, taken from it as it is assembled, never written by a \
         machine's file: its limits and their warnings are the brake's tests' (decision 0097)",
    ),
    (
        "passwords",
        "the project's `passwords` block, taken from it as it is assembled, never written by a \
         machine's file: nothing in an image reads it before the login's wiring (M6.29), and \
         its range and its warning are the configuration's tests' (decision 0270)",
    ),
    (
        "roles",
        "the project's `roles`, taken from it as it is assembled, never written by a machine's \
         file: nothing in an image holds a role before Identity's assignments (M6.10), and its \
         refusals and its warning are the configuration's tests' (Q-356)",
    ),
    (
        "administration",
        "taken from the administrators a project lists as it is assembled, never written; the \
         finding of a sole owner is the brake's tests' (decision 0097)",
    ),
    (
        "scale",
        "taken from the people of a project's sites and its machines as it is assembled, never \
         written; it weighs every finding's severity, which the risk analysis's tests hold \
         (Q-617, roadmap M4.83)",
    ),
    (
        "single_points",
        "derived from the project's places and every machine of it once all are assembled, \
         never written; its findings are the risk analysis's tests' (Q-613, roadmap M4.95)",
    ),
];

/// Two levels the schema refuses together, each a factor's and a level's
/// name, with the levels beside them their refusal needs to be the one it
/// is, and what it says: in no row, and tried on their own.
struct Apart {
    pair: [(&'static str, &'static str); 2],
    with: &'static [(&'static str, &'static str)],
    says: &'static str,
}

/// A secret, for a vault to be written: there is none without one.
const A_SECRET: &[(&str, &str)] = &[("networks:wifi", "joined")];

/// Every two levels the schema refuses together.
const APART: &[Apart] = &[
    Apart {
        pair: [("target", "vm"), ("pools", "two disks")],
        with: &[],
        says: "a pool on a virtual machine asks for more than one disk",
    },
    Apart {
        pair: [("target", "installation"), ("vault", "hypervisor")],
        with: A_SECRET,
        says: "the vault opens by hypervisor, which a target of installation cannot",
    },
    // A resolver on the internet, from a machine with no way to it (Q-268).
    Apart {
        pair: [("networks:uplink", "none"), ("dns", "upstream")],
        with: &[],
        says: "nothing on this machine reaches the resolver",
    },
    Apart {
        pair: [("networks:uplink", "none"), ("dns", "unchecked")],
        with: &[],
        says: "nothing on this machine reaches the resolver",
    },
    // Which follows from the first and the one before: a hypervisor is a
    // virtual machine's, which has one disk.
    Apart {
        pair: [("vault", "hypervisor"), ("pools", "two disks")],
        with: &[("target", "vm")],
        says: "a pool on a virtual machine asks for more than one disk",
    },
];

/// A factor's index and its level's, by their names.
fn level_of(factor: &str, level: &str) -> (usize, usize) {
    let index = FACTORS
        .iter()
        .position(|each| each.name == factor)
        .unwrap_or_else(|| panic!("no factor {factor}"));
    let at = FACTORS[index]
        .levels
        .iter()
        .position(|(name, _)| *name == level)
        .unwrap_or_else(|| panic!("no level {level} of {factor}"));
    (index, at)
}

/// Whether two levels are apart.
fn apart_by_index(pair: Pair) -> bool {
    APART.iter().any(|each| {
        let [a, b] = each.pair.map(|(factor, level)| {
            let (factor, level) = level_of(factor, level);
            pairwise::Level { factor, level }
        });
        Pair::of(a, b) == Some(pair)
    })
}

/// The pairs the table's pairs apart leave in no variant, by the names of
/// its factors and levels: `the table's pairs apart leave no variant for
/// <factor>=<level> <factor>=<level>, ...`.
fn unfitted(error: &Unfitted) -> String {
    let named = |level: pairwise::Level| {
        let factor = &FACTORS[level.factor];
        format!("{}={}", factor.name, factor.levels[level.level].0)
    };
    format!(
        "the table's pairs apart leave no variant for {}: name each pair they imply in APART",
        error
            .implied
            .iter()
            .map(|pair| format!("{} {}", named(pair.earlier()), named(pair.later())))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// A row's levels, named, and the configuration they write.
fn drafted(row: &[usize], name: &str) -> Variant {
    let mut draft = Draft::default();
    let levels = levelled(row, &mut draft);
    let (project, machine) = draft.written(name);
    Variant {
        levels,
        name: name.to_owned(),
        project,
        machine,
    }
}

/// A row's levels applied to `draft`, named as a variant's levels are.
fn levelled(row: &[usize], draft: &mut Draft) -> String {
    let named: Vec<String> = FACTORS
        .iter()
        .zip(row)
        .map(|(factor, level)| {
            let (name, apply) = factor.levels[*level];
            apply(draft);
            format!("{}={name}", factor.name)
        })
        .collect();
    named.join(" ")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{
        BREACHES, Booting, Draft, FACTORS, LAN, LAYOUT_WORDS, LONGEST_DATASET_NAME,
        LONGEST_POOL_NAME, NOT_VARIED, PROJECT_FILE, Pair, Unfitted, Variant, apart_by_index,
        booted, drawn, level_of, pairwise, rows, unfitted,
    };
    use crate::simulation::{Draws, Seed};

    /// The names of `variants`, in their order.
    fn names(variants: &[Variant]) -> Vec<&str> {
        variants
            .iter()
            .map(|variant| variant.name.as_str())
            .collect()
    }

    /// Specification (the drawer, roadmap M0.25): a seed draws the same
    /// variant every time; no drawn variant holds two levels apart; every
    /// level of every factor is drawn among two hundred seeds; and a drawn
    /// variant is what its levels write, as a row's is, where no stated
    /// condition drew beyond them.
    #[test]
    fn a_seed_draws_one_variant_of_levels_never_apart_and_every_level_is_drawn() {
        let mut seen: Vec<BTreeSet<&str>> = vec![BTreeSet::new(); FACTORS.len()];
        for seed in 0..200 {
            let first = drawn(&mut Draws::of(Seed(seed)), "d");
            assert_eq!(drawn(&mut Draws::of(Seed(seed)), "d"), first, "seed {seed}");
            let row = super::drafted(&first.row, "d");
            if first.stated.is_empty() {
                assert_eq!(first.variant, row, "seed {seed}");
            }
            // Each level said, but a block's drawn again, said once as
            // drawn.
            let said = format!("{} ", first.variant.levels);
            for factor in FACTORS {
                let piece = format!("{}={} ", factor.name, first.level(factor.name));
                let drawn_again = first.stated(factor.name).is_some();
                assert_eq!(said.contains(&piece), !drawn_again, "seed {seed}: {said}");
            }
            assert!(said.matches("pools=").count() <= 1, "seed {seed}: {said}");
            for (index, factor) in FACTORS.iter().enumerate() {
                seen[index].insert(first.level(factor.name));
                for later in index + 1..FACTORS.len() {
                    let pair = Pair::of(
                        pairwise::Level {
                            factor: index,
                            level: first.row[index],
                        },
                        pairwise::Level {
                            factor: later,
                            level: first.row[later],
                        },
                    )
                    .expect("two factors");
                    assert!(
                        !apart_by_index(pair),
                        "seed {seed}: {}",
                        first.variant.levels
                    );
                }
            }
        }
        for (index, factor) in FACTORS.iter().enumerate() {
            let every: BTreeSet<&str> = factor.levels.iter().map(|(level, _)| *level).collect();
            assert_eq!(seen[index], every, "{}", factor.name);
        }
    }

    /// The pools' block of `machine`: its items, each its lines.
    fn pools_of(machine: &str) -> Vec<Vec<&str>> {
        let mut pools: Vec<Vec<&str>> = Vec::new();
        let mut inside = false;
        for line in machine.lines() {
            if !line.starts_with(' ') {
                inside = line == "pools:";
                continue;
            }
            if !inside {
                continue;
            }
            if line.starts_with("  - name: ") {
                pools.push(Vec::new());
            }
            pools
                .last_mut()
                .expect("a pool's lines begin with its name")
                .push(line);
        }
        pools
    }

    /// Whether `name` is a name by validate's grammar of at most `longest`
    /// characters.
    fn by_the_grammar(name: &str, longest: usize) -> bool {
        name.len() <= longest
            && name.starts_with(|first: char| first.is_ascii_lowercase())
            && !name.ends_with('-')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }

    /// The corners of the stated conditions' domain `one` drew: each
    /// dimension's value, a pool with no dataset or with some, one of
    /// eleven disks or of more, a survival written (`-` is none).
    fn corners_of(one: &super::Drawn) -> Vec<String> {
        let mut corners: Vec<String> = one
            .stated
            .iter()
            .map(|(dimension, value)| format!("{dimension}={value}"))
            .collect();
        let each = |dimension: &str| -> Vec<String> {
            one.stated(dimension)
                .into_iter()
                .flat_map(|values| values.split('+'))
                .filter(|value| !value.is_empty() && *value != "-")
                .map(str::to_owned)
                .collect()
        };
        for count in each("datasets") {
            let some = if count == "0" { "0" } else { "some" };
            corners.push(format!("datasets={some}"));
        }
        for disks in each("disks") {
            let disks: u32 = disks.parse().expect("a count");
            if disks == 11 {
                corners.push("disks=11".to_owned());
            } else if disks > 11 {
                corners.push("disks=past-eleven".to_owned());
            }
        }
        if !each("survives").is_empty() {
            corners.push("survives=written".to_owned());
        }
        corners
    }

    /// Specification (the redundancy table as the drawer reads it): every
    /// count of disks a pool may have survives by itself what the table
    /// says, and the drawer takes a layout as built exactly where the
    /// table lays it out in one top-level device, or it survives none, and
    /// a written survival is below the table's.
    #[test]
    fn the_drawn_layouts_are_the_redundancy_table_s() {
        use atomos_hardware::redundancy::{bounds, spread};
        for disks in 1..=super::MOST_DISKS {
            let standard = bounds(disks).1;
            assert_eq!(super::standard_survives(disks), standard, "{disks} disks");
            for survives in [None, Some(0), Some(1), Some(2), Some(3)] {
                let kept = survives.unwrap_or(standard);
                let built = survives.is_none_or(|written| written < standard)
                    && spread(disks, kept).is_none();
                assert_eq!(
                    super::one_device(disks, survives),
                    built,
                    "{disks} disks surviving {survives:?}"
                );
            }
            assert!(!super::layouts(disks).is_empty(), "{disks} disks");
        }
    }

    /// Whether every VLAN `project` declares is 1 to 4094, none twice.
    fn vlans_apart(project: &str) -> bool {
        let vlans: Vec<u32> = project
            .lines()
            .filter_map(|line| line.strip_prefix("    vlan: "))
            .map(|vlan| vlan.parse().expect("a number"))
            .collect();
        let apart: BTreeSet<u32> = vlans.iter().copied().collect();
        apart.len() == vlans.len() && vlans.iter().all(|vlan| (1..=4094).contains(vlan))
    }

    /// Specification (assurance-r8, the stated conditions): across two
    /// hundred seeds every drawn pool keeps what `validate` states -- a
    /// name by the grammar, at most 32 characters, no word of a layout
    /// first; one disk and a capacity on a virtual machine, none on an
    /// installation; two pools only on an installation, the first holding
    /// the state; an encrypted pool beside a vault; datasets named by the
    /// grammar, never `atomos-`, mounted at their own path below the
    /// pool's; the drawn line says each pool's disks and survival in its
    /// order, `-` where it writes none -- every VLAN is 1 to 4094 and none
    /// twice; and each corner of the domain is drawn: a name at its
    /// longest, two pools, an encrypted pool, none, a pool of eleven disks,
    /// pools without datasets and with three.
    #[test]
    fn the_stated_conditions_hold_of_every_draw_and_reach_their_corners() {
        let mut corners: BTreeSet<String> = BTreeSet::new();
        for seed in 0..200 {
            let one = drawn(&mut Draws::of(Seed(seed)), "d");
            let machine = &one.variant().machine;
            let vm = machine.contains("target: vm\n");
            let pools = pools_of(machine);
            assert_eq!(
                pools.is_empty(),
                one.stated("pools").is_none(),
                "seed {seed}"
            );
            let mut paths: BTreeSet<&str> = BTreeSet::new();
            let said = |dimension: &str| -> Vec<String> {
                one.stated(dimension).map_or_else(Vec::new, |values| {
                    values.split('+').map(str::to_owned).collect()
                })
            };
            let (said_disks, said_survives) = (said("disks"), said("survives"));
            assert_eq!(said_disks.len(), pools.len(), "seed {seed}");
            assert_eq!(said_survives.len(), pools.len(), "seed {seed}");
            for (index, pool) in pools.iter().enumerate() {
                let name = &pool[0]["  - name: ".len()..];
                assert!(
                    by_the_grammar(name, LONGEST_POOL_NAME),
                    "seed {seed}: {name}"
                );
                assert!(!LAYOUT_WORDS.iter().any(|word| name.starts_with(word)));
                assert!(!vm || pool.contains(&"    disks: 1"), "seed {seed}");
                let disks: u32 = pool[1]["    disks: ".len()..].parse().expect("a count");
                let survives = pool
                    .iter()
                    .find_map(|line| line.strip_prefix("    survives: "))
                    .map(|written| written.parse().expect("a count"));
                assert!(super::one_device(disks, survives), "seed {seed}: {disks}");
                assert_eq!(said_disks[index], disks.to_string(), "seed {seed}");
                let line_says =
                    survives.map_or_else(|| "-".to_owned(), |written: u8| written.to_string());
                assert_eq!(said_survives[index], line_says, "seed {seed}: pool {index}");
                assert_eq!(
                    pool.iter().any(|line| line.starts_with("    capacity: ")),
                    vm,
                    "seed {seed}"
                );
                let datasets = pool.iter().any(|line| line.starts_with("      - name: "));
                let holds = pool.contains(&"    holds: [state]");
                assert_eq!(holds, index == 0 && pools.len() > 1, "seed {seed}");
                assert!(datasets || holds, "seed {seed}: a pool never mounted");
                if pool.contains(&"    encrypted: true") {
                    assert!(machine.contains("\nvault:\n"), "seed {seed}");
                }
                for line in pool
                    .iter()
                    .filter(|line| line.starts_with("      - name: "))
                {
                    let dataset = &line["      - name: ".len()..];
                    assert!(by_the_grammar(dataset, LONGEST_DATASET_NAME), "seed {seed}");
                    assert!(!dataset.starts_with("atomos-"), "seed {seed}");
                }
                for line in pool
                    .iter()
                    .filter(|line| line.starts_with("        path: "))
                {
                    let path = &line["        path: ".len()..];
                    assert!(path.starts_with(&format!("/srv/{name}/")), "seed {seed}");
                    assert!(paths.insert(path), "seed {seed}: {path} twice");
                }
            }
            assert!(!vm || pools.len() <= 1, "seed {seed}");
            assert!(vlans_apart(&one.variant().project), "seed {seed}");
            corners.extend(corners_of(&one));
        }
        for corner in [
            "pools=1",
            "pools=2",
            "longest-pool-name=32",
            "encrypted=true",
            "encrypted=false",
            "datasets=0",
            "datasets=some",
            "disks=11",
            "disks=past-eleven",
            "survives=written",
        ] {
            assert!(
                corners.contains(corner),
                "{corner} never drawn: {corners:?}"
            );
        }
    }

    /// Boundary values (a VLAN drawn apart): with every VLAN but one taken
    /// or kept, the drawer draws again until it draws the one left.
    #[test]
    fn a_vlan_is_drawn_again_until_it_is_one_not_taken() {
        let taken: Vec<u32> = (1..4093).collect();
        let mut draws = Draws::of(Seed(0));
        assert_eq!(super::vlan_apart(&mut draws, &taken, &[4094]), 4093);
        assert_eq!(super::vlan_apart(&mut draws, &taken, &[4093]), 4094);
    }

    /// Error guessing (a mistake of the table): a protective rule whose
    /// lines a machine's file does not hold is refused, named, never a
    /// breach at no line.
    #[test]
    #[should_panic(expected = "no_route_comes_from_the_internet writes no")]
    fn a_rule_whose_lines_a_machine_does_not_hold_is_refused_named() {
        let rule = super::BREACHES
            .iter()
            .find(|rule| rule.name == "no_route_comes_from_the_internet")
            .expect("the rule");
        let _ = rule.broken_at("target: vm\n");
    }

    /// Specification (assurance-r8: the drawer's fields are the registry's):
    /// every field a stated condition draws is a path of the schema
    /// registry, of the file it names, and the bounds it draws within are
    /// the ones `atomos-config` states.
    #[test]
    fn every_stated_field_is_a_field_of_the_registry_and_its_bounds_are_validate_s() {
        use atomos_config::schema::registry::{File, registry};
        let known = |file: File| -> BTreeSet<String> {
            registry()
                .paths(file)
                .into_iter()
                .map(|path| path.path)
                .collect()
        };
        let (image, project) = (known(File::Image), known(File::Project));
        for (fields, says) in super::conditions() {
            assert_ne!(says, "");
            for field in fields {
                let (file, path) = field.split_once(':').expect("<file>:<path>");
                assert!(["image", "project"].contains(&file), "no file {file}");
                let paths = if file == "image" { &image } else { &project };
                assert!(paths.contains(path), "{field} is no field of the registry");
            }
        }
        assert_eq!(
            LONGEST_POOL_NAME,
            atomos_config::schema::storage::LONGEST_POOL_NAME
        );
    }

    /// Error guessing: a factor no table holds is named where it is asked.
    #[test]
    #[should_panic(expected = "no factor networks:radio")]
    fn a_drawn_variant_names_a_factor_it_has_not() {
        let _ = drawn(&mut Draws::of(Seed(0)), "d").level("networks:radio");
    }

    /// Specification (a breach, assurance-r2's F4 as a generator): each
    /// rule of the table broken at the line the breach names, in each part
    /// of its domain -- a route from the internet's network into each
    /// network the machine is on, with every port and with ports of both
    /// transports; a service's account granted SSH beside a person and
    /// alone, from the served network, from the internet's and from a
    /// network somebody else runs, the family where IPv6 may be on --
    /// across two hundred seeds.
    #[test]
    fn a_breach_is_written_at_the_line_it_names_in_each_part_of_its_domain() {
        let mut parts: BTreeSet<(&str, String)> = BTreeSet::new();
        let mut rules = BTreeSet::new();
        for seed in 0..200 {
            let mut draws = Draws::of(Seed(seed));
            let first = drawn(&mut draws, "d");
            let breach = first.breached(&mut draws, "b");
            let rule = BREACHES
                .iter()
                .find(|rule| rule.name == breach.rule)
                .expect("a rule of the table");
            assert_eq!(breach.says, rule.says);
            let lines: Vec<&str> = breach.variant.machine.lines().collect();
            assert!(breach.line >= rule.at.len(), "seed {seed}: {}", breach.line);
            // Found again where lines are written in above it, and nowhere
            // in a file without it.
            let moved = format!("# a choice\n# written in\n{}", breach.variant.machine);
            assert_eq!(breach.line_in(&moved), Some(breach.line + 2), "seed {seed}");
            assert_eq!(breach.line_in(&breach.variant.project), None, "seed {seed}");
            assert_eq!(
                lines[breach.line - rule.at.len()..breach.line],
                *rule.at,
                "seed {seed}"
            );
            if breach.rule == "no_route_comes_from_the_internet" {
                let to = &breach.part[0].1;
                assert_eq!(lines[breach.line], format!("      to: {to}"), "seed {seed}");
                assert!(
                    breach
                        .variant
                        .project
                        .contains("  - name: wan\n    internet: exposed\n"),
                    "seed {seed}"
                );
            } else {
                assert!(
                    breach.variant.machine.contains("    - user: svc\n"),
                    "seed {seed}"
                );
            }
            assert!(
                breach
                    .variant
                    .levels
                    .ends_with(&format!(" {}=broken", breach.rule)),
                "{}",
                breach.variant.levels
            );
            rules.insert(breach.rule);
            parts.extend(breach.part.iter().cloned());
        }
        assert_eq!(rules, BREACHES.iter().map(|rule| rule.name).collect());
        for (dimension, value) in [
            ("to", "lan"),
            ("to", "guests"),
            ("to", "vpn"),
            ("to", "shop"),
            ("ports", "every"),
            ("ports", "tcp/22"),
            ("ports", "udp/53"),
            ("ports", "tcp/443, udp/443"),
            ("granted", "the person's"),
            ("granted", "lan"),
            ("granted", "wan"),
            ("granted", "shop"),
            ("family", "IPv4"),
            ("family", "IPv4 and IPv6"),
        ] {
            assert!(
                parts.contains(&(dimension, value.to_owned())),
                "{dimension}={value} never drawn: {parts:?}"
            );
        }
    }

    /// Verifies: Q-189. Technique: partition. Oracle: specification.
    #[test]
    fn the_release_tier_boots_every_row_in_the_rows_order() {
        let every = rows();
        assert_eq!(booted(Booting::Every, |_| false), every);
    }

    /// Verifies: Q-189. Technique: boundary. Oracle: specification.
    #[test]
    fn a_merge_boots_the_row_of_its_day_and_the_next_day_the_next_row() {
        let every = rows();
        let today = every.len() * 1000 + 3;
        assert_eq!(names(&booted(Booting::OfTheDay(today), |_| false)), ["v3"]);
        assert_eq!(
            names(&booted(Booting::OfTheDay(today + 1), |_| false)),
            ["v4"]
        );
        // The last row's day is followed by the first's.
        let last = every.len() - 1;
        assert_eq!(
            names(&booted(Booting::OfTheDay(last), |_| false)),
            [every[last].name.as_str()]
        );
        assert_eq!(
            names(&booted(Booting::OfTheDay(last + 1), |_| false)),
            ["v0"]
        );
    }

    /// Verifies: Q-188, Q-189. Technique: partition. Oracle: specification.
    #[test]
    fn a_row_asked_for_by_name_is_booted_beside_the_day_s_and_once_where_it_is_the_day_s() {
        let asked = |variant: &Variant| variant.name == "v5";
        assert_eq!(
            names(&booted(Booting::OfTheDay(1), asked)),
            ["v1", "v5"],
            "the day's row and the one asked for, in the rows' order"
        );
        assert_eq!(names(&booted(Booting::OfTheDay(5), asked)), ["v5"]);
        assert_eq!(booted(Booting::Every, asked), rows());
    }

    /// Verifies: Q-188. Technique: scenario. Oracle: specification.
    #[test]
    fn a_variant_listed_one_day_and_run_by_its_exact_name_the_next_is_still_booted() {
        // Listed on the day of v3, with no filter: v3 alone.
        let test = |variant: &Variant| format!("the_{}_test", variant.name);
        let listed = booted(Booting::OfTheDay(3), |_: &Variant| false);
        assert_eq!(names(&listed), ["v3"]);
        // Run after midnight, the day of v4, by the name it was listed by.
        let run = booted(Booting::OfTheDay(4), |variant| {
            test(variant) == "the_v3_test"
        });
        assert_eq!(names(&run), ["v3", "v4"]);
    }

    proptest! {
        // Each case drafts every row once for each of as many days as there
        // are rows, some 440 drafts of a whole configuration; 32 starting
        // days keep the test within seconds, and the invariant holds from
        // any day, which a case draws.
        #![proptest_config(crate::properties::with_cases(32))]

        /// Verifies: Q-189. Technique: property. Oracle: invariant.
        #[test]
        fn as_many_days_in_a_row_as_there_are_rows_boot_every_row_once(first in 0usize..1 << 40) {
            let every = rows();
            let mut seen: Vec<String> = (first..first + every.len())
                .flat_map(|day| booted(Booting::OfTheDay(day), |_| false))
                .map(|variant| variant.name)
                .collect();
            seen.sort();
            let mut expected: Vec<String> = every.into_iter().map(|variant| variant.name).collect();
            expected.sort();
            prop_assert_eq!(seen, expected);
        }
    }

    #[test]
    fn the_last_row_is_a_machine_that_provides_nothing_and_writes_its_sleep() {
        let idle = rows().pop().expect("a row");
        assert!(
            idle.levels.contains("networks:served=none"),
            "{}",
            idle.levels
        );
        assert!(idle.machine.contains("sleep: never\n"), "{}", idle.machine);
        assert!(!idle.machine.contains("role: provider"), "{}", idle.machine);
        assert!(!idle.project.contains("domain:"), "{}", idle.project);
    }

    /// Verifies: REQ-TEST-623. Technique: partition. Oracle: specification.
    ///
    /// A table whose pairs apart imply pairs it does not name is said in
    /// the table's own words -- each pair left in no variant, its levels by
    /// their factors' and their own names -- for one pair and for several;
    /// the names of the indices read from FACTORS.
    #[test]
    fn pairs_left_in_no_variant_are_said_by_their_names() {
        let (target, vm) = level_of("target", "vm");
        let (vault, hypervisor) = level_of("vault", "hypervisor");
        let (pools, disks) = level_of("pools", "two disks");
        let level = |factor, level| pairwise::Level { factor, level };
        let pair = |one, other| Pair::of(one, other).expect("two factors");
        let said = unfitted(&Unfitted {
            implied: vec![
                pair(level(target, vm), level(vault, hypervisor)),
                pair(level(pools, disks), level(target, vm)),
            ],
        });
        assert_eq!(
            said,
            "the table's pairs apart leave no variant for target=vm vault=hypervisor, \
             target=vm pools=two disks: name each pair they imply in APART"
        );
        let alone = unfitted(&Unfitted {
            implied: vec![pair(level(vault, hypervisor), level(target, vm))],
        });
        assert!(
            alone.contains("leave no variant for target=vm vault=hypervisor:"),
            "{alone}"
        );
    }

    #[test]
    #[should_panic(expected = "no factor colour")]
    fn a_factor_the_table_does_not_have_is_said() {
        let _ = level_of("colour", "red");
    }

    #[test]
    #[should_panic(expected = "no level red of target")]
    fn a_level_the_factor_does_not_have_is_said() {
        let _ = level_of("target", "red");
    }

    #[test]
    fn resolvers_declared_where_no_network_is_served_bring_the_served_one() {
        // A resolver answers the networks the machine serves: a row whose
        // levels declare one and serve none is given the served network,
        // and with it the domain and the vault its clock is certified from.
        let mut draft = Draft::default();
        draft
            .top
            .push("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n".to_owned());
        let (project, machine) = draft.written("resolver");
        assert!(project.contains(LAN.0), "{project}");
        assert!(
            project.contains("domain: office.example.com\n"),
            "{project}"
        );
        assert!(machine.contains(LAN.1), "{machine}");
        assert!(machine.contains("vault:\n"), "{machine}");
    }

    #[test]
    fn a_variant_is_written_as_its_project_s_file_and_its_machine_s() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-variant-")
            .tempdir()
            .expect("a directory of the test's own");
        let variant = rows().remove(0);
        // Made where it is not, and answered as the machine's file.
        let at = temporary.path().join("written");
        let machine = variant.write(&at);
        assert_eq!(machine, at.join(variant.file()));
        assert_eq!(
            std::fs::read_to_string(&machine).expect("the machine's file"),
            variant.machine
        );
        assert_eq!(
            std::fs::read_to_string(at.join(PROJECT_FILE)).expect("the project's file"),
            variant.project
        );
    }

    #[test]
    fn a_row_serves_networks_with_no_way_out_and_names_no_resolver() {
        // Q-268's offline variant: the first row, every factor at its first
        // level, an uplink of none and one served network among them.
        let offline = rows().into_iter().find(|variant| {
            variant.machine.contains("role: provider")
                && !variant.project.contains("internet: exposed")
                && !variant.machine.contains("dns:")
        });
        assert!(offline.is_some(), "no row is a machine with no way out");
    }

    #[test]
    fn every_block_of_the_schema_is_varied_or_says_why_not() {
        let schema = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../atomos-config/src/schema/mod.rs"),
        )
        .expect("the schema");
        let start = schema
            .find("pub struct Config {")
            .expect("the configuration's struct");
        let body = &schema[start..start + schema[start..].find("\n}\n").expect("its end")];
        let blocks: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pub "))
            .filter_map(|rest| rest.split_once(':').map(|(name, _)| name))
            .filter(|name| !name.contains(' '))
            .collect();
        let varied = super::varied();
        let excused: BTreeSet<&str> = NOT_VARIED.iter().map(|(block, _)| *block).collect();
        let neither: Vec<&&str> = blocks
            .iter()
            .filter(|block| !varied.contains(**block) && !excused.contains(**block))
            .collect();
        assert!(
            neither.is_empty(),
            "blocks of the schema no factor varies and nothing excuses: {neither:?}"
        );
        let gone: Vec<&&str> = excused
            .iter()
            .filter(|block| !blocks.contains(*block))
            .collect();
        assert!(gone.is_empty(), "excused, and no block any more: {gone:?}");
    }

    /// Verifies: REQ-TEST-236. Technique: combinatorial. Oracle: specification.
    ///
    /// The table's own factors and pairs apart: every pair of levels not
    /// apart in a variant, and none apart in any.
    #[test]
    fn every_pair_of_levels_not_apart_is_in_a_row_and_none_apart_is() {
        let levels: Vec<usize> = FACTORS.iter().map(|factor| factor.levels.len()).collect();
        let rows = pairwise::rows(&levels, &apart_by_index)
            .expect("the table's pairs apart imply no other");
        for (a, first) in FACTORS.iter().enumerate() {
            for (b, second) in FACTORS.iter().enumerate().skip(a + 1) {
                for (x, one) in first.levels.iter().enumerate() {
                    for (y, other) in second.levels.iter().enumerate() {
                        assert_eq!(
                            rows.iter().any(|row| row[a] == x && row[b] == y),
                            !apart_by_index(
                                Pair::of(
                                    pairwise::Level {
                                        factor: a,
                                        level: x
                                    },
                                    pairwise::Level {
                                        factor: b,
                                        level: y
                                    }
                                )
                                .expect("two factors")
                            ),
                            "{}={} beside {}={}",
                            first.name,
                            one.0,
                            second.name,
                            other.0
                        );
                    }
                }
            }
        }
    }
}
