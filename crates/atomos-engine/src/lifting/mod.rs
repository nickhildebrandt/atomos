// SPDX-License-Identifier: Apache-2.0

//! Lifting: what a program action changed, read from its layer as typed
//! observed resources, and refused where it lands where bytes atomos did
//! not write never may (decision 0326 points 13, 14 and 18; roadmap
//! M15.95; the study `foreignsoftware`, §5.4 and D-11, D-11a, D-13, D-30,
//! D-34).
//!
//! A program action -- a project's command (roadmap M3.147), a recipe's
//! tools -- runs code atomos did not write, and what it changed comes back
//! as the overlay's upper layer, read by the sandbox's reader
//! ([`crate::sandbox::read_upper`], Q-117). Lifting turns that layer into
//! what the rest of atomos reasons about, in one pass and by one table:
//!
//! 1. **Normalised** ([`normal`]): a copy-up that changed nothing is no
//!    change; logs, caches, a machine's identity, bytecode stamped with a
//!    time and what a booted machine mounts over are dropped by rule, and
//!    counted.
//! 2. **Hard errors by kind** ([`secrets`]), never acknowledged: a private
//!    key, a keystore, an SSH host key, a granted secret's bytes -- raw, in
//!    base64 or in hexadecimal -- (`generated-secret`), and a path naming
//!    the build machine's kernel (`build-host-leaked`).
//! 3. **The closed list** ([`places::Point`]) of activation points and
//!    trust anchors, kept in one place: refused naming the path, held until
//!    acknowledged path by path where no typed form can exist
//!    (`activation-point-laid`), and refused where one does. Cron's tables
//!    and init scripts, which atomos never runs, are held too
//!    (`cron-or-init-script`).
//! 4. **The typed kinds** ([`kinds`]): accounts and groups as contributions
//!    to the accounts' aggregate, units and drop-ins, kernel parameters,
//!    kernel modules' settings and the directories systemd-tmpfiles makes
//!    -- each rendered again by its kind's writer, the action's bytes left
//!    behind; enablement taken back (Q-398, `enablement-taken-back`); a
//!    change to what the package step owns refused.
//! 5. **Everything else** a [`File`], [`Directory`] or [`Link`] owned by
//!    the action and
//!    kept as it laid it -- only within what the action claims, its
//!    outputs, or anywhere where it is granted to write the tree; never
//!    owned by an identifier no account has (`owner-not-allocated`), and
//!    no link, search path or unit's program leading into a place a booted
//!    machine writes (`landed-out-of-place`).
//!
//! Every resource lifted is an [`Observed`] one, the action's provenance
//! on it; every whiteout of a path the tree held is a claim on that path,
//! since nothing is deleted at random (Q-519). What was lifted is said in
//! one line ([`Lifted::summary`]), the action's entry in the build record
//! and the risk analysis. Every refusal is said at once, each by its
//! identifier ([`Refused`]).

pub mod kinds;
pub mod normal;
pub mod places;
pub mod secrets;

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::resource::{Command, Directory, File, Link, Mode, Output, Owner};
use atomos_composition::{Observed, Provenance, Resource};
use atomos_config::warnings::{self, Warning};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_objects::{Name, NormalPath, Object, TreePath};

use self::kinds::Verdict;
use self::normal::Dropped;
use self::places::{Point, Scheduler};
use self::secrets::{Granted, Leak};
use crate::sandbox::Changes;

/// The action whose layer is lifted: who declared it, what it claims and
/// what it was granted.
#[derive(Debug)]
pub struct Action<'a> {
    /// Its provenance, which every resource lifted from it carries.
    pub provenance: &'a Provenance,
    /// The program it runs, by its path in the image: with the provenance,
    /// how a refusal names the action.
    pub program: &'a NormalPath,
    /// What it claims: the paths and subtrees it generates.
    pub outputs: &'a BTreeSet<Output>,
    /// Whether it may write the tree beyond its outputs.
    pub writes_tree: bool,
    /// The secrets it was granted, whose bytes its layer may not hold.
    pub secrets: &'a [Granted<'a>],
}

impl<'a> Action<'a> {
    /// A project's command, as declared with `provenance`, and the bytes of
    /// the secrets its grants hand it.
    #[must_use]
    pub fn command(
        command: &'a Command,
        provenance: &'a Provenance,
        secrets: &'a [Granted<'a>],
    ) -> Self {
        Self {
            provenance,
            program: &command.program,
            outputs: &command.outputs,
            writes_tree: command.grants.writes_tree,
            secrets,
        }
    }

    /// Whether the action claims `path`, or may write it.
    fn claims(&self, path: &NormalPath) -> bool {
        self.writes_tree
            || self.outputs.iter().any(|output| match output {
                Output::Path(claimed) => claimed == path,
                Output::Subtree(claimed) => path.within(claimed),
            })
    }
}

/// What lifting knows of the machine the build runs on and of the machine
/// it builds for.
#[derive(Debug)]
pub struct Surroundings<'a> {
    /// The releases of the build machine's kernel, which no path may name.
    pub build_host: &'a BTreeSet<String>,
    /// Where the image's pools' datasets are mounted: places a booted
    /// machine writes, beside `/var`, `/home`, `/srv`, `/tmp` and `/run`.
    pub pools: &'a [NormalPath],
}

/// What an action left, lifted.
#[derive(Debug, Default)]
pub struct Lifted {
    /// The resources lifted, each with the action's provenance, in the
    /// order of their places.
    pub observed: Vec<Observed>,
    /// What is kept as the action laid it, by the image's keys: the files,
    /// directories and links among [`Lifted::observed`], and what an
    /// activation point held until acknowledged holds.
    pub kept: BTreeMap<String, Entry>,
    /// The objects the action claims beyond its resources: each path of
    /// the tree it took away, each account and group it took away.
    pub claims: BTreeSet<Object>,
    /// Its findings: held until acknowledged, and information.
    pub findings: Vec<Warning>,
    /// How many of each it was, for its summary.
    pub tally: Tally,
}

/// The counts a summary says.
#[derive(Debug, Default)]
pub struct Tally {
    accounts: usize,
    groups: usize,
    units: usize,
    drop_ins: usize,
    parameters: usize,
    modules: usize,
    tmpfiles: usize,
    files: usize,
    directories: usize,
    links: usize,
    taken_back: usize,
    held: usize,
    writable: usize,
    scheduled: usize,
    taken_away: usize,
    dropped: BTreeMap<Dropped, usize>,
}

impl Lifted {
    /// The one line that says what the action made: `made 1 account, 2
    /// units and 41 files under /opt/example; took back 1 enablement;
    /// dropped 3 logs` -- the action's entry in the build record and the
    /// risk analysis (the study's §5.4).
    #[must_use]
    pub fn summary(&self) -> String {
        let tally = &self.tally;
        let made = said([
            (tally.accounts, "account", "accounts"),
            (tally.groups, "group", "groups"),
            (tally.units, "unit", "units"),
            (tally.drop_ins, "drop-in", "drop-ins"),
            (tally.parameters, "kernel parameter", "kernel parameters"),
            (
                tally.modules,
                "kernel module's setting",
                "kernel modules' settings",
            ),
            (
                tally.tmpfiles,
                "directory made at boot",
                "directories made at boot",
            ),
            (tally.files, "file", "files"),
            (tally.directories, "directory", "directories"),
            (tally.links, "link", "links"),
        ]);
        let mut parts = Vec::new();
        if let Some(made) = made {
            let under = self
                .common_place()
                .map_or_else(String::new, |place| format!(" under {place}"));
            parts.push(format!("made {made}{under}"));
        }
        if let Some(taken_back) = said([(tally.taken_back, "enablement", "enablements")]) {
            parts.push(format!("took back {taken_back}"));
        }
        if let Some(taken_away) = said([(tally.taken_away, "path", "paths")]) {
            parts.push(format!("took away {taken_away}"));
        }
        if let Some(held) = said([
            (tally.held, "activation point", "activation points"),
            (
                tally.writable,
                "path every account may write",
                "paths every account may write",
            ),
            (
                tally.scheduled,
                "cron or init script",
                "cron or init scripts",
            ),
        ]) {
            parts.push(format!("held {held}"));
        }
        let dropped = Dropped::ALL.map(|class| {
            let (one, many) = class.nouns();
            (
                tally.dropped.get(&class).copied().unwrap_or_default(),
                one,
                many,
            )
        });
        if let Some(dropped) = said(dropped) {
            parts.push(format!("dropped {dropped}"));
        }
        if parts.is_empty() {
            "changed nothing".to_owned()
        } else {
            parts.join("; ")
        }
    }

    /// The deepest directory every file, directory and link lifted lies
    /// in, where that is not the root.
    fn common_place(&self) -> Option<String> {
        let laid: Vec<&str> = self
            .observed
            .iter()
            .filter_map(|observed| match &observed.resource {
                Resource::File(File { path, .. })
                | Resource::Directory(Directory { path, .. })
                | Resource::Link(Link { path, .. }) => Some(path.text()),
                _ => None,
            })
            .collect();
        let mut paths = laid
            .iter()
            .map(|path| path.split('/').skip(1).collect::<Vec<_>>());
        let first = paths.next()?;
        let common = paths.fold(first, |common, path| {
            common
                .iter()
                .zip(&path)
                .take_while(|(left, right)| left == right)
                .map(|(left, _)| *left)
                .collect()
        });
        // A path that is itself the one laid names a file, not a place.
        let directory = match common.split_last() {
            Some((_, directory)) if laid.len() == 1 => directory,
            _ => &common[..],
        };
        (!directory.is_empty()).then(|| format!("/{}", directory.join("/")))
    }
}

/// Counts said as English says them -- `1 account`, `2 units` -- the ones
/// that are not 0, joined as a list; none where all are.
fn said<const N: usize>(counts: [(usize, &str, &str); N]) -> Option<String> {
    let said: Vec<String> = counts
        .into_iter()
        .filter(|(count, _, _)| *count > 0)
        .map(|(count, one, many)| format!("{count} {}", if count == 1 { one } else { many }))
        .collect();
    (!said.is_empty()).then(|| listed(&said))
}

/// `a`, `a and b`, `a, b and c`.
fn listed(items: &[String]) -> String {
    match items.split_last() {
        Some((last, init)) if !init.is_empty() => format!("{} and {last}", init.join(", ")),
        _ => items.concat(),
    }
}

/// Why an action's layer is refused: every reason at once, each a finding
/// of its own identifier, so that a person sees all of them in one build.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", errors(.reasons))]
pub struct Refused {
    /// The reasons, in the order of their places.
    pub reasons: Vec<Warning>,
    /// What lifting found beside them -- held and information, as a
    /// lifted layer says them -- so that the build says all at once.
    pub findings: Vec<Warning>,
}

/// Each reason on a line of its own, `error[<id>]: <text>`.
fn errors(reasons: &[Warning]) -> String {
    reasons
        .iter()
        .map(|reason| format!("error[{}]: {}", reason.id(), reason.text))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Lift what `action` left -- `changes`, read off its layer over `below`,
/// the tree before it -- into observed resources, findings and claims.
///
/// # Errors
///
/// [`Refused`], with every reason the layer is refused for: a secret, the
/// build machine, an activation point that has a typed form, bytes outside
/// what the action claims or in a typed place and not in its kind's form,
/// a change to what the package step owns, a program, library or link
/// leading into a place a booted machine writes, and an owner no account
/// is.
pub fn lift(
    changes: &Changes,
    below: &Rootfs,
    action: &Action<'_>,
    surroundings: &Surroundings<'_>,
) -> Result<Lifted, Refused> {
    let mut lifting = Lifting {
        action,
        surroundings,
        below,
        layer: changes.kept.entries(),
        gone: &changes.gone,
        releases: secrets::foreign_releases(surroundings.build_host, below),
        lifted: Lifted::default(),
        refused: Vec::new(),
        users: BTreeMap::new(),
        groups: BTreeMap::new(),
    };
    lifting.accounts();
    let named = further_names(lifting.layer);
    for (key, entry) in lifting.layer {
        lifting.entry(key, named.get(key).unwrap_or(entry));
    }
    // A further name kept beside the file it names stays one; beside none,
    // it is kept as the file.
    for (key, entry) in lifting.layer {
        if let Content::HardLink(first) = &entry.content
            && lifting.lifted.kept.contains_key(first)
            && let Some(kept) = lifting.lifted.kept.get_mut(key)
        {
            kept.clone_from(entry);
        }
    }
    for gone in &changes.gone {
        lifting.taken_away(gone);
    }
    if lifting.refused.is_empty() {
        Ok(lifting.lifted)
    } else {
        Err(Refused {
            reasons: lifting.refused,
            findings: lifting.lifted.findings,
        })
    }
}

/// Each further name of a file in the layer -- the reader gives a file's
/// bytes to its first name alone -- as the file it names, so that every
/// check reads the bytes under every name.
fn further_names(layer: &BTreeMap<String, Entry>) -> BTreeMap<String, Entry> {
    layer
        .iter()
        .filter_map(|(key, entry)| {
            let Content::HardLink(first) = &entry.content else {
                return None;
            };
            let bytes = file_of(layer.get(first)?)?;
            let mut named = entry.clone();
            named.content = Content::File(bytes.to_vec());
            Some((key.clone(), named))
        })
        .collect()
}

/// One lifting under way.
struct Lifting<'a> {
    action: &'a Action<'a>,
    surroundings: &'a Surroundings<'a>,
    below: &'a Rootfs,
    layer: &'a BTreeMap<String, Entry>,
    /// The paths of the tree the action took away.
    gone: &'a [String],
    releases: BTreeSet<String>,
    lifted: Lifted,
    refused: Vec<Warning>,
    /// The tree's accounts after the action, by user identifier.
    users: BTreeMap<u32, Name>,
    /// Its groups, by group identifier.
    groups: BTreeMap<u32, Name>,
}

impl<'a> Lifting<'a> {
    /// The text of an accounts' database after the action: the layer's, or
    /// the tree's where the action left it as it was.
    fn database(&self, key: &str) -> Option<String> {
        let laid = self.layer.get(key).and_then(file_of);
        String::from_utf8(laid.or_else(|| file(self.below, key))?.to_vec()).ok()
    }

    /// The accounts and groups the action made, changed or took away, and
    /// who the tree's identifiers are after it.
    fn accounts(&mut self) {
        let before = |key| String::from_utf8_lossy(file(self.below, key).unwrap_or_default());
        let passwd_before = before("etc/passwd").into_owned();
        let group_before = before("etc/group").into_owned();
        let passwd_after = self.database("etc/passwd").unwrap_or_default();
        let group_after = self.database("etc/group").unwrap_or_default();
        // The first entry of an identifier is whom the system names for it
        // (getpwuid(3) reads in order).
        for (uid, name) in atomos_accounts::passwd::entries(&passwd_after)
            .filter_map(|entry| Some((entry.uid, Name::read(entry.name).ok()?)))
        {
            self.users.entry(uid).or_insert(name);
        }
        for (gid, name) in atomos_accounts::group::entries(&group_after)
            .filter_map(|entry| Some((entry.gid, Name::read(entry.name).ok()?)))
        {
            self.groups.entry(gid).or_insert(name);
        }
        // A database the action left that is not text is none.
        if let Some(key) = ["etc/passwd", "etc/group"].into_iter().find(|key| {
            self.layer
                .get(*key)
                .and_then(file_of)
                .is_some_and(|bytes| std::str::from_utf8(bytes).is_err())
        }) {
            self.out_of_place(
                key,
                "the accounts after it are not the accounts' databases: it is not UTF-8",
            );
            return;
        }
        let changed = ["etc/passwd", "etc/group"].into_iter().any(|key| {
            self.layer
                .get(key)
                .is_some_and(|entry| !normal::unchanged(key, entry, self.below))
        });
        if !changed {
            return;
        }
        match kinds::accounts(
            (&passwd_before, &group_before),
            (&passwd_after, &group_after),
        ) {
            Ok((resources, claims)) => {
                for resource in resources {
                    self.observe(resource);
                }
                self.lifted.claims.extend(claims);
            }
            Err(error) => self.out_of_place(
                "etc/passwd",
                &format!(
                    "the accounts after it are not the accounts' databases: {}",
                    atomos_error::said(&error)
                ),
            ),
        }
    }

    /// Lift one entry of the layer.
    fn entry(&mut self, key: &str, entry: &Entry) {
        if normal::unchanged(key, entry, self.below) || kinds::of_the_accounts(key) {
            return;
        }
        // A granted secret's bytes fail the action wherever it wrote them,
        // a log the image drops too (decision 0326 point 9).
        let leak = secrets::leak(key, entry, self.action.secrets, &self.releases);
        if let Some(class) = Dropped::of(key, entry)
            && !matches!(leak, Some(Leak::Granted { .. }))
        {
            *self.lifted.tally.dropped.entry(class).or_default() += 1;
            return;
        }
        if let Some(leak) = leak {
            let refusal = match leak {
                Leak::BuildHost(_) => Warning::new(
                    &warnings::BUILD_HOST_LEAKED,
                    format!(
                        "/{key} names {leak}: the build machine's, which no machine of the image \
                         runs, so the path leads nowhere there (decision 0326 point 14)"
                    ),
                ),
                Leak::Granted { .. } => Warning::new(
                    &warnings::GENERATED_SECRET,
                    format!(
                        "/{key} holds {leak}: a secret granted to an action never reaches its \
                         results (decision 0326 point 9)"
                    ),
                ),
                _ => Warning::new(
                    &warnings::GENERATED_SECRET,
                    format!(
                        "/{key} holds {leak}: every machine of the image would share it \
                         (decision 0326 point 14)"
                    ),
                ),
            };
            self.refused.push(refusal);
            return;
        }
        if let Some(scheduler) = Scheduler::of(key) {
            let Some(facts) = self.facts(key, entry) else {
                return;
            };
            self.lifted.tally.scheduled += 1;
            self.lifted.findings.push(
                Warning::held(
                    &warnings::CRON_OR_INIT_SCRIPT,
                    facts,
                    format!(
                        "/{key} is laid for {scheduler}, which atomos does not run: what it says \
                         is never done. A timer unit is the typed form"
                    ),
                )
                .of(format!("/{key}")),
            );
            return;
        }
        if let Some(point) = Point::at(key)
            && !matches!(entry.content, Content::Directory)
        {
            self.point(key, entry, point);
            return;
        }
        if places::package_step_s(key) {
            self.out_of_place(
                key,
                "it is what the package step owns -- dpkg's database, apt's sources and keyrings \
                 --, and an action never installs a package (decision 0326 point 14)",
            );
            return;
        }
        if matches!(entry.content, Content::Symlink(_))
            && let Some(unit) = kinds::enablement(key)
        {
            self.lifted.tally.taken_back += 1;
            self.lifted.findings.push(Warning::new(
                &warnings::ENABLEMENT_TAKEN_BACK,
                format!(
                    "/{key} starts, names or masks {unit}: taken back, as a service runs only \
                         as its module enables it (Q-398)"
                ),
            ));
            return;
        }
        if self.misleads(key, entry) {
            return;
        }
        if let Content::File(bytes) = &entry.content
            && let Some(verdict) = kinds::typed(key, bytes, self.surroundings.pools)
        {
            self.typed(key, entry, verdict);
            return;
        }
        self.laid(key, entry);
    }

    /// Whether `entry` is a link that would lead a reader past lifting --
    /// at or above a place of the closed list, where a typed kind lives --,
    /// refused if so. A further name of a file is read as the file
    /// (`further_names`), so a link here is a symbolic one.
    fn misleads(&mut self, key: &str, entry: &Entry) -> bool {
        let why = match &entry.content {
            Content::Symlink(_) if places::above_the_closed_list(key) => {
                "it is a link at or above a place of the closed list, which would lead its reader \
                 past lifting"
            }
            Content::Symlink(_) if kinds::leads_past_a_reach(key) => {
                "it is a link at, above or within a directory whose files are read for where \
                 they reach (D-30), which would lead that reading past them"
            }
            Content::Symlink(_) if kinds::typed_place(key) => {
                "it is a link where a typed kind lives, which reads only a file of its own form \
                 there"
            }
            _ => return false,
        };
        self.out_of_place(key, why);
        true
    }

    /// An activation point or a trust anchor: refused where a typed form
    /// exists, else held until acknowledged and laid as everything else is
    /// -- within the claim, by an owner the accounts know.
    fn point(&mut self, key: &str, entry: &Entry, point: Point) {
        let declared = point.declared();
        if point.typed() {
            self.out_of_place(
                key,
                &format!(
                    "it sets {point}, which has a typed form a person declares (decision 0326 \
                     point 13); {declared}"
                ),
            );
            return;
        }
        let Some(facts) = self.facts(key, entry) else {
            return;
        };
        self.lifted.tally.held += 1;
        self.lifted.findings.push(
            Warning::held(
                &warnings::ACTIVATION_POINT_LAID,
                facts,
                format!(
                    "/{key} is {point}: it runs or is trusted outside every review (decision \
                     0326 point 13); {declared}"
                ),
            )
            .of(format!("/{key}")),
        );
        self.laid(key, entry);
    }

    /// A file in a typed kind's place, as its kind read it.
    fn typed(&mut self, key: &str, entry: &Entry, verdict: Verdict) {
        match verdict {
            Verdict::Resources(resources) => {
                for resource in resources {
                    if let Resource::Tmpfiles(made) = &resource {
                        self.world_writable(
                            made.path.text(),
                            &format!(" (made at every boot by /{key})"),
                            u32::from(made.mode.bits()),
                            true,
                        );
                    }
                    self.observe(resource);
                }
            }
            Verdict::Point(point) => self.point(key, entry, point),
            Verdict::Unreadable(why) => self.out_of_place(
                key,
                &format!("it lies where a typed kind lives and is not in that kind's form: {why}"),
            ),
            Verdict::Writable(program) => self.out_of_place(
                key,
                &format!("it runs {program}, from a place a booted machine writes (D-30)"),
            ),
        }
    }

    /// Everything else: a file, a directory or a link the action owns,
    /// within what it claims.
    fn laid(&mut self, key: &str, entry: &Entry) {
        let Ok(path) = NormalPath::read(&format!("/{key}")) else {
            self.out_of_place(key, "it is no path in its one spelling");
            return;
        };
        let replaces = self.below.entries().contains_key(key);
        if !self.action.claims(&path) {
            // A directory the action made only to hold what it laid is said
            // by what it holds.
            let holds = matches!(entry.content, Content::Directory)
                && !replaces
                && self
                    .layer
                    .range(format!("{key}/")..)
                    .next()
                    .is_some_and(|(below, _)| places::within(below, key));
            if !holds {
                self.out_of_place(key, "it lies outside what the action claims");
            }
            return;
        }
        let read = match &entry.content {
            Content::Symlink(target) if kinds::reads_a_reach(key) => {
                match self.reach_of_link(key, target) {
                    Ok(bytes) => bytes,
                    Err(why) => {
                        self.out_of_place(key, &why);
                        return;
                    }
                }
            }
            _ => bytes_of(entry),
        };
        if let Some(why) = kinds::writable_reach(key, read, self.surroundings.pools) {
            self.out_of_place(key, &why);
            return;
        }
        let resource = match &entry.content {
            Content::Symlink(target) => {
                let target = match resolved(key, target) {
                    Ok(target) => target,
                    Err(why) => {
                        self.out_of_place(key, &why.to_string());
                        return;
                    }
                };
                if places::writable(target.text(), self.surroundings.pools) {
                    self.out_of_place(
                        key,
                        &format!(
                            "its link leads to {target}, a place a booted machine writes (D-30)"
                        ),
                    );
                    return;
                }
                if self.owner(key, entry).is_none() {
                    return;
                }
                self.lifted.tally.links += 1;
                Resource::Link(Link {
                    path,
                    target,
                    replaces,
                })
            }
            content => {
                let Some(owner) = self.owner(key, entry) else {
                    return;
                };
                let mode = Mode::permissions(entry.mode);
                let directory = matches!(content, Content::Directory);
                self.world_writable(&format!("/{key}"), "", entry.mode, directory);
                if directory {
                    self.lifted.tally.directories += 1;
                    Resource::Directory(Directory {
                        path,
                        mode,
                        owner,
                        exclusive: false,
                    })
                } else {
                    self.lifted.tally.files += 1;
                    Resource::File(File {
                        path,
                        content: atomos_composition::resource::Content::Laid(
                            atomos_cryptography::digest::content(bytes_of(entry)),
                        ),
                        mode,
                        owner,
                        replaces,
                    })
                }
            }
        };
        self.lifted.kept.insert(key.to_owned(), entry.clone());
        self.observe(resource);
    }

    /// A file or a directory every account may write, a directory without
    /// its sticky bit -- laid, or made at every boot as `by` says --:
    /// held, one finding a path (decision 0326 point 14).
    fn world_writable(&mut self, path: &str, by: &str, mode: u32, directory: bool) {
        const OTHERS_WRITE: u32 = 0o002;
        const STICKY: u32 = 0o1000;
        if mode & OTHERS_WRITE == 0 || (directory && mode & STICKY != 0) {
            return;
        }
        self.lifted.tally.writable += 1;
        let what = if directory {
            "a directory every account may write, without the sticky bit: any account may \
             change or take away what it holds"
        } else {
            "a file every account may write: any account may change what it says"
        };
        self.lifted.findings.push(
            Warning::held(
                &warnings::WORLD_WRITABLE_LAID,
                format!("mode {:04o}", mode & 0o7777),
                format!("{path}{by} is {what}"),
            )
            .of(path.to_owned()),
        );
    }

    /// Who owns an entry by name, or none, refused, where its identifier is
    /// no account's or group's the tree has after the action (decision 0326
    /// point 18).
    fn owner(&mut self, key: &str, entry: &Entry) -> Option<Owner> {
        let user = self.users.get(&entry.owner.uid).cloned();
        let group = self.groups.get(&entry.owner.gid).cloned();
        if let (Some(user), Some(group)) = (user, group) {
            return Some(Owner { user, group });
        }
        self.refused.push(Warning::new(
            &warnings::OWNER_NOT_ALLOCATED,
            format!(
                "/{key} is owned by {}:{}, an identifier no account or group of the image has, \
                 which the first account made later would own (decision 0326 point 18)",
                entry.owner.uid, entry.owner.gid
            ),
        ));
        None
    }

    /// A path of the tree the action took away: a claim on it.
    fn taken_away(&mut self, gone: &str) {
        let Some(was) = self.below.entries().get(gone) else {
            return;
        };
        if Dropped::of(gone, was).is_some() {
            return;
        }
        if places::package_step_s(gone) {
            self.out_of_place(
                gone,
                "it takes away what the package step owns -- dpkg's database, apt's sources and \
                 keyrings --, and an action never removes a package (decision 0326 point 14)",
            );
            return;
        }
        let path = NormalPath::read(&format!("/{gone}")).ok();
        if let Some(path) = &path
            && !self.action.claims(path)
        {
            self.refused.push(Warning::new(
                &warnings::LANDED_OUT_OF_PLACE,
                format!(
                    "{path} may not be taken away by the command {} of {}: it lies outside what \
                     the action claims, as bytes laid there would (decision 0326 point 13)",
                    self.action.program,
                    self.action.provenance.canonical()
                ),
            ));
            return;
        }
        self.lifted.tally.taken_away += usize::from(path.is_some());
        self.lifted.claims.extend(path.map(Object::Path));
    }

    /// The facts a held finding of an entry is acknowledged for, so that
    /// bytes changed lapse the acknowledgement: a file's digest; a link's
    /// target and the digest of the file it leads to -- the layer's, else
    /// the tree's --, since what the place runs or trusts is those bytes.
    /// A link that leads through a link, to a link, a directory or nothing
    /// is refused: no bytes there can be acknowledged.
    fn facts(&mut self, key: &str, entry: &Entry) -> Option<String> {
        let Content::Symlink(target) = &entry.content else {
            return Some(facts(entry));
        };
        let led = match resolved(key, target) {
            Ok(led) => led,
            Err(why) => {
                self.out_of_place(key, &why.to_string());
                return None;
            }
        };
        if let Some(bytes) = self.led_to(&led) {
            return Some(format!(
                "a link to {led}, {}",
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
            ));
        }
        self.out_of_place(
            key,
            &format!(
                "its link leads to {led}, where no file stands but a link, a directory or \
                 nothing, or through a link: no bytes there can be acknowledged"
            ),
        );
        None
    }

    /// What a link at `key` to `target`, where a file is read for where it
    /// reaches, is read as: the file it leads to, which must stand, or why
    /// it cannot be read. A mask, a link to `/dev/null`, is read as no file,
    /// as systemd reads it; a link out of the tree too, which `laid`
    /// refuses as any such link.
    fn reach_of_link(&self, key: &str, target: &str) -> Result<&'a [u8], String> {
        match resolved(key, target).map(|led| (self.led_to(&led), led)) {
            Ok((_, led)) if led.text() == "/dev/null" => Ok(&[]),
            Ok((Some(bytes), _)) => Ok(bytes),
            Ok((None, led)) => Err(format!(
                "its link leads to {led}, where no file stands but a link, a directory or \
                 nothing, or through a link: where it reaches cannot be read (D-30)"
            )),
            Err(_) => Ok(&[]),
        }
    }

    /// The bytes of the file a link leads to -- the layer's, else the
    /// tree's --, or none where a link, a directory or nothing stands
    /// there, or where the way to it leads through a link.
    fn led_to(&self, led: &TreePath) -> Option<&'a [u8]> {
        let at = led.text().trim_start_matches('/');
        let through = |tree: &BTreeMap<String, Entry>| {
            at.match_indices('/').any(|(end, _)| {
                tree.get(&at[..end])
                    .is_some_and(|entry| matches!(entry.content, Content::Symlink(_)))
            })
        };
        if through(self.layer) || through(self.below.entries()) {
            return None;
        }
        if self.layer.contains_key(at) {
            return bytes_at(self.layer, at);
        }
        if self.gone.iter().any(|gone| places::within(at, gone)) {
            return None;
        }
        bytes_at(self.below.entries(), at)
    }

    /// A resource lifted, with the action's provenance.
    fn observe(&mut self, resource: Resource) {
        let tally = &mut self.lifted.tally;
        match &resource {
            Resource::Account(_) => tally.accounts += 1,
            Resource::Group(_) => tally.groups += 1,
            Resource::Unit(_) => tally.units += 1,
            Resource::DropIn(_) => tally.drop_ins += 1,
            Resource::Sysctl(_) => tally.parameters += 1,
            Resource::KernelModule(_) => tally.modules += 1,
            Resource::Tmpfiles(_) => tally.tmpfiles += 1,
            _ => {}
        }
        self.lifted.observed.push(Observed {
            resource,
            provenance: self.action.provenance.clone(),
        });
    }

    /// A refusal: what the action laid at `key` may not land there.
    fn out_of_place(&mut self, key: &str, why: &str) {
        self.refused.push(Warning::new(
            &warnings::LANDED_OUT_OF_PLACE,
            format!("/{key} may not be laid by this action: {why}"),
        ));
    }
}

/// A file's bytes, or none for anything else.
fn bytes_of(entry: &Entry) -> &[u8] {
    file_of(entry).unwrap_or_default()
}

/// A file's bytes, if it is one.
fn file_of(entry: &Entry) -> Option<&[u8]> {
    match &entry.content {
        Content::File(bytes) => Some(bytes),
        _ => None,
    }
}

/// The bytes of the file at `key` in a tree, if a file is there: by its
/// key, as the layer is read, never through the tree's links.
fn file<'tree>(tree: &'tree Rootfs, key: &str) -> Option<&'tree [u8]> {
    file_of(tree.entries().get(key)?)
}

/// The bytes of the file at `key` in `tree`, a further name read as the
/// file it names.
fn bytes_at<'tree>(tree: &'tree BTreeMap<String, Entry>, key: &str) -> Option<&'tree [u8]> {
    match &tree.get(key)?.content {
        Content::File(bytes) => Some(bytes),
        Content::HardLink(first) => file_of(tree.get(first)?),
        Content::Directory | Content::Symlink(_) => None,
    }
}

/// The facts of an entry that is no link: a file's content by digest, a
/// further name standing as its file here (`further_names`).
fn facts(entry: &Entry) -> String {
    match &entry.content {
        Content::Directory => "a directory".to_owned(),
        _ => atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes_of(entry))),
    }
}

/// Where a link at `key` leads, as an absolute path in its one spelling:
/// its target, resolved against its directory where it is relative, a
/// leading `..` taken back component by component; or why it leads
/// nowhere lifting can say -- above the root, back out of a name by `..`,
/// which the kernel reads through whatever link that name is, or to no
/// path in its one spelling.
fn resolved(key: &str, target: &str) -> Result<TreePath, Misled> {
    let mut components: Vec<&str> = Vec::new();
    if !target.starts_with('/') {
        components.extend(key.split('/'));
        components.pop();
    }
    let mut named = false;
    for component in target.split('/') {
        match component {
            "" | "." => {}
            ".." if named => {
                return Err(Misled::BackOutOfAName);
            }
            ".." => {
                components.pop().ok_or(Misled::OutOfTheTree)?;
            }
            name => {
                named = true;
                components.push(name);
            }
        }
    }
    TreePath::read(&format!("/{}", components.join("/"))).map_err(|_| Misled::NoPath)
}

/// Why a link leads nowhere lifting can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum Misled {
    /// Its target climbs above the root.
    #[error("its link leads out of the tree")]
    OutOfTheTree,
    /// Its target takes a name back by `..`.
    #[error(
        "its link climbs back out of a name by .., which the kernel reads through whatever \
         link that name is"
    )]
    BackOutOfAName,
    /// Its target is no path in its one spelling.
    #[error("its link leads to no path in its one spelling")]
    NoPath,
}

#[cfg(test)]
mod tests;
