// SPDX-License-Identifier: Apache-2.0

//! The package tooling taken out of a finished image (M15.29, Q-402).
//!
//! atomos settles every package at build time: dpkg installs them in the
//! build sandbox, every maintainer script and trigger runs there, and an
//! image is replaced whole rather than upgraded in place (Q-319). So apt,
//! dpkg and its database, debconf, ucf, adduser and the Perl they bring are
//! build-time things, and the owner decided that a finished image keeps none
//! of them (Q-402, measurement 0090). This is the step that takes them out,
//! after the inventory -- the last reader of dpkg's database -- and before
//! the tree is packed.
//!
//! **Debian's semantics, from dpkg's own records.** What goes is decided
//! from the packages' relations as dpkg's status file says them, and taken
//! out by the packages' own file lists, read before dpkg goes:
//!
//! - The step refuses unless dpkg has nothing left to do: every package
//!   installed, no trigger pending, nothing in its journal. After it nobody
//!   could do it.
//! - The tooling goes -- apt, `sqv`, `gpgv`, the archive's keyring, dpkg,
//!   debconf, ucf, adduser -- with the packages of Priority `optional` that
//!   only what goes depends on (`libapt-pkg`). A package that stays and
//!   depends on debconf, ucf or adduser needs them for its maintainer
//!   scripts, which have run.
//! - Perl goes with them where no package that stays needs full Perl, the
//!   package `perl`, and no program that stays runs it: `perl-base` and the
//!   Perl modules (Section `perl`) that depend on it -- debconf's. Where one
//!   does, `perl-base` stays.
//! - Where a package that stays depends on a part of the tooling at run
//!   time -- `dpkg-dev` on dpkg, a configuration that asks for `gpgv` -- the
//!   step takes nothing out: dpkg's database stays true, or it is not there
//!   at all.
//! - What stays of the tooling is a part of the image like any other, and is
//!   not said; the build record keeps it, each with what kept it
//!   ([`manifest::Tooling`]), the owner's decision of 2026-12-13.
//! - A path a package that stays ships too stays; a path another package's
//!   diversion moved is taken out where it was moved to; each package's
//!   `copyright` stays, beside the licences of everything else.
//! - Where taking a package out would need its own script, or a trigger of
//!   a package that stays, to set something right -- a diversion it holds, an
//!   alternative chosen among its files, a trigger whose work the image keeps
//!   -- the step refuses, naming it.
//!
//! A program that stays keeps the interpreter its first line names, as a
//! dependency would: Debian lets a package use what is Essential without
//! declaring it, so its relations do not name every user of `perl-base`.
//! And a program a unit runs keeps itself and every file it sources by its
//! path: `make-ssl-cert` sources debconf's `confmodule`, and a unit that ran
//! it would stop at its first line on a machine without debconf.
//!
//! What stays is listed for the running machine at [`PACKAGE_LIST`], from
//! the record.

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::expectations::PACKAGE_LIST;
use atomos_debian::status;
use atomos_modulekit::rootfs::{Content, LastComponent, Rootfs, Unresolvable};

use crate::manifest;
use crate::units::SEARCHED;

/// Where dpkg keeps each package's control files: `<name>.list`, or
/// `<name>:<architecture>.list`, and its `.triggers`.
const INFO: &str = "var/lib/dpkg/info/";

/// dpkg's record of the diversions: three lines each -- the path, where it
/// was moved to, and the package that moved it.
const DIVERSIONS: &str = "var/lib/dpkg/diversions";

/// dpkg's record of the triggers: a file per explicit trigger naming the
/// packages interested in it, `File` for the paths packages are interested
/// in, and `Unincorp` for what is activated and not yet recorded.
const TRIGGERS: &str = "var/lib/dpkg/triggers/";

/// dpkg's journal: what it changed and has not yet written into its status
/// file.
const UPDATES: &str = "var/lib/dpkg/updates/";

/// Where each alternative is chosen: a link to the path that is its choice.
const ALTERNATIVES: &str = "etc/alternatives/";

/// Where a package's licence is, under its own name.
const DOCUMENTATION: &str = "usr/share/doc/";

/// The package tooling: what fetches, verifies, installs and configures
/// packages.
const TOOLING: &[&str] = &[
    "apt",
    "sqv",
    "gpgv",
    "debian-archive-keyring",
    "dpkg",
    "debconf",
    "ucf",
    "adduser",
];

/// Of the tooling, what only maintainer scripts call: a dependency on one of
/// these is a script's, and every script has run (Q-402). debconf asks the
/// questions of a package's `config` and `postinst`, ucf keeps the
/// configuration files a `postinst` writes, adduser makes the accounts it
/// makes.
const FOR_THE_SCRIPTS: &[&str] = &["debconf", "ucf", "adduser"];

/// Perl's interpreter, which every Debian has.
const PERL: &str = "perl-base";

/// Full Perl, its modules and library: what a program that is written in
/// Perl depends on.
const FULL_PERL: &str = "perl";

/// The archive's section of Perl's modules.
const PERL_SECTION: &str = "perl";

/// What a package keeps beside its own files, which goes with it: dpkg's
/// database and configuration, its logs (links to nothing, which atomos
/// makes), deb-systemd-helper's record of what scripts enabled, and what
/// `lintian` reads of every package; apt's state, settings, cache and log;
/// debconf's answers; ucf's record of the files it keeps. What `reportbug`
/// reads of a package dpkg never unpacks (`atomos_modules::apt`).
const PLACES: &[(&str, &[&str])] = &[
    (
        "dpkg",
        &[
            "var/lib/dpkg",
            "etc/dpkg",
            "var/log/dpkg.log",
            "var/log/alternatives.log",
            "var/lib/systemd/deb-systemd-helper-enabled",
            "var/lib/systemd/deb-systemd-helper-masked",
            "usr/share/lintian",
        ],
    ),
    (
        "apt",
        &["var/lib/apt", "etc/apt", "var/cache/apt", "var/log/apt"],
    ),
    ("debconf", &["var/cache/debconf"]),
    ("ucf", &["var/lib/ucf"]),
];

/// The triggers taking the tooling out sets off whose work no image keeps:
/// dpkg would run them, and nothing is lost where it cannot.
const WORK_NOT_KEPT: &[&str] = &[
    // man-db's index of the manual pages, which no image carries: the
    // package facility empties /var/cache/man after every install, and man
    // finds a page without it.
    "/usr/share/man",
];

/// The relations a package cannot be installed without: what dpkg holds a
/// removal to.
const DEPENDS: &[&str] = &["Pre-Depends", "Depends"];

/// The relations that keep a package installed for another's sake, as
/// apt's autoremove counts them (`APT::AutoRemove::RecommendsImportant` and
/// `SuggestsImportant`, both true by default).
const WANTS: &[&str] = &["Pre-Depends", "Depends", "Recommends", "Suggests"];

atomos_error::error! {
    /// Why the tooling could not be taken out.
    #[derive(Debug)]
    pub enum Refusal {
        /// dpkg's database does not read.
        #[error("dpkg's database in the image does not read")]
        Database(#[source] status::Error),
        /// A package is in another state than installed.
        #[error(
            "{package} is {status} rather than installed: dpkg has work left on it, and once dpkg is \
             taken out of the image (Q-402) nothing could finish it. A package step stopped half-way; \
             build again with --fresh"
        )]
        Unfinished {
            /// The package.
            package: String,
            /// Its status, as dpkg's status file says it.
            status: String,
        },
        /// Triggers are waiting to run.
        #[error(
            "triggers are still waiting to run ({0}): once dpkg is taken out of the image (Q-402) \
             nothing could run them. A package step stopped half-way; build again with --fresh"
        )]
        Pending(String),
        /// A package that goes with the tooling has no list of its files.
        #[error(
            "{0} goes with the package tooling (Q-402), and dpkg keeps no list of its files to take \
             it out by"
        )]
        Unlisted(String),
        /// A package that goes holds a diversion of a path.
        #[error(
            "{package} goes with the package tooling (Q-402), and it diverts {path}: only its own \
             script could put that back"
        )]
        Diverts {
            /// The package.
            package: String,
            /// The path it diverts.
            path: String,
        },
        /// An alternative's choice is a file of a package that goes.
        #[error(
            "the alternative {alternative} is {path}, which {package} ships, and {package} goes with \
             the package tooling (Q-402): only its own script could choose another"
        )]
        Chosen {
            /// The alternative.
            alternative: String,
            /// Its choice.
            path: String,
            /// The package that ships the choice.
            package: String,
        },
        /// Taking a package out sets off a trigger whose work the image keeps.
        #[error(
            "taking {package} out with the package tooling (Q-402) sets off the trigger {trigger} of \
             {interested}, which only dpkg could run"
        )]
        Trigger {
            /// The package taken out.
            package: String,
            /// The trigger, by its name or the path it watches.
            trigger: String,
            /// The package interested in it.
            interested: String,
        },
        /// The tree could not be changed.
        #[error("the image's tree could not be changed")]
        Tree(#[source] Box<atomos_modulekit::rootfs::Error>),
        /// A path the packages or the units name goes round the image's
        /// symbolic links: a fault of whatever laid them, said rather than
        /// answered for another file.
        #[error("taking the package tooling out of the image (Q-402)")]
        Unresolvable(#[source] Unresolvable),
    }
}

/// What the step did.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Taken {
    /// The packages taken out, by name, in order.
    pub packages: Vec<String>,
    /// How many paths went.
    pub paths: usize,
    /// The packages of the tooling that stayed, each with what kept it.
    pub kept: Vec<manifest::Kept>,
}

/// Take the package tooling out of `image`, and write its list of the
/// packages it carries from `recorded`, the inventory's -- `asked` being
/// what the build's steps installed by name.
///
/// # Errors
///
/// [`Refusal`]: dpkg has work left, or taking a package out would need a
/// script or a trigger to set something right.
pub fn take_out(
    image: &mut Rootfs,
    asked: &BTreeSet<&str>,
    recorded: &[manifest::Package],
) -> Result<Taken, Refusal> {
    let status = image
        .entries()
        .get(status::RELATIVE)
        .and_then(|entry| match &entry.content {
            Content::File(status) => Some(String::from_utf8_lossy(status).into_owned()),
            _ => None,
        })
        .unwrap_or_default();
    let packages: Vec<Package<'_>> = status::read(&status)
        .map_err(Refusal::Database)?
        .into_iter()
        .map(Package::of)
        .collect::<Result<_, _>>()
        .map_err(Refusal::Database)?;
    finished(image, &packages)?;
    let lists = lists(image, &packages)?;
    // What a step asked for stays, and so does what a program that stays
    // runs: Debian lets a package use what is Essential without naming it,
    // so its relations do not say every user of Perl -- the program's first
    // line does -- and a program a unit runs needs what it sources, as
    // make-ssl-cert needs debconf. Asked again until nothing more is needed.
    let mut wanted: Wanted = asked
        .iter()
        .map(|name| {
            (
                (*name).to_owned(),
                format!("a step of this build asks for {name}"),
            )
        })
        .collect();
    let decided = loop {
        let decided = decide(&packages, &wanted);
        let needed: Wanted = needed(image, &decided.removed, &lists)?
            .into_iter()
            .filter(|(package, _)| !wanted.contains_key(package))
            .collect();
        if needed.is_empty() {
            break decided;
        }
        wanted.extend(needed);
    };
    let (gone, directories) = paths(image, &decided.removed, &lists)?;
    let before: BTreeSet<String> = image.entries().keys().cloned().collect();
    let names: BTreeSet<&str> = decided.removed.iter().map(String::as_str).collect();
    changed(image, &gone, &directories, &listed(recorded, &names))
        .map_err(|error| Refusal::Tree(Box::new(error)))?;
    let removed: BTreeSet<&str> = before
        .iter()
        .map(String::as_str)
        .filter(|path| !image.entries().contains_key(*path))
        .collect();
    Ok(Taken {
        kept: decided.kept,
        paths: removed.len(),
        packages: decided.removed.into_iter().collect(),
    })
}

/// `gone` taken out of `image`, then each of `directories` that nothing is
/// left in, deepest first, and the image's list of its packages, `list`,
/// written.
#[expect(
    clippy::disallowed_methods,
    reason = "what a build's tool changed in the sandbox goes into the tree as that filesystem has it, systemd's directories open to it as to the package manager (ci/owners.tsv)"
)]
fn changed(
    image: &mut Rootfs,
    gone: &[String],
    directories: &BTreeSet<String>,
    list: &str,
) -> Result<(), atomos_modulekit::rootfs::Error> {
    image.undergo(gone, Vec::new())?;
    for directory in directories.iter().rev() {
        let under = format!("{directory}/");
        let empty = !image
            .entries()
            .range(under.clone()..)
            .next()
            .is_some_and(|(path, _)| path.starts_with(&under));
        if empty {
            image.undergo(std::slice::from_ref(directory), Vec::new())?;
        }
    }
    image.write(PACKAGE_LIST, list.as_bytes(), 0o644)
}

/// The image's list: a paragraph for each package `recorded` names that is
/// not `gone`, its name, version and architecture.
fn listed(recorded: &[manifest::Package], gone: &BTreeSet<&str>) -> String {
    recorded
        .iter()
        .filter(|package| !gone.contains(package.name.as_str()))
        .map(|package| {
            format!(
                "Package: {}\nVersion: {}\nArchitecture: {}\n",
                package.name, package.version, package.architecture
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Refuse unless dpkg has nothing left to do: every package installed --
/// to be kept installed or held -- no trigger waiting on one, and nothing
/// in its journal or among the triggers it has not recorded yet.
fn finished(image: &Rootfs, packages: &[Package<'_>]) -> Result<(), Refusal> {
    for package in packages {
        if !package.status.status.settled() {
            return Err(Refusal::Unfinished {
                package: package.name().to_owned(),
                status: package.field("Status").into_owned(),
            });
        }
    }
    let waiting: Vec<&str> = packages
        .iter()
        .filter(|package| {
            !package.field("Triggers-Pending").is_empty()
                || !package.field("Triggers-Awaited").is_empty()
        })
        .map(Package::name)
        .collect();
    if !waiting.is_empty() {
        return Err(Refusal::Pending(waiting.join(", ")));
    }
    let unrecorded = image
        .entries()
        .get(&format!("{TRIGGERS}Unincorp"))
        .is_some_and(
            |entry| matches!(&entry.content, Content::File(text) if !text.trim_ascii().is_empty()),
        );
    let journal = image
        .entries()
        .range(UPDATES.to_owned()..)
        .take_while(|(path, _)| path.starts_with(UPDATES))
        .any(|(_, entry)| matches!(entry.content, Content::File(_)));
    if unrecorded || journal {
        return Err(Refusal::Pending(
            if unrecorded {
                "activated, and not yet recorded in dpkg's status file"
            } else {
                "in dpkg's journal, and not yet in its status file"
            }
            .to_owned(),
        ));
    }
    Ok(())
}

/// What the step decided: the packages that go, and those of the tooling
/// that stay, each with what kept it.
#[derive(Debug, PartialEq, Eq, Default)]
struct Decided {
    removed: BTreeSet<String>,
    kept: Vec<manifest::Kept>,
}

/// A package as dpkg's database has it (atomos-debian's reader, decision
/// 0273), with the names each relationship of its [`WANTS`] names and the
/// virtual packages it provides, read once.
struct Package<'a> {
    status: status::Package<'a>,
    /// Each field of [`WANTS`]: its relationships, each by the names of its
    /// alternatives.
    relations: BTreeMap<&'static str, Vec<Vec<String>>>,
    /// The virtual packages it provides, by name.
    provides: Vec<String>,
}

impl<'a> Package<'a> {
    /// `status`, its relationships and what it provides read.
    fn of(status: status::Package<'a>) -> Result<Self, status::Error> {
        let mut relations = BTreeMap::new();
        for field in WANTS {
            let named = status
                .relations(field)?
                .into_iter()
                .map(|relation| {
                    relation
                        .alternatives
                        .into_iter()
                        .map(|alternative| alternative.name)
                        .collect()
                })
                .collect();
            relations.insert(*field, named);
        }
        let provides = status
            .provides()?
            .into_iter()
            .map(|provided| provided.name)
            .collect();
        Ok(Self {
            status,
            relations,
            provides,
        })
    }

    /// Its name.
    fn name(&self) -> &'a str {
        self.status.name
    }

    /// A field's value as one line; empty for a field it does not have.
    fn field(&self, name: &str) -> std::borrow::Cow<'a, str> {
        self.status
            .paragraph
            .get(name)
            .map_or_default(|value| value.folded())
    }

    /// The relationships of `field`, one of [`WANTS`], each by the names of
    /// its alternatives.
    fn relations_in(&self, field: &str) -> impl Iterator<Item = Vec<&str>> {
        self.relations
            .get(field)
            .into_iter()
            .flatten()
            .map(|alternatives| alternatives.iter().map(String::as_str).collect())
    }
}

/// The installed packages as dpkg relates them: each by its name and by
/// every virtual name it provides.
struct Graph<'p, 'a> {
    packages: &'p [Package<'a>],
    known_as: BTreeMap<&'p str, Vec<&'p str>>,
}

impl<'p, 'a> Graph<'p, 'a> {
    fn of(packages: &'p [Package<'a>]) -> Self {
        let mut known_as: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for package in packages {
            known_as
                .entry(package.name())
                .or_default()
                .push(package.name());
            for provided in &package.provides {
                known_as.entry(provided).or_default().push(package.name());
            }
        }
        Self { packages, known_as }
    }

    fn installed(&self, name: &str) -> bool {
        self.packages.iter().any(|package| package.name() == name)
    }

    /// Each relation of `package`'s `Pre-Depends` and `Depends`, by the
    /// packages installed that satisfy it.
    fn relations(&self, package: &Package<'_>) -> Vec<Vec<&'p str>> {
        self.relations_in(package, DEPENDS)
    }

    /// Each relation of `package`'s `fields`, by the packages installed that
    /// satisfy it.
    fn relations_in(&self, package: &Package<'_>, fields: &[&str]) -> Vec<Vec<&'p str>> {
        fields
            .iter()
            .flat_map(|field| package.relations_in(field))
            .map(|alternatives| {
                let mut by: Vec<&str> = alternatives
                    .iter()
                    .flat_map(|name| self.known_as.get(name).into_iter().flatten().copied())
                    .collect();
                by.sort_unstable();
                by.dedup();
                by
            })
            .collect()
    }

    /// Whether `package` depends on any of `names`.
    fn depends_on(&self, package: &Package<'_>, names: &BTreeSet<&str>) -> bool {
        self.relations(package)
            .iter()
            .flatten()
            .any(|by| names.contains(by))
    }

    /// Whether `package` names `name` in any relation that keeps a package
    /// installed for its sake, as apt's autoremove counts them.
    fn wants(&self, package: &Package<'_>, name: &str) -> bool {
        self.relations_in(package, WANTS)
            .iter()
            .flatten()
            .any(|by| *by == name)
    }
}

/// What goes, by dpkg's relations, and what stays and why.
fn decide(packages: &[Package<'_>], wanted: &Wanted) -> Decided {
    let graph = Graph::of(packages);
    if let Some(because) = TOOLING
        .iter()
        .filter(|root| graph.installed(root))
        .find_map(|root| wanted.get(*root))
    {
        return kept_whole(&graph, because);
    }
    let mut removed: BTreeSet<&str> = TOOLING
        .iter()
        .copied()
        .filter(|root| graph.installed(root))
        .collect();
    let kept = match perl(&graph, wanted) {
        Perl::Goes(modules) => {
            removed.extend(modules);
            Vec::new()
        }
        Perl::Stays(because) => vec![manifest::Kept {
            package: PERL.to_owned(),
            because,
        }],
    };
    only_theirs(&graph, &mut removed, wanted);
    let mut not_needed: BTreeSet<&str> = FOR_THE_SCRIPTS.iter().copied().collect();
    if kept.is_empty() {
        not_needed.extend(removed.iter().copied().filter(|name| perl_s(&graph, name)));
    }
    for package in packages
        .iter()
        .filter(|package| !removed.contains(package.name()))
    {
        for by in graph.relations(package) {
            let broken = !by.is_empty() && by.iter().all(|name| removed.contains(name));
            if broken && !by.iter().all(|name| not_needed.contains(name)) {
                return kept_whole(
                    &graph,
                    &format!("{} depends on {}", package.name(), by.join(" or ")),
                );
            }
        }
    }
    Decided {
        removed: removed.into_iter().map(str::to_owned).collect(),
        kept,
    }
}

/// Nothing goes: every part of the tooling the image has stays, kept by
/// `because`.
fn kept_whole(graph: &Graph<'_, '_>, because: &str) -> Decided {
    Decided {
        removed: BTreeSet::new(),
        kept: TOOLING
            .iter()
            .chain([&PERL])
            .filter(|name| graph.installed(name))
            .map(|name| manifest::Kept {
                package: (*name).to_owned(),
                because: because.to_owned(),
            })
            .collect(),
    }
}

/// Whether `name` is Perl's: `perl-base`, or a module of the archive's Perl
/// section.
fn perl_s(graph: &Graph<'_, '_>, name: &str) -> bool {
    name == PERL
        || graph.packages.iter().any(|package| {
            package.name() == name
                && package.field("Section").rsplit('/').next() == Some(PERL_SECTION)
        })
}

/// What becomes of Perl.
enum Perl<'p> {
    /// These go: `perl-base` and the modules that depend on it.
    Goes(BTreeSet<&'p str>),
    /// It all stays, for this reason.
    Stays(String),
}

/// What goes of Perl: `perl-base` and every module of the Perl section that
/// depends on it, there or through another -- or, where a package that stays
/// needs full Perl, or a part of it is `wanted`, why it all stays.
fn perl<'p>(graph: &Graph<'p, '_>, wanted: &Wanted) -> Perl<'p> {
    if !graph.installed(PERL) {
        return Perl::Goes(BTreeSet::new());
    }
    if graph.installed(FULL_PERL) {
        let needs = graph
            .packages
            .iter()
            .find(|package| graph.depends_on(package, &BTreeSet::from([FULL_PERL])))
            .map_or_else(
                || format!("{FULL_PERL} is installed"),
                |package| format!("{} depends on {FULL_PERL}", package.name()),
            );
        return Perl::Stays(needs);
    }
    let mut modules: BTreeSet<&str> = BTreeSet::from([PERL]);
    loop {
        let more: Vec<&str> = graph
            .packages
            .iter()
            .filter(|package| {
                !modules.contains(package.name())
                    && perl_s(graph, package.name())
                    && graph.depends_on(package, &modules)
            })
            .map(Package::name)
            .collect();
        if more.is_empty() {
            break;
        }
        modules.extend(more);
    }
    match modules.iter().find_map(|module| wanted.get(*module)) {
        Some(because) => Perl::Stays(because.clone()),
        None => Perl::Goes(modules),
    }
}

/// Add to `removed` every package of Priority `optional` -- which is there
/// only because something wants it -- that only what is removed wants, and
/// no step asks for: `libapt-pkg`, and what only it needs. Wanted as apt's
/// autoremove counts it: by `Pre-Depends`, `Depends`, `Recommends` and
/// `Suggests`, which is how systemd names the compression libraries it
/// opens as it needs them -- `liblz4-1` and `liblzma5`, which dpkg and
/// `libapt-pkg` depend on too.
fn only_theirs<'p>(graph: &Graph<'p, '_>, removed: &mut BTreeSet<&'p str>, wanted: &Wanted) {
    loop {
        let more: Vec<&str> = graph
            .packages
            .iter()
            .filter(|candidate| {
                let name = candidate.name();
                if removed.contains(name)
                    || wanted.contains_key(name)
                    || candidate.field("Priority") != "optional"
                    || candidate.field("Essential") == "yes"
                {
                    return false;
                }
                let dependents: Vec<&str> = graph
                    .packages
                    .iter()
                    .filter(|package| graph.wants(package, name))
                    .map(Package::name)
                    .collect();
                !dependents.is_empty() && dependents.iter().all(|name| removed.contains(name))
            })
            .map(Package::name)
            .collect();
        if more.is_empty() {
            return;
        }
        removed.extend(more);
    }
}

/// The packages that stay whatever else goes, each with what keeps it: what
/// a step asked for by name, and what a program that stays runs.
type Wanted = BTreeMap<String, String>;

/// Each package's list of its files, as the image keys the paths it names
/// -- every link above them followed ([`keyed`]), `None` for one below a
/// directory the image does not have -- and as dpkg names them.
type Lists = BTreeMap<String, Vec<(Option<String>, String)>>;

/// Every installed package's list.
fn lists(image: &Rootfs, packages: &[Package<'_>]) -> Result<Lists, Refusal> {
    let mut lists = Lists::new();
    for package in packages {
        let name = package.name();
        let architecture = package.field("Architecture");
        let Some(list) = [format!("{name}:{architecture}"), name.to_owned()]
            .iter()
            .find_map(
                |stem| match &image.entries().get(&format!("{INFO}{stem}.list"))?.content {
                    Content::File(list) => Some(String::from_utf8_lossy(list).into_owned()),
                    _ => None,
                },
            )
        else {
            continue;
        };
        let paths = list
            .lines()
            .filter(|line| line.starts_with('/') && *line != "/.")
            .map(|line| Ok((keyed(image, line, LastComponent::Keep)?, line.to_owned())))
            .collect::<Result<_, Refusal>>()?;
        lists.insert(name.to_owned(), paths);
    }
    Ok(lists)
}

/// The packages each path of `image` is a file of, as the image keys the
/// path, by dpkg's database: every installed package's list of its files,
/// a path another package diverted counted at the place the diversion moved
/// it to -- the one owner of a file by a package, which the record's check
/// that every program has one reads (roadmap M15.69's "the owner of each
/// file"). Nothing for an image with no `dpkg` database.
///
/// # Errors
///
/// [`Refusal::Database`] for a database that does not read, and a path
/// whose walk goes round the image's links.
pub(crate) fn owners(image: &Rootfs) -> Result<BTreeMap<String, BTreeSet<String>>, Refusal> {
    let Some(Content::File(status)) = image
        .entries()
        .get(status::RELATIVE)
        .map(|entry| &entry.content)
    else {
        return Ok(BTreeMap::new());
    };
    let status = String::from_utf8_lossy(status);
    let packages: Vec<Package<'_>> = status::read(&status)
        .map_err(Refusal::Database)?
        .into_iter()
        .map(Package::of)
        .collect::<Result<_, _>>()
        .map_err(Refusal::Database)?;
    let diversions = diversions(image);
    let mut owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (package, paths) in lists(image, &packages)? {
        for (key, listed) in paths {
            let key = match diversions.get(&listed) {
                Some((to, by)) if *by != package => keyed(image, to, LastComponent::Keep)?,
                _ => key,
            };
            if let Some(key) = key {
                owners.entry(key).or_default().insert(package.clone());
            }
        }
    }
    Ok(owners)
}

/// The key `path` names in `image` ([`Rootfs::resolve`]), its last
/// component followed or kept as `last` says: `None` where a component on
/// the way is not there or is no directory, so that nothing of the image is
/// at the path; refused where the walk goes round the image's links.
pub(crate) fn keyed(
    image: &Rootfs,
    path: &str,
    last: LastComponent,
) -> Result<Option<String>, Refusal> {
    match image.resolve(path, last) {
        Ok(resolved) => Ok(Some(resolved.key)),
        Err(error) if error.names_nothing() => Ok(None),
        Err(error) => Err(Refusal::Unresolvable(error)),
    }
}

/// What to take out of `image` for the packages `removed`, as it keys them:
/// what goes whole, and the directories that go where nothing is left in
/// them, in order. Refused where a script or a trigger would have to set
/// something right.
fn paths(
    image: &Rootfs,
    removed: &BTreeSet<String>,
    lists: &Lists,
) -> Result<(Vec<String>, BTreeSet<String>), Refusal> {
    let diversions = diversions(image);
    let shipped_by: BTreeMap<&str, &str> = lists
        .iter()
        .flat_map(|(package, paths)| {
            paths
                .iter()
                .filter_map(move |(key, _)| Some((key.as_deref()?, package.as_str())))
        })
        .collect();
    for (path, (_, by)) in &diversions {
        if removed.contains(by) {
            return Err(Refusal::Diverts {
                package: by.clone(),
                path: path.clone(),
            });
        }
    }
    let kept: BTreeSet<&str> = lists
        .iter()
        .filter(|(package, _)| !removed.contains(*package))
        .flat_map(|(_, paths)| paths.iter().filter_map(|(key, _)| key.as_deref()))
        .collect();
    chosen(image, removed, &shipped_by)?;
    let mut gone = Vec::new();
    let mut directories = BTreeSet::new();
    for package in removed {
        let Some(paths) = lists.get(package) else {
            return Err(Refusal::Unlisted(package.clone()));
        };
        triggered(image, package, paths, removed)?;
        let licence = [
            keyed(
                image,
                &format!("/{DOCUMENTATION}{package}"),
                LastComponent::Keep,
            )?,
            keyed(
                image,
                &format!("/{DOCUMENTATION}{package}/copyright"),
                LastComponent::Keep,
            )?,
        ];
        for (key, listed) in paths {
            // Moved aside by another package's diversion: this package's own
            // file is where the diversion put it.
            let key = match diversions.get(listed) {
                Some((to, by)) if by != package => keyed(image, to, LastComponent::Keep)?,
                _ => key.clone(),
            };
            let Some(key) = key else {
                continue;
            };
            if kept.contains(key.as_str()) || licence.iter().flatten().any(|path| *path == key) {
                continue;
            }
            match image.entries().get(&key).map(|entry| &entry.content) {
                Some(Content::Directory) => {
                    directories.insert(key);
                }
                Some(_) => gone.push(key),
                None => {}
            }
        }
        let places = PLACES
            .iter()
            .filter(|(owner, _)| owner == package)
            .flat_map(|(_, places)| places.iter())
            .filter(|place| image.entries().contains_key(**place));
        gone.extend(places.map(|place| (*place).to_owned()));
    }
    Ok((gone, directories))
}

/// The diversions dpkg records, by the path diverted: where it was moved
/// to, and the package that moved it -- `:` for a local one.
fn diversions(image: &Rootfs) -> BTreeMap<String, (String, String)> {
    let Some(Content::File(text)) = image.entries().get(DIVERSIONS).map(|entry| &entry.content)
    else {
        return BTreeMap::new();
    };
    let text = String::from_utf8_lossy(text);
    let lines: Vec<&str> = text.lines().collect();
    lines
        .as_chunks::<3>()
        .0
        .iter()
        .map(|[path, diverted_to, package]| {
            (
                (*path).to_owned(),
                ((*diverted_to).to_owned(), (*package).to_owned()),
            )
        })
        .collect()
}

/// Refuse where an alternative's choice is a file of a package that goes.
fn chosen(
    image: &Rootfs,
    removed: &BTreeSet<String>,
    shipped_by: &BTreeMap<&str, &str>,
) -> Result<(), Refusal> {
    for (path, entry) in image
        .entries()
        .range(ALTERNATIVES.to_owned()..)
        .take_while(|(path, _)| path.starts_with(ALTERNATIVES))
    {
        let Content::Symlink(choice) = &entry.content else {
            continue;
        };
        let Some(package) = keyed(image, choice, LastComponent::Keep)?
            .and_then(|key| shipped_by.get(key.as_str()).copied())
        else {
            continue;
        };
        if removed.contains(package) {
            return Err(Refusal::Chosen {
                alternative: path[ALTERNATIVES.len()..].to_owned(),
                path: choice.clone(),
                package: package.to_owned(),
            });
        }
    }
    Ok(())
}

/// Refuse where taking `package` out -- its `paths`, as dpkg names them --
/// sets off a trigger of a package that stays whose work the image keeps:
/// one its `triggers` file activates, or one watching a path it ships.
fn triggered(
    image: &Rootfs,
    package: &str,
    paths: &[(Option<String>, String)],
    removed: &BTreeSet<String>,
) -> Result<(), Refusal> {
    let text = |path: &str| match image.entries().get(path).map(|entry| &entry.content) {
        Some(Content::File(text)) => String::from_utf8_lossy(text).into_owned(),
        _ => String::new(),
    };
    let interested = |line: &str| line.split('/').next().unwrap_or(line).to_owned();
    let mut set_off: Vec<(String, String)> = Vec::new();
    let activates = image
        .entries()
        .range(format!("{INFO}{package}")..)
        .take_while(|(path, _)| path.starts_with(&format!("{INFO}{package}")))
        .filter(|(path, _)| {
            let stem = &path[INFO.len()..];
            stem == format!("{package}.triggers")
                || stem
                    .strip_prefix(package)
                    .is_some_and(|rest| rest.starts_with(':') && rest.ends_with(".triggers"))
        })
        .flat_map(|(path, _)| {
            text(path)
                .lines()
                .filter_map(
                    |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                        ["activate" | "activate-await" | "activate-noawait", name] => {
                            Some(name.to_owned())
                        }
                        _ => None,
                    },
                )
                .collect::<Vec<_>>()
        });
    for name in activates {
        for line in text(&format!("{TRIGGERS}{name}")).lines() {
            set_off.push((name.clone(), interested(line)));
        }
    }
    for line in text(&format!("{TRIGGERS}File")).lines() {
        let Some((watched, by)) = line.split_once(' ') else {
            continue;
        };
        let under = format!("{watched}/");
        if paths
            .iter()
            .any(|(_, listed)| listed == watched || listed.starts_with(&under))
        {
            set_off.push((watched.to_owned(), interested(by)));
        }
    }
    // A trigger whose work the image's own builder does again over the tree
    // the tooling left -- ldconfig's -- needs no dpkg, where that builder
    // runs in the image (`crate::image_caches`).
    let done_elsewhere = |trigger: &str| {
        WORK_NOT_KEPT.contains(&trigger)
            || crate::image_caches::DONE_AGAIN
                .iter()
                .any(|(again, by)| *again == trigger && by.runs_in(image))
    };
    match set_off
        .into_iter()
        .find(|(trigger, by)| !removed.contains(by) && !done_elsewhere(trigger))
    {
        Some((trigger, interested)) => Err(Refusal::Trigger {
            package: package.to_owned(),
            trigger,
            interested,
        }),
        None => Ok(()),
    }
}

/// The paths that go with `removed`, as the image keys them, each with its
/// package: none a package that stays ships too.
fn going<'l>(removed: &BTreeSet<String>, lists: &'l Lists) -> BTreeMap<&'l str, &'l str> {
    let staying: BTreeSet<&str> = lists
        .iter()
        .filter(|(package, _)| !removed.contains(*package))
        .flat_map(|(_, paths)| paths.iter().filter_map(|(key, _)| key.as_deref()))
        .collect();
    lists
        .iter()
        .filter(|(package, _)| removed.contains(*package))
        .flat_map(|(package, paths)| {
            paths
                .iter()
                .filter_map(move |(key, _)| Some((key.as_deref()?, package.as_str())))
        })
        .filter(|(key, _)| !staying.contains(key))
        .collect()
}

/// The packages among `removed` that a program that stays needs: what
/// ships the interpreter it runs ([`interpreters_needed`]), and, for a
/// program a unit runs, the program itself and every file it sources
/// ([`run_by_units`]).
fn needed(image: &Rootfs, removed: &BTreeSet<String>, lists: &Lists) -> Result<Wanted, Refusal> {
    let going = going(removed, lists);
    let mut needed = run_by_units(image, &going)?;
    for (package, because) in interpreters_needed(image, &going)? {
        needed.entry(package).or_insert(because);
    }
    Ok(needed)
}

/// The packages among those `going` that a unit's command needs at run
/// time, each with the first such unit and what it needs: the program it
/// runs, or a file that program, a script, sources -- `. /path` or `source
/// /path` -- as `make-ssl-cert` sources debconf's `confmodule`. A unit
/// whose own file goes is not asked.
fn run_by_units(image: &Rootfs, going: &BTreeMap<&str, &str>) -> Result<Wanted, Refusal> {
    let mut needed = Wanted::new();
    let units = image
        .entries()
        .iter()
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(contents)
                if crate::units::reader::a_unit(path) && !going.contains_key(path.as_str()) =>
            {
                Some((path, contents))
            }
            _ => None,
        });
    for (unit, contents) in units {
        let contents = String::from_utf8_lossy(contents);
        let (started, _, _) = crate::edges::started(image, unit, &contents);
        for started in &started {
            // A path the search finds nothing at is walked all the same:
            // one round the image's links refuses the step with its links,
            // where the search answers it as no file.
            let program = match started.found.as_deref() {
                Some(found) => found,
                None if started.program.starts_with('/') => started.program.as_str(),
                None => continue,
            };
            let Some(key) = keyed(image, program, LastComponent::Follow)? else {
                continue;
            };
            if let Some(package) = going.get(key.as_str()) {
                needed
                    .entry((*package).to_owned())
                    .or_insert_with(|| format!("/{unit} runs {program}"));
                continue;
            }
            let script = match image.entries().get(&key).map(|entry| &entry.content) {
                Some(Content::File(script)) if script.starts_with(b"#!") => script,
                _ => continue,
            };
            for sourced in String::from_utf8_lossy(script).lines().filter_map(sourced) {
                let key = keyed(image, sourced, LastComponent::Follow)?;
                if let Some(package) = key.and_then(|key| going.get(key.as_str())) {
                    needed.entry((*package).to_owned()).or_insert_with(|| {
                        format!("{program}, which /{unit} runs, sources {sourced}")
                    });
                }
            }
        }
    }
    Ok(needed)
}

/// The file a line of a shell script sources by its path: `. /path` or
/// `source /path`.
fn sourced(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    matches!(words.next(), Some("." | "source"))
        .then(|| words.next())
        .flatten()
        .filter(|path| path.starts_with('/'))
}

/// The packages among those `going` that ship the interpreter a program
/// that stays runs -- by its path, or by a name `env` would find nowhere
/// else -- each with the first such program and its first line.
fn interpreters_needed(image: &Rootfs, going: &BTreeMap<&str, &str>) -> Result<Wanted, Refusal> {
    let mut needed = Wanted::new();
    for (path, entry) in image.entries() {
        let Content::File(contents) = &entry.content else {
            continue;
        };
        if entry.mode & 0o111 == 0 || going.contains_key(path.as_str()) {
            continue;
        }
        let Some(shebang) = crate::edges::Shebang::of(contents) else {
            continue;
        };
        let package = match shebang.through_env() {
            // `env` runs the first copy its search finds, and the next once
            // that one is gone: a need only where every copy goes, of the
            // first's package.
            Some(name) => {
                let mut packages = Vec::new();
                for copy in crate::edges::copies(image, name, SEARCHED) {
                    packages.push(
                        keyed(image, &copy, LastComponent::Keep)?
                            .and_then(|key| going.get(key.as_str())),
                    );
                }
                packages
                    .into_iter()
                    .collect::<Option<Vec<_>>>()
                    .and_then(|packages| packages.first().copied())
            }
            None => keyed(image, &shebang.interpreter, LastComponent::Keep)?
                .and_then(|key| going.get(key.as_str())),
        };
        let Some(package) = package else {
            continue;
        };
        needed
            .entry((*package).to_owned())
            .or_insert_with(|| format!("/{path} starts {}", shebang.line()));
    }
    Ok(needed)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_modulekit::rootfs::{Owner, Rootfs, Unresolvable};

    use super::{Refusal, Taken, take_out};
    use crate::manifest;

    /// A paragraph of dpkg's status file: installed, with `fields` beside.
    fn stanza(name: &str, fields: &str) -> String {
        format!("Package: {name}\nStatus: install ok installed\nArchitecture: amd64\n{fields}")
    }

    /// The record's entry of a package.
    fn recorded(name: &str) -> manifest::Package {
        manifest::Package {
            name: name.to_owned(),
            version: "1.0".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: None,
            path: None,
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    /// A root with merged `/usr`, the status file `stanzas` make and a list
    /// for each of `lists`: the package's list file's stem, and its paths,
    /// each file of which is in the image.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn root(stanzas: &[String], lists: &[(&str, &[&str])]) -> Rootfs {
        let mut image = Rootfs::new();
        for directory in [
            "/usr/bin",
            "/usr/lib",
            "/usr/share/doc",
            "/usr/share/man/man1",
        ] {
            image
                .directory(directory, 0o755, Owner::ROOT)
                .expect("a directory");
        }
        image.link("/bin", "usr/bin").expect("linked");
        image
            .write("/var/lib/dpkg/status", stanzas.join("\n").as_bytes(), 0o644)
            .expect("written");
        for (stem, paths) in lists {
            let list: String = ["/."]
                .iter()
                .chain(paths.iter())
                .flat_map(|path| [*path, "\n"])
                .collect();
            image
                .write(
                    &format!("/var/lib/dpkg/info/{stem}.list"),
                    list.as_bytes(),
                    0o644,
                )
                .expect("written");
            for path in paths.iter().filter(|path| !path.ends_with('/')) {
                let key = crate::bootstrap::placed(&mut image, stem, path.trim_start_matches('/'))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                if !image.entries().contains_key(&key) {
                    // What a package's list names, as the package lays it.
                    image
                        .undergo(
                            &[],
                            vec![(
                                key.clone(),
                                atomos_modulekit::rootfs::Entry::file("#!/bin/sh\n", 0o755),
                            )],
                        )
                        .expect("laid as a package lays it");
                }
            }
        }
        image
    }

    /// What the image's list says.
    fn list(image: &Rootfs) -> String {
        String::from_utf8_lossy(image.read("/usr/lib/atomos/packages").expect("a list"))
            .into_owned()
    }

    /// What of the tooling stayed, and what kept it.
    fn kept(taken: &Taken) -> Vec<(&str, &str)> {
        taken
            .kept
            .iter()
            .map(|kept| (kept.package.as_str(), kept.because.as_str()))
            .collect()
    }

    /// A small Debian: apt and its library, dpkg, debconf and the Perl
    /// module a package that stays depends on for its scripts, Perl, and
    /// what stays.
    fn debian() -> Vec<String> {
        vec![
            stanza(
                "apt",
                "Priority: required\nDepends: adduser | base-passwd, libapt-pkg7.0\n",
            ),
            stanza(
                "libapt-pkg7.0",
                "Priority: optional\nDepends: libc6, liblzma5, libxxhash0\n",
            ),
            stanza("libxxhash0", "Priority: optional\n"),
            stanza("liblzma5", "Priority: optional\n"),
            stanza("libsystemd0", "Priority: optional\nSuggests: liblzma5\n"),
            stanza(
                "dpkg",
                "Priority: required\nEssential: yes\nDepends: tar\nPre-Depends: liblzma5\n",
            ),
            stanza(
                "tar",
                "Priority: required\nEssential: yes\nPre-Depends: libc6\n",
            ),
            stanza("debconf", "Priority: required\n"),
            stanza("adduser", "Priority: important\nDepends: passwd\n"),
            stanza("passwd", "Priority: required\n"),
            stanza(
                "perl-base",
                "Priority: required\nEssential: yes\nSection: perl\nProvides: perlapi-5.40.1\n",
            ),
            stanza(
                "liblocale-gettext-perl",
                "Priority: required\nSection: perl\nPre-Depends: perlapi-5.40.1\n",
            ),
            stanza(
                "keyboard-configuration",
                "Priority: important\nSection: utils\nDepends: debconf (>= 0.5) | debconf-2.0, \
                 liblocale-gettext-perl\n",
            ),
            stanza("libc6", "Priority: optional\nSection: libs\n"),
        ]
    }

    fn debian_lists() -> Vec<(&'static str, &'static [&'static str])> {
        vec![
            (
                "apt",
                &[
                    "/usr",
                    "/usr/bin",
                    "/usr/bin/apt-get",
                    "/usr/share/doc/apt/",
                    "/usr/share/doc/apt/copyright",
                    "/usr/share/doc/apt/changelog.gz",
                    "/usr/share/man/man1/apt-get.1.gz",
                    "/etc/apt/",
                    "/etc/apt/apt.conf.d/",
                ],
            ),
            ("libapt-pkg7.0:amd64", &["/usr/lib/libapt-pkg.so.7.0"]),
            ("dpkg", &["/bin/dpkg", "/var/lib/dpkg/"]),
            ("tar", &["/usr/bin", "/bin/tar"]),
            ("debconf", &["/usr/bin/debconf"]),
            ("adduser", &["/usr/sbin/adduser"]),
            ("passwd", &["/usr/bin/passwd"]),
            ("perl-base", &["/usr/bin/perl"]),
            ("liblocale-gettext-perl", &["/usr/lib/Gettext.pm"]),
            (
                "keyboard-configuration",
                &["/usr/bin/ckbcomp", "/usr/bin/kbdnames", "/usr/bin/plain"],
            ),
            ("libc6", &["/usr/lib/libc.so.6"]),
            ("libxxhash0:amd64", &["/usr/lib/libxxhash.so.0"]),
            ("liblzma5:amd64", &["/usr/lib/liblzma.so.5"]),
            ("libsystemd0:amd64", &["/usr/lib/libsystemd.so.0"]),
        ]
    }

    #[test]
    fn a_root_without_dpkg_s_database_is_listed_empty_and_loses_nothing() {
        let mut image = Rootfs::new();
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(taken, Taken::default());
        assert_eq!(list(&image), "");
        // A status that is no file is no database either.
        let mut image = Rootfs::new();
        image
            .directory("/var/lib/dpkg/status", 0o755, Owner::ROOT)
            .expect("a directory");
        let taken = take_out(&mut image, &BTreeSet::new(), &[recorded("tar")]).expect("taken");
        assert_eq!(taken, Taken::default());
        assert_eq!(
            list(&image),
            "Package: tar\nVersion: 1.0\nArchitecture: amd64\n"
        );
    }

    /// Debian's root as a build leaves it: programs in Perl of a package that
    /// stays, dpkg's and apt's state, and the triggers taking the tooling out
    /// sets off.
    fn as_built() -> Rootfs {
        let mut image = root(&debian(), &debian_lists());
        // Programs that keep no part of the tooling: one whose interpreter
        // stays, one that names none, one that names none for `env`, one
        // whose interpreter is nowhere, and a file in Perl that is no
        // program.
        for (path, first, mode) in [
            ("/usr/bin/plain", "#!/usr/bin/env sh\n", 0o755),
            ("/usr/bin/empty", "#!\n", 0o755),
            ("/usr/bin/bare", "#!/usr/bin/env\n", 0o755),
            ("/usr/bin/nowhere", "#!/usr/bin/env python3", 0o755),
            ("/usr/lib/data.pl", "#!/usr/bin/perl\n", 0o644),
        ] {
            image.write(path, first.as_bytes(), mode).expect("written");
        }
        image.write("/usr/bin/sh", b"", 0o755).expect("written");
        // dpkg's state and apt's, which go whole.
        for path in [
            "/var/lib/dpkg/info/apt.md5sums",
            "/etc/apt/apt.conf.d/99-atomos.conf",
        ] {
            image.write(path, b"", 0o644).expect("written");
        }
        image
            .link("/var/log/dpkg.log", "/dev/null")
            .expect("linked");
        // The triggers removing them sets off: the linker's cache, which
        // the image's ldconfig makes again once the tooling is out, and
        // man-db's index, which no image keeps.
        image
            .write("/usr/sbin/ldconfig", b"a program", 0o755)
            .expect("written");
        image
            .write(
                "/etc/ld.so.conf",
                b"include /etc/ld.so.conf.d/*.conf\n",
                0o644,
            )
            .expect("written");
        image
            .write(
                "/var/lib/dpkg/info/libapt-pkg7.0:amd64.triggers",
                b"activate-noawait ldconfig\ninterest-noawait x\n",
                0o644,
            )
            .expect("written");
        image
            .write("/var/lib/dpkg/triggers/ldconfig", b"libc6\n", 0o644)
            .expect("written");
        image
            .write(
                "/var/lib/dpkg/triggers/File",
                b"/usr/share/man man-db/noawait\nbroken\n",
                0o644,
            )
            .expect("written");
        image
            .write("/var/lib/dpkg/triggers/Unincorp", b"\n", 0o644)
            .expect("written");
        image
            .directory("/var/lib/dpkg/updates", 0o755, Owner::ROOT)
            .expect("a directory");
        image
    }

    #[test]
    fn the_tooling_goes_by_its_lists_and_what_stays_is_listed() {
        let mut image = as_built();
        let recorded: Vec<manifest::Package> = ["adduser", "apt", "libc6", "tar"]
            .into_iter()
            .map(recorded)
            .collect();

        let taken = take_out(&mut image, &BTreeSet::from(["tar"]), &recorded).expect("taken");

        assert_eq!(
            taken.packages,
            [
                "adduser",
                "apt",
                "debconf",
                "dpkg",
                "libapt-pkg7.0",
                "liblocale-gettext-perl",
                "libxxhash0",
                "perl-base"
            ]
        );
        for gone in [
            "usr/bin/apt-get",
            "usr/bin/dpkg",
            "usr/bin/perl",
            "usr/lib/libapt-pkg.so.7.0",
            "usr/share/doc/apt/changelog.gz",
            "usr/share/man/man1/apt-get.1.gz",
            "var/lib/dpkg",
            "etc/apt",
            "var/log/dpkg.log",
        ] {
            assert!(!image.entries().contains_key(gone), "{gone} is still there");
        }
        for stays in [
            "usr/bin/tar",
            "usr/bin",
            "usr/share/doc/apt/copyright",
            "usr/share/man/man1",
            "usr/bin/ckbcomp",
            "usr/lib/liblzma.so.5",
        ] {
            assert!(image.entries().contains_key(stays), "{stays} went");
        }
        assert_eq!(
            taken.paths,
            38,
            "{:?}",
            image.entries().keys().collect::<Vec<_>>()
        );
        assert_eq!(
            list(&image),
            "Package: libc6\nVersion: 1.0\nArchitecture: amd64\n\nPackage: tar\nVersion: 1.0\n\
             Architecture: amd64\n"
        );
        assert_eq!(kept(&taken), []);
    }

    #[test]
    fn the_interpreter_a_program_that_stays_runs_stays_with_it() {
        // Debian lets a package use what is Essential without naming it: the
        // program's first line is the dependency. By its path, through a link
        // above it, by `env`, and of a program no package ships.
        for (program, first, line) in [
            (
                "/usr/bin/ckbcomp",
                "#!/usr/bin/perl -w\nprint 1;\n",
                "#!/usr/bin/perl -w",
            ),
            (
                "/usr/bin/kbdnames",
                "#!/usr/bin/env perl",
                "#!/usr/bin/env perl",
            ),
            ("/usr/local/bin/mine", "#!/bin/perl\n", "#!/bin/perl"),
        ] {
            let mut image = root(&debian(), &debian_lists());
            image
                .write(program, first.as_bytes(), 0o755)
                .expect("written");
            let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
            assert_eq!(
                kept(&taken),
                [("perl-base", format!("{program} starts {line}").as_str())]
            );
            assert!(
                !taken
                    .packages
                    .iter()
                    .any(|package| package.contains("perl")),
                "{:?}",
                taken.packages
            );
            assert!(taken.packages.contains(&"dpkg".to_owned()));
            assert!(image.entries().contains_key("usr/bin/perl"));
        }
        // `env` finds another Perl, which stays: nothing needs perl-base.
        let mut image = root(&debian(), &debian_lists());
        image
            .write("/usr/bin/kbdnames", b"#!/usr/bin/env perl", 0o755)
            .expect("written");
        image
            .write("/usr/local/bin/perl", b"", 0o755)
            .expect("written");
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(kept(&taken), []);
        assert!(taken.packages.contains(&"perl-base".to_owned()));
        // And where the Perl that stays comes after the one that goes, which
        // `env` runs once the first is gone; one no one may run is passed by.
        let mut image = root(&debian(), &debian_lists());
        image
            .write("/usr/bin/kbdnames", b"#!/usr/bin/env perl", 0o755)
            .expect("written");
        image.write("/sbin/perl", b"", 0o755).expect("written");
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(kept(&taken), []);
        let mut image = root(&debian(), &debian_lists());
        image
            .write("/usr/bin/kbdnames", b"#!/usr/bin/env perl", 0o755)
            .expect("written");
        image.write("/sbin/perl", b"", 0o644).expect("written");
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(
            kept(&taken),
            [("perl-base", "/usr/bin/kbdnames starts #!/usr/bin/env perl")]
        );
    }

    /// [`debian`] with ssl-cert, whose `make-ssl-cert` sources debconf's
    /// `confmodule` at its first line, and a link to adduser.
    fn with_ssl_cert() -> Rootfs {
        let mut stanzas = debian();
        stanzas.push(stanza(
            "ssl-cert",
            "Priority: optional\nDepends: debconf (>= 0.5) | debconf-2.0, adduser\n",
        ));
        let mut lists = debian_lists();
        lists.push(("ssl-cert", &["/usr/sbin/make-ssl-cert"]));
        lists.retain(|(stem, _)| *stem != "debconf");
        lists.push((
            "debconf",
            &["/usr/bin/debconf", "/usr/share/debconf/confmodule"],
        ));
        let mut image = root(&stanzas, &lists);
        image
            .write(
                "/usr/sbin/make-ssl-cert",
                b"#!/bin/bash -e\n# . /usr/share/debconf/not-sourced\n. ./relative\n\
                  . /usr/share/debconf/confmodule\ndb_version 2.0\n",
                0o755,
            )
            .expect("written");
        image.link("/usr/sbin/add", "adduser").expect("linked");
        image
    }

    /// `unit`, laid into `image` with `text`.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn unit(image: &mut Rootfs, unit: &str, text: &str) {
        image
            .undergo(
                &[],
                vec![(
                    unit.trim_start_matches('/').to_owned(),
                    atomos_modulekit::rootfs::Entry::file(
                        format!("[Service]\n{text}").into_bytes(),
                        0o644,
                    ),
                )],
            )
            .expect("laid as a package lays it");
    }

    #[test]
    fn what_no_unit_runs_keeps_nothing_it_sources() {
        // make-ssl-cert stays, as ssl-cert ships it, and nothing runs it:
        // debconf goes, as ssl-cert's dependency on it is its scripts'.
        let mut image = with_ssl_cert();
        unit(
            &mut image,
            "/etc/systemd/system/other.service",
            "Description=/usr/sbin/make-ssl-cert\n\
             ExecSearchPath=/usr/sbin/adduser\nExecStart=relative\nExecStart=\n\
             ExecStart=/usr/bin/tar -c\nExecStartPre=/usr/bin/nothing-here\n",
        );
        image
            .directory("/etc/systemd/system/other.service.d", 0o755, Owner::ROOT)
            .expect("a directory");
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(kept(&taken), []);
        assert!(taken.packages.contains(&"debconf".to_owned()));
        assert!(image.entries().contains_key("usr/sbin/make-ssl-cert"));
        // A unit runs a compiled program, no script: what reads like a line
        // that sources a file in its bytes is no line a shell reads, and
        // keeps nothing (execve(2): only "#!" names an interpreter).
        let mut image = with_ssl_cert();
        image
            .write(
                "/usr/sbin/make-ssl-cert",
                b"\x7fELF\x02\x01\x01\n. /usr/share/debconf/confmodule\n",
                0o755,
            )
            .expect("written");
        unit(
            &mut image,
            "/etc/systemd/system/site-certificate.service",
            "ExecStart=/usr/sbin/make-ssl-cert generate-default-snakeoil\n",
        );
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(kept(&taken), []);
        assert!(taken.packages.contains(&"debconf".to_owned()));
    }

    #[test]
    fn a_program_a_unit_runs_keeps_what_it_sources_and_is() {
        // A unit -- an operator's -- runs make-ssl-cert, which sources
        // debconf's confmodule: debconf stays, and with it, the tooling being
        // one, all of it.
        let mut image = with_ssl_cert();
        unit(
            &mut image,
            "/etc/systemd/system/site-certificate.service",
            "ExecStartPre=-/usr/sbin/make-ssl-cert generate-default-snakeoil\n",
        );
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        let because = "/usr/sbin/make-ssl-cert, which /etc/systemd/system/site-certificate.service \
                       runs, sources /usr/share/debconf/confmodule";
        assert!(
            kept(&taken).contains(&("debconf", because)),
            "{:?}",
            kept(&taken)
        );
        assert_eq!(taken.packages, Vec::<String>::new());
        // A program of the tooling a unit runs, by a link to it, and a drop-in.
        let mut image = with_ssl_cert();
        unit(
            &mut image,
            "/usr/lib/systemd/system/users.service.d/10-add.conf",
            "ExecStart = @/usr/sbin/add add\n",
        );
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert!(
            kept(&taken).contains(&(
                "adduser",
                "/usr/lib/systemd/system/users.service.d/10-add.conf runs /usr/sbin/add"
            )),
            "{:?}",
            kept(&taken)
        );
        // Perl run by a unit stays, and the rest of the tooling goes.
        let mut image = with_ssl_cert();
        unit(
            &mut image,
            "/etc/systemd/system/perl.service",
            "ExecStart=/bin/perl -e 1\n",
        );
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(
            kept(&taken),
            [(
                "perl-base",
                "/etc/systemd/system/perl.service runs /bin/perl"
            )]
        );
        assert!(taken.packages.contains(&"debconf".to_owned()));
        // A unit of a package that goes asks for nothing.
        let mut lists = debian_lists();
        lists.retain(|(stem, _)| *stem != "apt");
        lists.push((
            "apt",
            &[
                "/usr/bin/apt-get",
                "/usr/lib/systemd/system/apt-daily.service",
            ],
        ));
        let mut image = root(&debian(), &lists);
        unit(
            &mut image,
            "/usr/lib/systemd/system/apt-daily.service",
            "ExecStart=/usr/bin/apt-get update\n",
        );
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert!(
            taken.packages.contains(&"apt".to_owned()),
            "{:?}",
            taken.packages
        );
    }

    /// Verifies: REQ-ENGINE-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_path_round_the_image_s_links_is_refused_and_one_below_nothing_names_nothing() {
        // A unit runs a program by a link to itself: the walk is refused
        // with the link, never answered with the path as it stands.
        let mut image = with_ssl_cert();
        image.link("/usr/sbin/round", "round").expect("linked");
        unit(
            &mut image,
            "/etc/systemd/system/round.service",
            "ExecStart=/usr/sbin/round\n",
        );
        let refused = take_out(&mut image, &BTreeSet::new(), &[]).expect_err("refused");
        let Refusal::Unresolvable(Unresolvable::Loop { path, links }) = &refused else {
            panic!("{refused:?}");
        };
        assert_eq!(path, "/usr/sbin/round");
        assert_eq!(links.len(), 41, "forty followed, the forty-first refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains("/usr/sbin/round -> round"), "{said}");
        // A package's list that names a path through such a link: refused
        // alike, before anything is decided.
        let mut image = with_ssl_cert();
        image.link("/usr/round", "round").expect("linked");
        image
            .write(
                "/var/lib/dpkg/info/passwd.list",
                b"/.\n/usr/bin/passwd\n/usr/round/passwd\n",
                0o644,
            )
            .expect("written");
        let refused = take_out(&mut image, &BTreeSet::new(), &[]).expect_err("refused");
        assert!(
            matches!(&refused, Refusal::Unresolvable(Unresolvable::Loop { path, .. }) if path == "/usr/round/passwd"),
            "{refused:?}"
        );
        // A program below a file, a listed path below a directory the image
        // does not have, and a listed file it does not hold, name nothing in
        // the image: nothing is kept for them, and what goes, goes.
        let mut image = with_ssl_cert();
        unit(
            &mut image,
            "/etc/systemd/system/below.service",
            "ExecStart=/usr/sbin/make-ssl-cert/more\n",
        );
        image.remove("/usr/share/doc/apt").expect("removed");
        image
            .remove("/usr/share/man/man1/apt-get.1.gz")
            .expect("removed");
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(kept(&taken), []);
        assert!(taken.packages.contains(&"apt".to_owned()));
        assert!(!image.exists("/usr/bin/apt-get"));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn what_stays_keeps_the_owner_and_mode_scripts_and_overrides_gave_it() {
        // What a maintainer script set -- ssl-cert's `chgrp ssl-cert` and
        // `chmod 710` -- and what dpkg-statoverride recorded -- Postfix's
        // `postdrop`, given to its group, laid without the set-group-ID bit
        // the override names (decision 0325) -- and the groups they name:
        // dpkg's record of the overrides goes with dpkg, and every file it
        // set holds as it was set.
        use atomos_modulekit::rootfs::Entry;
        let mut image = with_ssl_cert();
        let given = [
            (
                "/etc/ssl/private",
                Entry::directory(0o710).owned_by(Owner { uid: 0, gid: 111 }),
            ),
            (
                "/etc/ssl/private/ssl-cert-snakeoil.key",
                Entry::file("key", 0o640).owned_by(Owner { uid: 0, gid: 111 }),
            ),
            (
                "/usr/sbin/postdrop",
                Entry::file("postdrop", 0o555).owned_by(Owner { uid: 0, gid: 112 }),
            ),
            (
                "/etc/group",
                Entry::file("root:x:0:\nssl-cert:x:111:\npostdrop:x:112:\n", 0o644),
            ),
        ];
        for (path, entry) in &given {
            image.restore(path, entry.clone()).expect("restored");
        }
        image
            .write(
                "/var/lib/dpkg/statoverride",
                b"root postdrop 2555 /usr/sbin/postdrop\n",
                0o644,
            )
            .expect("written");
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert!(taken.packages.contains(&"dpkg".to_owned()));
        assert!(!image.exists("/var/lib/dpkg/statoverride"));
        for (path, entry) in &given {
            assert_eq!(image.entry(path), Some(entry), "{path}");
        }
    }

    #[test]
    fn perl_stays_where_a_package_that_stays_needs_full_perl() {
        for (more, why) in [
            (
                vec![
                    stanza("perl", "Depends: perl-base\n"),
                    stanza("git", "Depends: perl\n"),
                ],
                "git depends on perl",
            ),
            (
                vec![stanza("perl", "Depends: perl-base\n")],
                "perl is installed",
            ),
        ] {
            let mut image = root(&[debian(), more].concat(), &debian_lists());
            let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
            assert!(
                !taken
                    .packages
                    .iter()
                    .any(|package| package.contains("perl"))
            );
            assert!(taken.packages.contains(&"dpkg".to_owned()));
            // Kept, and not said: what the image needs is a part of it.
            assert_eq!(kept(&taken), [("perl-base", why)]);
            assert!(image.entries().contains_key("usr/bin/perl"));
        }
        // A step that asks for a module of Perl's keeps it too.
        let mut image = root(&debian(), &debian_lists());
        let taken =
            take_out(&mut image, &BTreeSet::from(["liblocale-gettext-perl"]), &[]).expect("taken");
        assert_eq!(
            kept(&taken),
            [(
                "perl-base",
                "a step of this build asks for liblocale-gettext-perl"
            )]
        );
    }

    #[test]
    fn an_image_without_perl_loses_none_of_it() {
        let stanzas: Vec<String> = debian()
            .into_iter()
            .filter(|stanza| !stanza.contains("perl"))
            .collect();
        let mut image = root(&stanzas, &debian_lists());
        let taken = take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert_eq!(
            taken.packages,
            [
                "adduser",
                "apt",
                "debconf",
                "dpkg",
                "libapt-pkg7.0",
                "libxxhash0"
            ]
        );
    }

    #[test]
    fn the_tooling_stays_whole_where_it_is_asked_for_or_depended_on() {
        for (stanzas, asked, why) in [
            (
                [
                    debian(),
                    vec![stanza("dpkg-dev", "Depends: dpkg (>= 1.22)\n")],
                ]
                .concat(),
                BTreeSet::new(),
                "dpkg-dev depends on dpkg",
            ),
            (
                debian(),
                BTreeSet::from(["apt"]),
                "a step of this build asks for apt",
            ),
        ] {
            let mut image = root(&stanzas, &debian_lists());
            let taken = take_out(&mut image, &asked, &[recorded("dpkg")]).expect("taken");
            assert_eq!(taken.packages, Vec::<String>::new());
            assert_eq!(taken.paths, 0);
            assert_eq!(
                kept(&taken),
                ["apt", "dpkg", "debconf", "adduser", "perl-base"].map(|package| (package, why))
            );
            assert!(image.entries().contains_key("usr/bin/dpkg"));
            assert!(list(&image).contains("Package: dpkg\n"));
        }
    }

    #[test]
    fn a_path_a_diversion_moved_goes_where_it_was_moved_to() {
        let mut image = root(&debian(), &debian_lists());
        image
            .write("/usr/bin/apt-get.real", b"", 0o755)
            .expect("written");
        image
            .write(
                "/var/lib/dpkg/diversions",
                b"/usr/bin/apt-get\n/usr/bin/apt-get.real\ntar\n",
                0o644,
            )
            .expect("written");
        take_out(&mut image, &BTreeSet::new(), &[]).expect("taken");
        assert!(!image.entries().contains_key("usr/bin/apt-get.real"));
        assert!(image.entries().contains_key("usr/bin/apt-get"), "tar's now");
    }

    #[test]
    fn dpkg_with_work_left_is_refused() {
        let unfinished = vec![
            stanza("tar", ""),
            "Package: vim\nStatus: install ok unpacked\n".to_owned(),
        ];
        let refused = take_out(&mut root(&unfinished, &[]), &BTreeSet::new(), &[]);
        assert!(
            matches!(&refused, Err(Refusal::Unfinished { package, status }) if package == "vim" && status == "install ok unpacked"),
            "{refused:?}"
        );
        assert!(
            refused
                .expect_err("refused")
                .to_string()
                .contains("build again with --fresh")
        );
        let held = vec!["Package: vim\nStatus: hold ok installed\n".to_owned()];
        take_out(&mut root(&held, &[]), &BTreeSet::new(), &[]).expect("held is installed");
        // A status dpkg does not write, a database that is not paragraphs,
        // and relationships that do not read: refused, never read as less.
        for unread in [
            "Package: vim\nStatus: installed\n",
            "Package: vim\nnothing\n",
            "Package: vim\nStatus: install ok installed\nDepends: Vim\n",
            "Package: vim\nStatus: install ok installed\nProvides: editor | ed\n",
        ] {
            assert!(
                matches!(
                    take_out(&mut root(&[unread.to_owned()], &[]), &BTreeSet::new(), &[]),
                    Err(Refusal::Database(_))
                ),
                "{unread:?}"
            );
        }

        let pending = vec![stanza("man-db", "Triggers-Pending: /usr/share/man\n")];
        let refused = take_out(&mut root(&pending, &[]), &BTreeSet::new(), &[]);
        assert_eq!(
            refused.expect_err("refused").to_string(),
            "triggers are still waiting to run (man-db): once dpkg is taken out of the image (Q-402) nothing could run them. A package step stopped half-way; build again with --fresh"
        );
        let awaited = vec![stanza("libc-bin", "Triggers-Awaited: dpkg\n")];
        assert!(matches!(
            take_out(&mut root(&awaited, &[]), &BTreeSet::new(), &[]),
            Err(Refusal::Pending(waiting)) if waiting == "libc-bin"
        ));

        for (path, said) in [
            (
                "/var/lib/dpkg/triggers/Unincorp",
                "activated, and not yet recorded in dpkg's status file",
            ),
            (
                "/var/lib/dpkg/updates/0001",
                "in dpkg's journal, and not yet in its status file",
            ),
        ] {
            let mut image = root(&[stanza("tar", "")], &[]);
            image.write(path, b"ldconfig\n", 0o644).expect("written");
            assert!(
                matches!(take_out(&mut image, &BTreeSet::new(), &[]), Err(Refusal::Pending(why)) if why == said)
            );
        }
    }

    #[test]
    fn a_package_that_goes_and_has_no_list_is_refused() {
        let lists: Vec<_> = debian_lists()
            .into_iter()
            .filter(|(stem, _)| *stem != "debconf")
            .collect();
        let refused = take_out(&mut root(&debian(), &lists), &BTreeSet::new(), &[]);
        assert!(
            matches!(&refused, Err(Refusal::Unlisted(package)) if package == "debconf"),
            "{refused:?}"
        );
        // A list that is no file is no list.
        let mut image = root(&debian(), &lists);
        image
            .directory("/var/lib/dpkg/info/debconf.list", 0o755, Owner::ROOT)
            .expect("a directory");
        assert!(matches!(
            take_out(&mut image, &BTreeSet::new(), &[]),
            Err(Refusal::Unlisted(package)) if package == "debconf"
        ));
        assert_eq!(
            refused.expect_err("refused").to_string(),
            "debconf goes with the package tooling (Q-402), and dpkg keeps no list of its files \
             to take it out by"
        );
    }

    #[test]
    fn what_only_a_script_or_a_trigger_could_set_right_is_refused() {
        // A diversion dpkg holds.
        let mut image = root(&debian(), &debian_lists());
        image
            .write(
                "/var/lib/dpkg/diversions",
                b"/usr/bin/tar\n/usr/bin/tar.distrib\ndpkg\n",
                0o644,
            )
            .expect("written");
        let refused = take_out(&mut image, &BTreeSet::new(), &[]).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "dpkg goes with the package tooling (Q-402), and it diverts /usr/bin/tar: only its \
             own script could put that back"
        );

        // An alternative chosen among a file of one that goes -- looked at
        // last -- one that is not a link, one chosen among a file of one that
        // stays, and one among a file nobody ships.
        let mut image = root(&debian(), &debian_lists());
        image
            .link("/etc/alternatives/pager", "/usr/bin/tar")
            .expect("linked");
        image
            .write("/etc/alternatives/README", b"", 0o644)
            .expect("written");
        image
            .link("/etc/alternatives/nobody-s", "/usr/bin/nothing")
            .expect("linked");
        image
            .link("/etc/alternatives/tooling", "/bin/apt-get")
            .expect("linked");
        let refused = take_out(&mut image, &BTreeSet::new(), &[]).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the alternative tooling is /bin/apt-get, which apt ships, and apt goes with the \
             package tooling (Q-402): only its own script could choose another"
        );

        // A trigger of a package that stays, whose work the image keeps: by
        // its name, and by a path it watches.
        let mut image = root(&debian(), &debian_lists());
        image
            .write(
                "/var/lib/dpkg/info/apt.triggers",
                b"activate update-mime\n",
                0o644,
            )
            .expect("written");
        image
            .write(
                "/var/lib/dpkg/triggers/update-mime",
                b"tar/noawait\n",
                0o644,
            )
            .expect("written");
        let refused = take_out(&mut image, &BTreeSet::new(), &[]).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "taking apt out with the package tooling (Q-402) sets off the trigger update-mime of \
             tar, which only dpkg could run"
        );
        let mut image = root(&debian(), &debian_lists());
        image
            .write("/var/lib/dpkg/triggers/File", b"/usr/bin tar\n", 0o644)
            .expect("written");
        assert!(matches!(
            take_out(&mut image, &BTreeSet::new(), &[]),
            Err(Refusal::Trigger { trigger, interested, .. }) if trigger == "/usr/bin" && interested == "tar"
        ));
    }

    /// Verifies: REQ-BUILD-711. Technique: partition, the linker's builder
    /// in the image or not. Oracle: specification.
    #[test]
    fn ldconfig_s_trigger_is_let_go_only_where_the_image_s_ldconfig_runs() {
        // The image as built, but its linker's configuration gone: ldconfig
        // does not run in the stage of the image's caches, so the cache
        // would keep naming what the tooling took, and the stamps would
        // keep a start from making it again.
        let mut image = as_built();
        image.remove("/etc/ld.so.conf").expect("taken out");
        let recorded: Vec<manifest::Package> = ["adduser", "apt", "libc6", "tar"]
            .into_iter()
            .map(recorded)
            .collect();
        assert!(matches!(
            take_out(&mut image, &BTreeSet::from(["tar"]), &recorded),
            Err(Refusal::Trigger { trigger, interested, .. })
                if trigger == "ldconfig" && interested == "libc6"
        ));
    }

    #[test]
    fn a_list_that_cannot_be_written_is_said() {
        let mut image = Rootfs::new();
        image
            .directory("/usr/lib/atomos/packages", 0o755, Owner::ROOT)
            .expect("a directory");
        let refused = take_out(&mut image, &BTreeSet::new(), &[]).expect_err("refused");
        assert_eq!(refused.to_string(), "the image's tree could not be changed");
        // The cause is said once, by the error beneath.
        let cause = std::error::Error::source(&refused).expect("its cause");
        assert!(
            cause.to_string().contains("/usr/lib/atomos/packages"),
            "{cause}"
        );
    }
}
