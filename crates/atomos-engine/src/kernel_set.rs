// SPDX-License-Identifier: Apache-2.0

//! The kernel as the finished tree sets it at every boot, judged against
//! what atomos declares (decision 0276 points 2 and 6; roadmap M3.164).
//!
//! Every file of `sysctl.d`, `modules-load.d` and `modprobe.d` the image
//! holds where its reader looks is read as its reader reads it
//! ([`atomos_composition::surfaces`]): which files take effect, in which
//! order, and what each line sets. What takes effect is judged by the one
//! judgement over claimants ([`atomos_composition::judge`]) beside the
//! kernel's own block of the modules no machine loads (`module_blacklist=`
//! on the command line every image carries,
//! [`atomos_config::expectations::blocklist`]):
//!
//! | Holder | Its claims |
//! |---|---|
//! | a module's step, which wrote the file ([`Report::wrote`], [`writers`]) | every line: what atomos declares |
//! | a component the image ships the file of -- a recipe's output | a line that takes effect: the last word on its key, every module's line, but a request for a module kept from loading |
//! | the kernel's command line | each blocked module's presence, blocked |
//!
//! A component's line that a module's line replaces is no conflict: the
//! module configures its component over the component's own default, which
//! is what it is there for; nor is one another component's replaces by
//! their written order, where nothing atomos declares is at stake; nor a
//! component's alias over a name it loads itself, which is the
//! component's own pairing: only atomos's modules' loads are asked whether
//! an alias leads them elsewhere. Every other finding is one: a
//! component's line taking effect over a module's -- a later file setting
//! a key the hardening sets, an explicit key over a module's glob --, a
//! module's line over another module's, a command run in place of a module
//! atomos loads, a `blacklist` of it or an alias leading its load
//! elsewhere. Each is between two of atomos's own holders, so each is
//! atomos's defect ([`atomos_composition::Finding::is_atomos_s_defect`]),
//! and the build refuses the image naming it. No holder here is the
//! person's: a person's copy into these directories is refused when the
//! configuration is read (Q-099), and what else writes into them -- the
//! package manager, the sandbox and the cache, whose doors to them
//! `ci/owners.tsv` opens, and the kernel's realisers
//! (`Rootfs::lay_kernel`) -- lays what atomos's components and modules
//! ship. A person's own kernel parameter, displaced with an
//! acknowledgement, is roadmap M3.322's.
//!
//! **A module kept from loading** -- one the machine's owner blocks, by the
//! kernel's command line, or one a line that takes effect `blacklist`s --
//! stays kept from loading (the coordinator's ruling on decision 0276
//! point 2, 2026-12-29). What a line that asks for it comes to:
//!
//! | The line | Case | What the build does |
//! |---|---|---|
//! | a component's `modules-load.d` names it | the component cannot work without it: its loader fails at every boot | a contradiction; the image is refused |
//! | a module's own load of it, alias leading to it, or command in its place | atomos asks for what atomos keeps from loading | a contradiction; the image is refused |
//! | a component's alias leads a request to it | inert: the request loads nothing | a note, `blocked-module-asked-for`, naming the component's file and what it loses ([`Inert`]) |
//! | a component's command runs in its place (`install`), the owner blocking it | inert: the command runs, and no load of the module it asks succeeds | the same note |
//! | a component's `options` for it, the owner blocking it | inert: they set nothing | the same note |
//! | a component's `blacklist` of it, or a command that does nothing in its place | it agrees: the module blocked again | nothing |
//!
//! A `blacklist` keeps a module from a request by an alias, and from
//! `systemd-modules-load`, but not from a request by its own name: a
//! command in its place and its options still answer that, and are judged
//! as any other line.

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::surfaces::{self, BLOCKED, Body, Found, LOADED, Said};
use atomos_composition::{Claim, Claimed, Finding, Liveness, Outcome, Party, judge};
use atomos_config::warnings::{self, Warning};
use atomos_modulekit::rootfs::{Content, LastComponent, Rootfs};
use atomos_objects::{Aspect, Core, KernelDirectory, ModuleName, Object};

use crate::audit::Carries;
use crate::plan::Plan;
use crate::run::Report;

/// Who holds a setting of the kernel's in the finished tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Setter {
    /// The file a module's step wrote: what atomos declares.
    Declared {
        /// The module.
        module: &'static str,
        /// The file, absolute.
        path: String,
    },
    /// The file a component of the image ships, absolute.
    Shipped(String),
    /// The kernel's command line, `module_blacklist=`.
    CommandLine,
}

impl std::fmt::Display for Setter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declared { module, path } => write!(formatter, "{path} (the {module} module's)"),
            Self::Shipped(path) => write!(formatter, "{path} (shipped by a component)"),
            Self::CommandLine => {
                formatter.write_str("the kernel's command line (module_blacklist=)")
            }
        }
    }
}

/// Of every path a step wrote, as the image keys it, the module whose step
/// it was: `steps` each a module's word and the paths its step wrote
/// (`run::Report::wrote`), in the plan's order; of a path two steps wrote,
/// the later's.
#[must_use]
pub fn writers<'a>(
    steps: impl IntoIterator<Item = (&'static str, &'a BTreeSet<String>)>,
) -> BTreeMap<&'a str, &'static str> {
    steps
        .into_iter()
        .flat_map(|(module, paths)| paths.iter().map(move |path| (path.as_str(), module)))
        .collect()
}

/// The rule over a run: [`the_kernel_is_set_as_declared`] of `image` as
/// the steps of `plan` left it, each file by the step whose module wrote it
/// (`report`'s record, [`Report::wrote`], in the plan's order).
///
/// # Errors
///
/// As [`the_kernel_is_set_as_declared`].
pub fn the_run_sets_the_kernel_as_declared(
    plan: &Plan,
    report: &Report,
    image: &Rootfs,
) -> Result<Vec<Warning>, Carries> {
    let writers = writers(
        plan.steps
            .iter()
            .map(|step| step.module.word())
            .zip(&report.wrote),
    );
    the_kernel_is_set_as_declared(image, &writers)
}

/// The rule: every setting the image's kernel is given at boot is the one
/// atomos declares, or one nothing of atomos's declares otherwise.
/// `writers` says, of a path as the image keys it, the module whose step
/// wrote it ([`writers`]). What it says beside a tree it passes: a note,
/// `blocked-module-asked-for`, of each component's request that a module
/// kept from loading leaves inert ([`Inert`]).
///
/// # Errors
///
/// [`Carries::KernelSetTwoWays`] naming every finding, each between two of
/// atomos's own holders, and [`Carries::KernelFileUnread`] for a file whose
/// line its reader would not read or atomos cannot spell.
pub fn the_kernel_is_set_as_declared(
    image: &Rootfs,
    writers: &BTreeMap<&str, &'static str>,
) -> Result<Vec<Warning>, Carries> {
    let Judged { defects, inert } = judged(image, writers)?;
    if defects.is_empty() {
        return Ok(inert
            .iter()
            .map(|inert| Warning::new(&warnings::BLOCKED_MODULE_ASKED_FOR, inert.to_string()))
            .collect());
    }
    Err(Carries::KernelSetTwoWays {
        findings: defects
            .iter()
            .map(|finding| Defect(finding).to_string())
            .collect::<Vec<_>>()
            .join("; "),
    })
}

/// What the rule finds in a tree ([`judged`]).
#[derive(Debug)]
pub struct Judged {
    /// The findings that are defects -- each between two of atomos's own
    /// holders --, a component's line a module's replaces, or another
    /// component's by their written order, left out.
    pub defects: Vec<Finding<Setter>>,
    /// Each component's request a module kept from loading leaves inert.
    pub inert: Vec<Inert>,
}

/// A component's line that asks for a module kept from loading, left as it
/// is: the module stays kept from loading, and what the line asks comes to
/// nothing (the coordinator's ruling on decision 0276 point 2,
/// 2026-12-29). Its words are the note `blocked-module-asked-for`: the
/// component's file, the module, who keeps it from loading, and what the
/// component loses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inert {
    /// The component's file, absolute.
    pub path: String,
    /// The module it asks for.
    pub module: ModuleName,
    /// Who keeps the module from loading: the kernel's command line, or
    /// the file whose `blacklist` takes effect.
    pub blocker: Setter,
    /// What it asks.
    pub asks: Asks,
}

/// What a component's line asks of a module kept from loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asks {
    /// An alias leads a request to it.
    Alias,
    /// A command runs in its place: the value its `install` gives.
    Command(String),
    /// Its options.
    Options(String),
}

impl std::fmt::Display for Inert {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            path,
            module,
            blocker,
            asks,
        } = self;
        let loses = match asks {
            Asks::Alias => "a request its alias leads there loads nothing".to_owned(),
            Asks::Command(command) => format!(
                "its command runs in the module's place ({command}), and no load of the module \
                 it asks succeeds"
            ),
            Asks::Options(options) => format!("its options ({options}) set nothing"),
        };
        write!(
            formatter,
            "{path} (shipped by a component) asks for the module {module}, which {blocker} keeps \
             from loading: {loses}"
        )
    }
}

/// What the rule finds over what sets the kernel in `image`, each file by
/// the module whose step wrote it as `writers` says ([`writers`]): what
/// [`the_kernel_is_set_as_declared`] refuses and says, by value.
///
/// # Errors
///
/// [`Carries::KernelFileUnread`] for a file whose line its reader would not
/// read or atomos cannot spell.
pub fn judged(image: &Rootfs, writers: &BTreeMap<&str, &'static str>) -> Result<Judged, Carries> {
    let blocked: BTreeSet<ModuleName> = atomos_config::expectations::blocklist::names()
        .filter_map(|name| ModuleName::read(name).ok())
        .collect();
    let held: Vec<(KernelDirectory, Held)> = KernelDirectory::EVERY
        .into_iter()
        .map(|directory| (directory, found(image, directory)))
        .collect();
    let mut files = Vec::new();
    for (directory, held) in &held {
        let found = held.iter().map(|(path, body)| Found {
            path,
            body: body.as_deref().map_or(Body::Masked, Body::Text),
        });
        files.extend(
            surfaces::applied(*directory, found)
                .into_iter()
                .map(|(path, text)| (*directory, path, text)),
        );
    }
    let unread = |path: &str| {
        let path = format!("/{}", path.trim_start_matches('/'));
        move |unread: surfaces::Unread| Carries::KernelFileUnread {
            path,
            unread: atomos_error::said(&unread),
        }
    };
    let mut said = Vec::new();
    for (directory, path, text) in &files {
        said.extend(surfaces::read(*directory, path, text).map_err(unread(path))?);
    }
    // What atomos's modules load at boot, which an alias may lead
    // elsewhere; a component's own load and alias are the component's to
    // pair.
    let loaded: BTreeSet<ModuleName> = said
        .iter()
        .filter(|line| writers.contains_key(line.path.trim_start_matches('/')))
        .filter_map(|line| at_boot(line, LOADED))
        .collect();
    let modprobe: Vec<(&str, &[u8])> = files
        .iter()
        .filter(|(directory, _, _)| *directory == KernelDirectory::Modprobe)
        .map(|(_, path, text)| (*path, *text))
        .collect();
    // A module an alias of any file leads to itself loads beside whatever
    // another leads it to: kmod gathers every file's aliases.
    let mut loaded = loaded;
    for (path, text) in &modprobe {
        for kept in surfaces::led_to_themselves(text, &loaded).map_err(unread(path))? {
            loaded.remove(&kept);
        }
    }
    for (path, text) in &modprobe {
        said.extend(surfaces::diverted(path, text, &loaded).map_err(unread(path))?);
    }
    let (claimed, inert) = claimed(&said, writers, &blocked);
    let mut claims = blocks(&blocked);
    claims.extend(claimed);
    Ok(Judged {
        defects: judge(&claims, &Core::atomos())
            .into_iter()
            .filter(|finding| !configured(finding))
            .collect(),
        inert,
    })
}

/// The kernel's block of every module `blocked` names, which no machine
/// loads, as claims.
fn blocks(blocked: &BTreeSet<ModuleName>) -> Vec<Claimed<Setter>> {
    blocked
        .iter()
        .map(|name| {
            Claimed::new(
                Setter::CommandLine,
                Party::Atomos,
                Claim::Exclusive(Object::KernelModule {
                    name: name.clone(),
                    aspect: Aspect::Presence,
                }),
                Liveness::AtBoot,
            )
            .valued(BLOCKED)
        })
        .collect()
}

/// The claims of what the files say, in the order applied: every line of a
/// module's file, and a component's that takes effect -- but a component's
/// request for a module kept from loading, which `blocked` names (the
/// kernel refuses it whatever the request says) or a line that takes
/// effect blocks at boot (kmod leads no alias to it, and
/// `systemd-modules-load` does not load it): that request is inert, and
/// said as such beside the claims, as is a component's options for such a
/// module.
fn claimed(
    said: &[Said],
    writers: &BTreeMap<&str, &'static str>,
    blocked: &BTreeSet<ModuleName>,
) -> (Vec<Claimed<Setter>>, Vec<Inert>) {
    let setter = |path: &str| {
        let key = path.trim_start_matches('/');
        let absolute = format!("/{key}");
        match writers.get(key) {
            Some(&module) => Setter::Declared {
                module,
                path: absolute,
            },
            None => Setter::Shipped(absolute),
        }
    };
    let effective = surfaces::last_words(said.to_vec());
    // Who keeps each module from an alias's request: the owner's block on
    // the kernel's command line before any file's `blacklist`, which kmod
    // applies to a request by an alias. A request by the module's own name
    // -- which a command in its place and its options answer -- only the
    // command line refuses.
    let mut kept_out: BTreeMap<ModuleName, Setter> = effective
        .iter()
        .filter_map(|line| at_boot(line, BLOCKED).map(|name| (name, setter(&line.path))))
        .collect();
    kept_out.extend(
        blocked
            .iter()
            .map(|name| (name.clone(), Setter::CommandLine)),
    );
    let keeping = |name: &ModuleName, asks: &Asks| match asks {
        Asks::Alias => kept_out.get(name).cloned(),
        Asks::Command(_) | Asks::Options(_) => {
            blocked.contains(name).then_some(Setter::CommandLine)
        }
    };
    let mut claims = Vec::new();
    let mut inert = Vec::new();
    for line in said {
        let setter = setter(&line.path);
        if let Setter::Declared { .. } = setter {
            claims.push(line.claimed(setter, Party::Atomos));
            continue;
        }
        if !effective.contains(line) {
            continue;
        }
        let asks = match (&line.object, line.liveness, line.value.as_deref()) {
            (
                Object::KernelModule {
                    name,
                    aspect: Aspect::Options,
                },
                _,
                Some(options),
            ) => Some((name, Asks::Options(options.to_owned()))),
            (
                Object::KernelModule {
                    name,
                    aspect: Aspect::Presence,
                },
                Liveness::Activatable,
                Some(value),
            ) if value != BLOCKED => Some((
                name,
                if value == LOADED {
                    Asks::Alias
                } else {
                    Asks::Command(value.strip_prefix("install ").unwrap_or(value).to_owned())
                },
            )),
            _ => None,
        };
        let kept = asks.and_then(|(name, asks)| {
            keeping(name, &asks).map(|blocker| Inert {
                path: format!("/{}", line.path.trim_start_matches('/')),
                module: name.clone(),
                blocker,
                asks,
            })
        });
        match kept {
            Some(kept) => {
                // Options meet no other claim; a request is no claim at all.
                if matches!(kept.asks, Asks::Options(_)) {
                    claims.push(line.claimed(setter, Party::Atomos));
                }
                inert.push(kept);
            }
            None => claims.push(line.claimed(setter, Party::Atomos)),
        }
    }
    (claims, inert)
}

/// The module `line` gives the presence `value` at every boot -- loaded,
/// or blocked --, if it is such a line.
fn at_boot(line: &Said, value: &str) -> Option<ModuleName> {
    match (&line.object, line.liveness, line.value.as_deref()) {
        (
            Object::KernelModule {
                name,
                aspect: Aspect::Presence,
            },
            Liveness::AtBoot,
            Some(said),
        ) if said == value => Some(name.clone()),
        _ => None,
    }
}

/// Whether a finding is no defect: a component's line displaced by a
/// module's -- the module configures its component over the component's
/// own default, which is what it is there for -- or by another
/// component's by their written order, where nothing atomos declares is at
/// stake.
fn configured(finding: &Finding<Setter>) -> bool {
    finding.outcome == Outcome::Displacement
        && matches!(finding.subject, Setter::Shipped(_))
        && !matches!(finding.other, Setter::CommandLine)
}

/// A finding in words: who, what, and how the two meet.
struct Defect<'a>(&'a Finding<Setter>);

impl std::fmt::Display for Defect<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self(finding) = self;
        let how = match finding.outcome {
            Outcome::Displacement => "takes effect over",
            // A dormant claim, an unknown and a contradiction alike: no
            // written order says which of the two holds.
            Outcome::Contradiction | Outcome::Unknown | Outcome::DormantConflict => {
                "contradicts, with no written order between them,"
            }
        };
        write!(formatter, "{} {how} {} at ", finding.other, finding.subject)?;
        for (at, (subject, other)) in finding.objects.iter().enumerate() {
            if at > 0 {
                formatter.write_str(", ")?;
            }
            if subject == other {
                write!(formatter, "{subject}")?;
            } else {
                write!(formatter, "{subject} and {other}")?;
            }
        }
        Ok(())
    }
}

/// What a directory's reader finds in the tree: each path as the image
/// keys it, and its bytes, or none for a link to `/dev/null`.
type Held = BTreeMap<String, Option<Vec<u8>>>;

/// Every file and link in a directory `directory`'s reader searches -- of
/// which [`surfaces::applied`] takes those straight in it --, by its path
/// as the image keys it: a file's bytes, a link's those of the file it
/// leads to, and none for a link that leads to no file the tree holds --
/// `/dev/null`, however the link names it, which no tree holds, among
/// them: such a link takes its name, and its reader reads nothing there
/// (systemd's `conf_files_list` takes a link by its name, and masks one to
/// `/dev/null`). A directory is none of its reader's files.
fn found(image: &Rootfs, directory: KernelDirectory) -> Held {
    let mut held = BTreeMap::new();
    for searched in directory.searched() {
        for (path, entry) in image.under(searched) {
            if matches!(entry.content, Content::Directory) {
                continue;
            }
            let read = image
                .resolve(&format!("/{path}"), LastComponent::Follow)
                .ok()
                .and_then(|resolved| image.read(&format!("/{}", resolved.holder())))
                .map(<[u8]>::to_vec);
            held.insert(path.to_owned(), read);
        }
    }
    held
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_objects::ModuleName;

    use super::writers;

    /// Verifies: REQ-RESOURCE-70. Technique: partition -- two steps, one
    /// path each wrote and one both wrote. Oracle: the run's record (each
    /// step's paths, in the plan's order; a later write over an earlier).
    #[test]
    fn each_path_is_written_by_the_last_step_that_wrote_it() {
        let first: BTreeSet<String> = ["etc/a".to_owned(), "etc/both".to_owned()].into();
        let second: BTreeSet<String> = ["etc/b".to_owned(), "etc/both".to_owned()].into();
        assert_eq!(
            writers([("hardening", &first), ("networks", &second)]),
            BTreeMap::from([
                ("etc/a", "hardening"),
                ("etc/b", "networks"),
                ("etc/both", "networks")
            ])
        );
    }

    /// Verifies: REQ-RESOURCE-70. Technique: partition -- every name the
    /// blocklist holds. Oracle: the kernel's spelling of a module's name,
    /// which each must be for its block to be claimed.
    #[test]
    fn every_blocked_module_is_a_name_the_kernel_spells() {
        for name in atomos_config::expectations::blocklist::names() {
            assert!(ModuleName::read(name).is_ok(), "{name}");
        }
    }
}
