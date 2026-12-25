// SPDX-License-Identifier: Apache-2.0

//! Where a managed project's work runs: the one placement model, and the
//! placement of its builds and its tests (Q-472, Q-511; roadmap M9.35,
//! M9.56).
//!
//! **One model, three placements** ([`Placement`]): the project's atomos
//! Management Plane, its builds and its tests. Each is placed by hand --
//! the plane by the project's `plane`, builds and tests by `holds` on a
//! pool of a single machine, where the cache and the restored
//! data land (ms-refinement §3.2) -- and none by atomos: a builder's
//! compromise is an image's, and a test machine holds production data, so
//! each is as powerful a role as the plane and assigned as it is (Q-394,
//! the roles rule of 2026-12-15). Where a managed project leaves one
//! unplaced, the refusal names the single machine [`best`] puts it on, and
//! why -- once [`UNPLACED`] waits for nothing.
//!
//! **The facts are the files'.** What the attested inventory says of a
//! machine (M17.3) -- its cores, its memory, whether it has `/dev/kvm`,
//! whether it stands where only its administrators reach it -- is not known
//! before the machine is installed, so the model reads none of it. It
//! reads what the files say, each a fact of the files, never a kind of
//! machine (D-20261223-0828):
//!
//! - **the perimeter**: a machine the internet reaches, or that serves a
//!   network to others, is where an attack arrives first -- no place for
//!   the plane's keys, for builds that run foreign maintainers' scripts, or
//!   for restored production data;
//! - **a desktop session**: the people working at it are no place for the
//!   project's management (Q-622), for foreign code, or for its data;
//! - **a redundant pool**, for the plane alone, which repairs what it
//!   reads: a build's cache is rebuilt from its inputs, and a test's
//!   restored data is thrown away with the test;
//! - **sleep**: a machine that never sleeps runs the plane, and the jobs a
//!   sleeping one holds move to another machine;
//! - **`/dev/kvm`**, for tests alone: a test is a simulation whose machines
//!   run in VMs by their nature (D-20261230-0015-7) -- on a machine
//!   installed on its own hardware the processor's virtualisation, which
//!   the attestation confirms, and on a virtual machine (`target: vm`) only
//!   by nested virtualisation, which nothing of the files promises. A build
//!   needs none: it runs in the one sealed build environment on the
//!   machine's own kernel, never in a VM (decision 0056 as amended
//!   2026-12-30, the owner's D-20261230-0015 and D-20261230-0055-4).
//!
//! The memory the plane's machine is held to (Q-513) is the plane's own,
//! and says nothing of what is left for a build beside it, so the model
//! reads it for nothing. Builds and tests need a pool besides, which holds
//! their cache and their data, so they are placed only on a single machine
//! that has one. Among equals, the first machine the project lists.

use super::{Attachment, Entry, ImageFile, Instances, Project};
use crate::choices::{Fill, Missing};
use crate::error::Error;
use crate::requirements::Waits;
use crate::schema::networks::Internet;
use crate::schema::storage::{Holds, Pool};
use crate::schema::{Sleep, Target, at};

/// What the placement model places.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// The project's atomos Management Plane, whole (Q-511).
    Plane,
    /// The project's builds: a pool that holds them (`holds: [builds]`).
    Builds,
    /// The project's tests: a pool that holds them (`holds: [tests]`).
    Tests,
}

/// What the placement model reads of one machine: each fact a reason
/// against it, said as a person reads it.
#[derive(Debug)]
pub(crate) struct Facts {
    /// What the internet reaches of it, what it serves to others: the
    /// perimeter's.
    pub(crate) perimeter: Vec<String>,
    /// A desktop session it carries.
    pub(crate) desktop: bool,
    /// None of its pools is redundant.
    unmirrored: bool,
    /// Whether it may sleep.
    sleep: Asleep,
    /// How many pools it has.
    pools: usize,
    /// How its image reaches it, where its file writes it: a virtual
    /// machine's `/dev/kvm` is its host's nested virtualisation.
    target: Option<Target>,
}

/// Whether a machine may sleep, as its file says it or its choice is
/// recommended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asleep {
    /// It never sleeps: it writes `sleep: never`, or provides something,
    /// so that it never sleeps, which follows.
    Never,
    /// It writes `sleep: allowed`.
    Written,
    /// It writes no `sleep` and provides nothing, so that `sleep: allowed`
    /// is recommended for it: the refusal that names it proposes that too.
    Recommended,
}

/// What puts a machine attached to `networks` of `project` on the
/// perimeter, each reason as a person reads it: a network it serves, one
/// the internet reaches it on.
pub(crate) fn perimeter(project: &Project, networks: &[Attachment]) -> Vec<String> {
    let mut perimeter = Vec::new();
    for attachment in networks {
        let network = &attachment.network.value;
        if attachment.provides() {
            perimeter.push(format!("it serves {network}"));
        } else if attachment.pppoe.is_some()
            || project
                .network(network)
                .and_then(|declared| declared.internet.as_ref())
                .is_some_and(|internet| internet.value == Internet::Exposed)
        {
            perimeter.push(format!("the internet reaches it on {network}"));
        }
    }
    perimeter
}

impl Facts {
    /// The facts of the machine `name` whose file `file` is, of `project`
    /// whose plane, written or recommended, is `plane`.
    pub(crate) fn of(
        project: &Project,
        (name, file): (&str, &ImageFile),
        plane: Option<&str>,
    ) -> Self {
        Self {
            perimeter: perimeter(project, &file.networks),
            desktop: file.desktop.is_some(),
            unmirrored: !file.pools.iter().any(|pool| pool.survives() > 0),
            sleep: match &file.sleep {
                Some(sleep) if sleep.value == Sleep::Allowed => Asleep::Written,
                None if crate::choices::provided(project, (name, file), plane).is_none() => {
                    Asleep::Recommended
                }
                _ => Asleep::Never,
            },
            pools: file.pools.len(),
            target: file.target.as_ref().map(|target| target.value),
        }
    }

    /// Whether its `/dev/kvm` is its host's nested virtualisation.
    fn nested(&self) -> bool {
        self.target.is_some_and(Target::virtual_machine)
    }

    /// Whether the model may place `placement` on the machine at all.
    fn may_carry(&self, placement: Placement) -> bool {
        placement == Placement::Plane || self.pools > 0
    }

    /// Its place in the model's order for `placement`: lower is better.
    /// Builds and tests rank alike in their first three facts, and tests
    /// weigh one more, so that the machine first by the tests' order is
    /// among the first by the builds'.
    fn rank(&self, placement: Placement) -> (bool, bool, bool, bool) {
        let perimeter = !self.perimeter.is_empty();
        let sleeps = self.sleep != Asleep::Never;
        match placement {
            // A desktop session first (Q-622: "only a desktop should not
            // carry them"), the perimeter after it, so that a router ranks
            // before the laptops it serves. The plane's machine never
            // sleeps once it is there: only a line written against it
            // counts.
            Placement::Plane => (
                self.desktop,
                perimeter,
                self.unmirrored,
                self.sleep == Asleep::Written,
            ),
            // A build runs in the sealed build environment on the machine's
            // own kernel: whether its `/dev/kvm` is nested weighs nothing.
            Placement::Builds => (perimeter, self.desktop, sleeps, false),
            Placement::Tests => (perimeter, self.desktop, sleeps, self.nested()),
        }
    }

    /// Why it is recommended for each of `placements`, as the refusal says
    /// it: the plane alone, or the builds, the tests or both on one line.
    fn said(&self, placements: &[Placement]) -> String {
        let plane = placements.contains(&Placement::Plane);
        // The plane ranks a desktop session first: one off the perimeter
        // with a desktop does not count against a machine with none.
        let without = if plane && !self.desktop {
            " with no desktop session"
        } else {
            ""
        };
        let perimeter = if self.perimeter.is_empty() {
            "the internet reaches nothing of it and it serves no network".to_owned()
        } else {
            format!(
                "no machine of the project{without} that could carry it stands off the \
                 perimeter, and on it {}",
                self.perimeter.join(", ")
            )
        };
        let desktop = if self.desktop {
            None
        } else {
            Some("nobody works at it in a desktop session".to_owned())
        };
        let mut said = Vec::new();
        if plane {
            said.push(desktop.unwrap_or_else(|| {
                "every machine of the project that could carry it has a desktop session".to_owned()
            }));
            said.push(perimeter);
            if !self.unmirrored {
                said.push("a pool of it is redundant".to_owned());
            }
            // A machine that writes `sleep: allowed` is the model's last
            // resort: the line goes with the plane, said at once so that
            // the choices the refusal proposes hold together.
            said.push(if self.sleep == Asleep::Written {
                "it writes `sleep: allowed`, which goes once the plane is written there, as \
                 the plane's machine never sleeps"
                    .to_owned()
            } else {
                "it never sleeps".to_owned()
            });
        } else {
            said.push(perimeter);
            said.extend(desktop);
            said.push(match self.sleep {
                Asleep::Written => {
                    "it may sleep, and a job it holds then moves to another machine".to_owned()
                }
                Asleep::Recommended => "it writes no `sleep` and provides nothing, so that \
                                        `sleep: allowed` is recommended for it: it may \
                                        sleep, and a job it holds then moves to another \
                                        machine"
                    .to_owned(),
                Asleep::Never => "it never sleeps".to_owned(),
            });
            if placements.contains(&Placement::Builds) {
                said.push(
                    "a build runs in the one sealed build environment on its own kernel and \
                     needs no `/dev/kvm`"
                        .to_owned(),
                );
            }
            if placements.contains(&Placement::Tests) {
                said.push(if self.nested() {
                    "it is a virtual machine, whose `/dev/kvm` -- a test's machines run in \
                     VMs -- needs its host's nested virtualisation"
                        .to_owned()
                } else {
                    "it is installed on its own hardware, whose processor gives `/dev/kvm` \
                     to the VMs a test's machines run in"
                        .to_owned()
                });
            }
        }
        said.join("; ")
    }
}

/// The place of the machine `name`, whose file `file` is, in the plane's
/// order of `project`, its plane `plane`: lower is better -- off the
/// perimeter, without a desktop session, with a redundant pool, never
/// sleeping. The sites' agreement group seats its member and its learner
/// of a site by this one order ([`super::sitesgroup`]).
pub(crate) fn plane_order(
    project: &Project,
    (name, file): (&str, &ImageFile),
    plane: Option<&str>,
) -> (bool, bool, bool, bool) {
    Facts::of(project, (name, file), plane).rank(Placement::Plane)
}

/// The machine of `files` the placement model puts `placement` of `project`
/// on, its plane, written or recommended, `plane`: a single machine
/// (`instances: one`) the field has -- never one of the test world alone
/// (decision 0277 §5) -- with a pool, for builds and tests; for the plane a
/// router pair's member too, which runs it alone -- the best by the model's
/// order, the first the project lists among equals. None where no such
/// machine is read.
#[must_use]
pub fn best(
    project: &Project,
    files: &[(&Entry, &str, &ImageFile)],
    placement: Placement,
    plane: Option<&str>,
) -> Option<String> {
    best_of(project, files, placement, plane).map(|index| files[index].0.name.value.to_string())
}

/// [`best`], as the machine's index in `files`.
fn best_of(
    project: &Project,
    files: &[(&Entry, &str, &ImageFile)],
    placement: Placement,
    plane: Option<&str>,
) -> Option<usize> {
    files
        .iter()
        .enumerate()
        .filter(|(_, (entry, _, file))| {
            runs_alone(entry, placement)
                && file
                    .target
                    .as_ref()
                    .is_none_or(|target| target.value.delivered())
        })
        .map(|(index, (entry, _, file))| {
            (
                index,
                Facts::of(project, (entry.name.value.as_reference(), file), plane),
            )
        })
        .filter(|(_, facts)| facts.may_carry(placement))
        .min_by_key(|(_, facts)| facts.rank(placement))
        .map(|(index, _)| index)
}

/// Whether the machine `entry` may hold `placement` on its own: a single
/// machine; and for the plane a router pair's member too, which the
/// project's `plane` names by its own name, so that its partner, built from
/// the same file, runs none of it. A pool of a pair's file is both
/// members', so builds and tests are never placed there.
fn runs_alone(entry: &Entry, placement: Placement) -> bool {
    match entry.instances.value {
        Instances::One => true,
        Instances::Pair => placement == Placement::Plane,
        Instances::Many => false,
    }
}

/// Why the placement model puts `placement` on the machine `name` of
/// `files`.
pub(crate) fn recommended_because(
    project: &Project,
    files: &[(&Entry, &str, &ImageFile)],
    placement: Placement,
    name: &str,
) -> String {
    files
        .iter()
        .find(|(entry, ..)| entry.name.value == name)
        .map_or_else(String::new, |(_, _, file)| {
            let plane = project.plane.as_ref().map(|plane| plane.value.as_str());
            Facts::of(project, (name, file), plane).said(&[placement])
        })
}

/// The project's builds and tests, each where a pool of the files holds
/// it -- refused on a class, on a router pair and in an image project, at
/// the word -- and,
/// in a managed project whose machines are every one read, each one no
/// pool holds said in `missing` once [`UNPLACED`] waits for nothing
/// ([`unplaced`]). `plane` is the project's, written or recommended: a
/// project with one is managed. Asked after each machine's own choices, so that a line
/// they propose on the same pool takes the words too.
///
/// # Errors
///
/// [`Error::Invalid`] at a word `builds` or `tests` on a class's or a
/// router pair's pool or in an image project.
pub(crate) fn jobs(
    project: &Project,
    files: &[(&Entry, &str, &ImageFile)],
    plane: Option<&str>,
    missing: &mut Vec<Missing>,
) -> Result<(), Error> {
    let managed = plane.is_some();
    let jobs = [Holds::Builds, Holds::Tests];
    let whole = every_machine_read(project, files);
    for (entry, file_path, file) in files {
        for word in file
            .pools
            .iter()
            .flat_map(Pool::held)
            .filter(|word| jobs.contains(&word.value))
        {
            let (problem, why) = if !managed && whole {
                (
                    format!("{} in an image project", word.value.word()),
                    if project.lone {
                        "a machine's file read with no project beside it is an image project's \
                         machine, with no atomos Management Plane: its images are built and \
                         tested on the administrator's computer -- take it out, or write the \
                         machine into a managed project"
                    } else {
                        "an image project has no atomos Management Plane, and its images are \
                         built and tested on the administrator's computer: take it out, as a \
                         field that does nothing where it is written is refused (rules.md, §11b)"
                    },
                )
            } else if entry.instances.value == Instances::Many {
                (
                    format!("{} on a class", word.value.word()),
                    "a machine that builds or tests is enrolled and attested on its own, and a \
                     class's devices are any number, told apart only by the installer: hold it \
                     on a pool of a single machine",
                )
            } else if entry.instances.value == Instances::Pair {
                (
                    format!("{} on a router pair", word.value.word()),
                    "a router pair is two machines built from one file, whose pools are both \
                     members': the word would build or test on both, where the plane runs on \
                     one member at most. Hold it on a pool of a single machine; where none has \
                     one, an administrator builds the project's signed version with the plane's \
                     own atomos version and hands it to the plane, which checks the signature \
                     and rolls it out in its own order",
                )
            } else {
                continue;
            };
            return Err(super::refused(
                file_path,
                at(word),
                "pools.holds",
                (
                    &problem,
                    "builds and tests on a pool of a single machine of a managed project",
                ),
                format!("{}, on {}", word.value.word(), entry.name.value),
                why,
            ));
        }
    }
    if whole && managed {
        unplaced(project, files, (UNPLACED, plane), missing);
    }
    Ok(())
}

/// Whether every machine of `project` is read in `files` -- a router
/// pair's members of one file -- so that what none of them holds, and the
/// project's kind, is known.
fn every_machine_read(project: &Project, files: &[(&Entry, &str, &ImageFile)]) -> bool {
    project
        .machines
        .iter()
        .all(|entry| files.iter().any(|(read, ..)| read.file() == entry.file()))
}

/// Where the images of `project`, managed, are built, its machines read in
/// `files`: on a pool of a single machine where one has a pool -- the
/// machine [`unplaced`] asks `holds` of --, and by an administrator where
/// none has (D-20261229-1147-11); none where not every machine is read.
pub(crate) fn builds(
    project: &Project,
    files: &[(&Entry, &str, &ImageFile)],
) -> Option<super::plane::Builds> {
    use super::plane::Builds;
    every_machine_read(project, files).then(|| {
        if best_of(project, files, Placement::Builds, None).is_some() {
            Builds::OnAPool
        } else {
            Builds::ByAnAdministrator
        }
    })
}

/// What the refusal of a managed project that places its builds or its
/// tests nowhere waits for: what places a job on a pool that holds its
/// kind, the plane's scheduler (roadmap M9.24). Its reason -- without a
/// builder the plane can neither publish nor make security updates, and
/// nothing untested is published (Q-358) -- holds only once the plane
/// builds and tests; until then the administrator's computer builds and
/// tests every project, as it does an image project's, and the files are
/// asked for nothing that nothing reads. [`Waits::Nothing`] once it is built.
pub const UNPLACED: Waits = Waits::Building("M9.24");

/// Each of the builds and tests of `project` -- managed, every machine of
/// it read in `files` -- that no pool of `files` holds, said in `missing`
/// as a choice not written, where `required` waits for nothing, `plane`
/// the project's, written or recommended: on a pool
/// of the machine the placement model puts it on, with the line to write
/// there; a line another choice proposes on that pool takes the words too.
/// Nothing where no single machine has a pool: an administrator builds
/// then (D-20261229-1147-11).
pub(crate) fn unplaced(
    project: &Project,
    files: &[(&Entry, &str, &ImageFile)],
    (required, plane): (Waits, Option<&str>),
    missing: &mut Vec<Missing>,
) {
    if required != Waits::Nothing {
        return;
    }
    let jobs = [
        (Holds::Builds, Placement::Builds),
        (Holds::Tests, Placement::Tests),
    ];
    let (added, placements): (Vec<Holds>, Vec<Placement>) = jobs
        .into_iter()
        .filter(|(job, _)| {
            !files
                .iter()
                .any(|(_, _, file)| file.pools.iter().any(|pool| pool.holds(*job)))
        })
        .unzip();
    if added.is_empty() {
        return;
    }
    // Both go where the stricter order puts them: one machine, one pool,
    // one line. The tests' order is the builds' with one fact more
    // (`Facts::rank`), so its first machine is among the builds' first.
    let ranked = if placements.contains(&Placement::Tests) {
        Placement::Tests
    } else {
        Placement::Builds
    };
    // No single machine has a pool: nothing is asked, as an administrator
    // builds and tests the project's signed version and hands it to the
    // plane (D-20261229-1147-11), which the plane's machine says
    // ([`super::plane::Builds::ByAnAdministrator`]).
    let Some(machine) = best_of(project, files, ranked, plane) else {
        return;
    };
    let (entry, file_path, file) = files[machine];
    let index = project
        .machines
        .iter()
        .position(|known| std::ptr::eq(known, entry))
        .unwrap_or_default();
    let pool = chosen_pool(&file.pools);
    let because =
        Facts::of(project, (entry.name.value.as_reference(), file), plane).said(&placements);
    let holder = (entry, file_path, &file.pools[pool]);
    // A line another choice proposes on the same pool -- `state`, of a
    // machine of several pools -- becomes one line with these words.
    let merged = missing.iter_mut().find_map(|there| {
        let Fill::Holds(machine, at, words) = &there.fill else {
            return None;
        };
        ((*machine, *at) == (index, pool))
            .then(|| words.clone())
            .map(|words| (words, there))
    });
    if let Some((mut every, there)) = merged {
        every.extend_from_slice(&added);
        let mut line = proposal(holder, (index, pool), &every, &because);
        line.why = format!("{}; and {}", there.why, line.why);
        *there = line;
        return;
    }
    // After the file's other choices, said in its turn.
    let line = proposal(holder, (index, pool), &added, &because);
    let at = missing
        .iter()
        .rposition(|there| there.path == line.path)
        .map_or(missing.len(), |last| last + 1);
    missing.insert(at, line);
}

/// The pool of `pools` the unplaced jobs are proposed on: the one that
/// holds the other job, so that both stand there; or else the first that
/// writes no `holds`; or else the first.
fn chosen_pool(pools: &[Pool]) -> usize {
    pools
        .iter()
        .position(|pool| pool.holds(Holds::Builds) || pool.holds(Holds::Tests))
        .or_else(|| pools.iter().position(|pool| pool.holds.is_none()))
        .unwrap_or_default()
}

/// The line `holds: [..]` on `pool`, its words those it holds and `added`,
/// in their order, `reason` its comment: where it goes, the last line it
/// takes the place of, its text and its words. Where the pool writes no
/// `holds`, a line of its own after the pool's name; where it writes one,
/// in whatever shape, in the place of every line it takes, keeping what
/// stands beside it on them and its comments ahead of `reason` (decision
/// 0282 C1). A file not read from a text (`project::image`) has no
/// layout, and its line goes after the name.
pub(crate) fn holds_line(
    pool: &Pool,
    added: &[Holds],
    reason: &str,
) -> (u64, Option<u64>, String, String) {
    let mut words: Vec<Holds> = pool
        .held()
        .iter()
        .map(|word| word.value)
        .chain(added.iter().copied())
        .collect();
    words.sort_unstable();
    words.dedup();
    let list = words
        .iter()
        .map(|word| word.word())
        .collect::<Vec<_>>()
        .join(", ");
    match &pool.holds_written {
        Some(written) => {
            let mut comment = written.comments.clone();
            comment.push(reason.to_owned());
            (
                written.lines.0,
                Some(written.lines.1),
                format!(
                    "{}holds: [{list}]{}  # {}",
                    written.before,
                    written.after,
                    comment.join("; ")
                ),
                list,
            )
        }
        None => (
            pool.name.defined.line(),
            None,
            format!(
                "{}holds: [{list}]  # {reason}",
                crate::choices::indent_of(&pool.name)
            ),
            list,
        ),
    }
}

/// The missing choice of `added` on the pool `pool` of the machine `entry`
/// whose file is at `path` -- the machine's index in the project and the
/// pool's in its file `at` --: the line [`holds_line`] writes, with every
/// word it held and `added`.
fn proposal(
    (entry, path, pool): (&Entry, &str, &Pool),
    (machine, index): (usize, usize),
    added: &[Holds],
    because: &str,
) -> Missing {
    let (after, replaces, text, list) = holds_line(
        pool,
        added,
        "builds: the image cache, so it builds; tests: restored production data",
    );
    let named = added
        .iter()
        .map(|word| word.word())
        .collect::<Vec<_>>()
        .join(" and ");
    Missing {
        path: path.to_owned(),
        field: "pools.holds".to_owned(),
        after,
        replaces,
        text,
        recommended: Some(format!(
            "{named}, on {}'s pool {}",
            entry.name.value, pool.name.value
        )),
        why: format!(
            "the project is managed, and its images are built and tested on the pools of its \
             single machines that hold them, each placed by hand as a powerful role is (Q-472, \
             Q-394): a builder's compromise is an image's, and a pool that holds tests receives \
             the newest real backups, production data, restored into the simulation (Q-386) -- \
             nothing is published untested (Q-358); {} suits it best: {because}",
            entry.name.value
        ),
        command: format!(
            "atomos machine set {} pools.{}.holds=[{list}]",
            entry.name.value, pool.name.value
        ),
        fill: Fill::Holds(machine, index, added.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Holds, Placement, best, jobs, recommended_because, unplaced};
    use crate::choices::{Fill, Missing};
    use crate::error::Error;
    use crate::project::{Entry, ImageFile, Project};
    use crate::requirements::Waits;

    /// A managed project -- its plane on `gw`, which serves `lan` and goes
    /// out by `wan` -- of `gw` and the single machines `machines`, each by
    /// its name with its file.
    struct Managed {
        project: Project,
        files: Vec<(String, ImageFile)>,
    }

    impl Managed {
        fn of(machines: &[(&str, &str)]) -> Self {
            let mut text = "name: plant\nnetworks:\n  - name: wan\n    internet: exposed\n  - \
                            name: lan\n    range: 192.168.10.0/24\nmachines:\n  - name: gw\n    \
                            instances: one\n"
                .to_owned();
            for (name, _) in machines {
                writeln!(text, "  - name: {name}\n    instances: one")
                    .expect("a string takes every write");
            }
            text.push_str("plane: gw\n");
            let project = crate::project::read(crate::project::FILE, &text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let gw = "networks:\n  - network: wan\n  - network: lan\n    role: provider\n";
            let files = std::iter::once(&("gw", gw))
                .chain(machines)
                .map(|(name, source)| {
                    let path = format!("{name}.atomos.yaml");
                    let file = crate::project::image(&path, source)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    (path, file)
                })
                .collect();
            Self { project, files }
        }

        fn files(&self) -> Vec<(&Entry, &str, &ImageFile)> {
            self.project
                .machines
                .iter()
                .zip(&self.files)
                .map(|(entry, (path, file))| (entry, path.as_str(), file))
                .collect()
        }

        /// What is unplaced, where the refusal waits for nothing.
        fn unplaced(&self) -> Vec<Missing> {
            let mut missing = Vec::new();
            unplaced(
                &self.project,
                &self.files(),
                (Waits::Nothing, Some("gw")),
                &mut missing,
            );
            missing
        }
    }

    /// A file on `lan` that never sleeps, with the pool `tank` whose
    /// `holds` line is `holds`, and a second pool `more` where `second`.
    fn pooled(holds: &str, second: bool) -> String {
        let more = if second {
            "  - name: more\n    disks: 1\n"
        } else {
            ""
        };
        format!(
            "networks:\n  - network: lan\nsleep: never\npools:\n  - name: tank\n    disks: \
             2\n{holds}{more}"
        )
    }

    /// Verifies: REQ-PLANE-27. Technique: partition. Oracle: specification.
    #[test]
    fn what_no_pool_holds_is_proposed_on_the_best_machine_s_pool_in_one_line() {
        // Partition over what is placed: nothing, builds alone, tests
        // alone, both; and over the pool proposed: one that holds nothing,
        // one that holds a word of before, one that holds the other job.
        let both = Managed::of(&[("nas", &pooled("", false))]).unplaced();
        let [proposed] = <[Missing; 1]>::try_from(both).expect("one line for both");
        assert_eq!(
            (
                proposed.path.as_str(),
                proposed.field.as_str(),
                proposed.after,
                proposed.replaces
            ),
            ("nas.atomos.yaml", "pools.holds", 5, None)
        );
        assert!(
            proposed.text.starts_with("    holds: [builds, tests]  # "),
            "{}",
            proposed.text
        );
        assert_eq!(
            proposed.recommended.as_deref(),
            Some("builds and tests, on nas's pool tank")
        );
        assert_eq!(
            proposed.command,
            "atomos machine set nas pools.tank.holds=[builds, tests]"
        );
        assert_eq!(
            proposed.fill,
            Fill::Holds(1, 0, vec![Holds::Builds, Holds::Tests])
        );
        assert!(
            proposed.why.contains("Q-472")
                && proposed.why.contains("Q-386")
                && proposed
                    .why
                    .contains("nas suits it best: the internet reaches nothing of it"),
            "{}",
            proposed.why
        );
        // Builds placed: tests proposed on the pool that holds them, the
        // line written anew in its place; and a word of before kept.
        // The pool that holds builds is taken before one that holds
        // nothing; one that holds another word is not.
        for (holds, second, line) in [
            (
                "    holds: [builds]\n",
                true,
                "    holds: [builds, tests]  # ",
            ),
            (
                "    holds: [backups]\n",
                false,
                "    holds: [backups, builds, tests]  # ",
            ),
        ] {
            let [proposed] = <[Missing; 1]>::try_from(
                Managed::of(&[("nas", &pooled(holds, second))]).unplaced(),
            )
            .expect("one line");
            assert_eq!((proposed.after, proposed.replaces), (7, Some(7)), "{holds}");
            assert!(proposed.text.starts_with(line), "{}", proposed.text);
        }
        // The other way round: tests placed, builds proposed beside them.
        let [proposed] = <[Missing; 1]>::try_from(
            Managed::of(&[("nas", &pooled("    holds: [tests]\n", false))]).unplaced(),
        )
        .expect("one line");
        assert_eq!(proposed.fill, Fill::Holds(1, 0, vec![Holds::Builds]));
        // Of two pools, the first that holds nothing.
        let second = "networks:\n  - network: lan\nsleep: never\npools:\n  - name: tank\n    \
                      disks: 2\n    holds: [backups]\n  - name: more\n    disks: 1\n";
        let [proposed] =
            <[Missing; 1]>::try_from(Managed::of(&[("nas", second)]).unplaced()).expect("one line");
        assert_eq!((proposed.after, proposed.replaces), (8, None));
        assert_eq!(
            proposed.fill,
            Fill::Holds(1, 1, vec![Holds::Builds, Holds::Tests])
        );
        // Both placed, on two machines: nothing is asked.
        assert_eq!(
            Managed::of(&[
                ("nas", &pooled("    holds: [builds]\n", false)),
                ("lab", &pooled("    holds: [tests]\n", false)),
            ])
            .unplaced(),
            Vec::new()
        );
    }

    /// A dental practice: its plane on `gw-a`, a member of the router pair
    /// `gw` that serves `lan`, and six desktops on `lan`, the files of the
    /// pair's members `pair`, of each desktop `desk`.
    fn practice(pair: &str, desk: &str) -> Managed {
        let mut text =
            "name: practice\nnetworks:\n  - name: wan\n    internet: exposed\n  - name: \
                        lan\n    range: 192.168.10.0/24\nmachines:\n  - name: gw\n    instances: \
                        pair\n"
                .to_owned();
        for desktop in 1..=6 {
            writeln!(text, "  - name: desk{desktop}\n    instances: one")
                .expect("a string takes every write");
        }
        text.push_str("plane: gw-a\n");
        let project = crate::project::read(crate::project::FILE, &text).expect("the practice");
        let files = project
            .machines
            .iter()
            .map(|entry| {
                let path = entry.file();
                let source = if entry.pair.is_some() { pair } else { desk };
                let file = crate::project::image(&path, source).expect("a machine's file");
                (path, file)
            })
            .collect();
        Managed { project, files }
    }

    /// Verifies: REQ-PLANE-27. Technique: partition. Oracle: specification.
    #[test]
    fn where_no_single_machine_has_a_pool_nothing_is_asked_as_an_administrator_builds() {
        // D-20261229-1147-11: the dental practice -- a router pair with a
        // pool, whose pools are both members' (REQ-PLANE-26), and desktops
        // with none -- cannot build in its plane, so nothing is asked of it
        // even where the refusal waits for nothing: an administrator builds
        // and hands the images to the plane. Partition over the desktops'
        // pools: none, and one each, where the jobs are asked of the first.
        let pair = "networks:\n  - network: wan\n  - network: lan\n    role: provider\npools:\n  \
                    - name: tank\n    disks: 2\n";
        let desk = "networks:\n  - network: lan\ndesktop:\n  users: [ada]\n";
        let none = practice(pair, desk);
        let mut missing = Vec::new();
        unplaced(
            &none.project,
            &none.files(),
            (Waits::Nothing, Some("gw-a")),
            &mut missing,
        );
        assert_eq!(missing, Vec::new());
        assert_eq!(
            super::builds(&none.project, &none.files()),
            Some(crate::project::plane::Builds::ByAnAdministrator)
        );
        let pooled = practice(
            pair,
            &format!("{desk}pools:\n  - name: tank\n    disks: 1\n"),
        );
        unplaced(
            &pooled.project,
            &pooled.files(),
            (Waits::Nothing, Some("gw-a")),
            &mut missing,
        );
        let [proposed] = <[Missing; 1]>::try_from(missing).expect("one line for both");
        assert_eq!(
            proposed.fill,
            Fill::Holds(2, 0, vec![Holds::Builds, Holds::Tests])
        );
        assert_eq!(
            super::builds(&pooled.project, &pooled.files()),
            Some(crate::project::plane::Builds::OnAPool)
        );
        // Not every machine read: where the images are built is not known.
        assert_eq!(super::builds(&pooled.project, &pooled.files()[..3]), None);
    }

    /// Verifies: REQ-PLANE-27. Technique: state-transition. Oracle: specification.
    #[test]
    fn until_the_scheduler_is_built_nothing_unplaced_is_asked() {
        // The refusal's reason holds once the plane builds and tests
        // (roadmap M9.24): until then the files are asked for nothing.
        let managed = Managed::of(&[("nas", &pooled("", false))]);
        let mut missing = Vec::new();
        unplaced(
            &managed.project,
            &managed.files(),
            (super::UNPLACED, Some("gw")),
            &mut missing,
        );
        assert_eq!(missing, Vec::new());
    }

    /// The one line of `missing` on the pools of `nas`.
    fn on_nas(missing: &[Missing]) -> &Missing {
        let lines: Vec<&Missing> = missing
            .iter()
            .filter(|there| there.path == "nas.atomos.yaml" && there.field == "pools.holds")
            .collect();
        let [line] = lines[..] else {
            panic!("{lines:?}");
        };
        line
    }

    /// Verifies: REQ-PLANE-27. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_proposed_for_state_takes_the_jobs_on_the_same_pool() {
        // A machine of two pools, none holding anything: its state and the
        // project's builds and tests go on the first, in one line.
        let two = "networks:\n  - network: lan\nsleep: never\npools:\n  - name: tank\n    \
                   disks: 2\n  - name: more\n    disks: 1\n";
        let managed = Managed::of(&[("nas", two)]);
        let files = managed.files();
        let (_, _, mut missing) =
            crate::choices::gathered(&managed.project, crate::project::FILE, &files)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            on_nas(&missing).text.starts_with("    holds: [state]  # "),
            "{missing:?}"
        );
        unplaced(
            &managed.project,
            &files,
            (Waits::Nothing, Some("gw")),
            &mut missing,
        );
        let line = on_nas(&missing);
        assert_eq!((line.after, line.replaces), (5, None));
        assert!(
            line.text
                .starts_with("    holds: [state, builds, tests]  # "),
            "{}",
            line.text
        );
        assert_eq!(
            line.fill,
            Fill::Holds(1, 0, vec![Holds::State, Holds::Builds, Holds::Tests])
        );
        assert!(
            line.why.starts_with("the machine has several pools") && line.why.contains("Q-472"),
            "{}",
            line.why
        );
    }

    /// Verifies: REQ-PLANE-25. Technique: partition. Oracle: specification.
    #[test]
    fn state_where_every_pool_holds_something_is_proposed_beside_its_words() {
        // Two pools, one holding builds and one tests, neither state: state
        // is asked of the first, its line written in place of the list.
        let file = "networks:\n  - network: lan\nsleep: never\npools:\n  - name: tank\n    \
                    disks: 2\n    holds: [builds]\n  - name: more\n    disks: 1\n    \
                    holds: [tests]\n";
        let managed = Managed::of(&[("nas", file)]);
        let (_, _, missing) =
            crate::choices::gathered(&managed.project, crate::project::FILE, &managed.files())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let line = on_nas(&missing);
        assert_eq!((line.after, line.replaces), (7, Some(7)));
        assert!(
            line.text.starts_with("    holds: [state, builds]  # "),
            "{}",
            line.text
        );
        assert_eq!(line.fill, Fill::Holds(1, 0, vec![Holds::State]));
    }

    /// Verifies: REQ-PLANE-27. Technique: partition. Oracle: specification.
    #[test]
    fn the_line_for_the_jobs_follows_the_other_choices_of_its_file() {
        // One pool, so no `state` is asked: the line stands after the
        // file's other choices not written, in its file's turn.
        let managed = Managed::of(&[("nas", &pooled("", false))]);
        let files = managed.files();
        let (_, _, mut missing) =
            crate::choices::gathered(&managed.project, crate::project::FILE, &files)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let before = missing
            .iter()
            .filter(|there| there.path == "nas.atomos.yaml")
            .count();
        assert!(before > 0, "{missing:?}");
        unplaced(
            &managed.project,
            &files,
            (Waits::Nothing, Some("gw")),
            &mut missing,
        );
        let last = missing
            .iter()
            .rposition(|there| there.path == "nas.atomos.yaml")
            .expect("the file's choices");
        assert_eq!(
            missing[last].fill,
            Fill::Holds(1, 0, vec![Holds::Builds, Holds::Tests])
        );
        assert_eq!(
            missing
                .iter()
                .filter(|there| there.path == "nas.atomos.yaml")
                .count(),
            before + 1
        );
    }

    /// Verifies: REQ-PLANE-27. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_in_any_shape_is_written_anew_in_its_place_keeping_what_stands_beside_it() {
        // Partition over how `holds` is written (decision 0282 C1 is the
        // form the line writes, comments kept): in a block, in brackets
        // over two lines, below its key, on the pool's `- ` line, in a pool
        // written in braces. Each line takes the place of every line the
        // list takes, keeps what stands beside it, and, written, places
        // both jobs beside the word of before.
        let top = "networks:\n  - network: lan\nsleep: never\npools:\n";
        for (pools, lines, line) in [
            (
                "  - name: tank\n    disks: 2\n    holds:\n      - backups  # the hub's copy\n",
                (7, 8),
                "    holds: [backups, builds, tests]  # the hub's copy; builds: ",
            ),
            (
                "  - name: tank\n    disks: 2\n    holds: [backups]  # the hub's copy\n",
                (7, 7),
                "    holds: [backups, builds, tests]  # the hub's copy; builds: ",
            ),
            (
                "  - name: tank\n    disks: 2\n    holds: [backups,\n      tests]\n",
                (7, 8),
                "    holds: [backups, builds, tests]  # builds: ",
            ),
            (
                "  - name: tank\n    disks: 2\n    holds:\n      [backups]\n",
                (7, 8),
                "    holds: [backups, builds, tests]  # builds: ",
            ),
            (
                "  - holds: [backups]\n    name: tank\n    disks: 2\n",
                (5, 5),
                "  - holds: [backups, builds, tests]  # builds: ",
            ),
            (
                "  - { name: tank, disks: 2, holds: [backups] }  # the hub\n",
                (5, 5),
                "  - { name: tank, disks: 2, holds: [backups, builds, tests] }  # the hub; builds: ",
            ),
        ] {
            let file = format!("{top}{pools}");
            let missing = Managed::of(&[("nas", &file)]).unplaced();
            let proposed = on_nas(&missing);
            assert_eq!(
                (proposed.after, proposed.replaces),
                (lines.0, Some(lines.1)),
                "{pools}"
            );
            assert!(proposed.text.starts_with(line), "{}", proposed.text);
            let written = crate::recommended::pasted(&file, &[proposed]);
            let read = crate::project::image("nas.atomos.yaml", &written)
                .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
            let [pool] = &read.pools[..] else {
                panic!("{written}");
            };
            assert_eq!(
                (
                    pool.name.value.as_str(),
                    pool.disks.value,
                    pool.held()
                        .iter()
                        .map(|word| word.value)
                        .collect::<Vec<_>>()
                ),
                ("tank", 2, vec![Holds::Backups, Holds::Builds, Holds::Tests]),
                "{written}"
            );
        }
    }

    /// Verifies: REQ-PLANE-28. Technique: decision table. Oracle: specification.
    #[test]
    fn the_reason_says_what_the_model_read_of_the_machine() {
        // Awake on its own hardware before a virtual machine, listed first;
        // a virtual machine's reason names nested virtualisation; one that
        // may sleep says so.
        let hardware = format!("target: installation\n{}", pooled("", false));
        let virtual_machine = format!("target: vm\n{}", pooled("", false));
        let missing = Managed::of(&[("vm", &virtual_machine), ("nas", &hardware)]).unplaced();
        assert!(
            on_nas(&missing)
                .why
                .contains("installed on its own hardware"),
            "{missing:?}"
        );
        let [only] = <[Missing; 1]>::try_from(Managed::of(&[("nas", &virtual_machine)]).unplaced())
            .expect("one line");
        assert!(only.why.contains("nested virtualisation"), "{}", only.why);
        let sleeping = pooled("", false).replace("sleep: never", "sleep: allowed");
        let [only] = <[Missing; 1]>::try_from(Managed::of(&[("nas", &sleeping)]).unplaced())
            .expect("one line");
        assert!(only.why.contains("it may sleep"), "{}", only.why);
        // One that writes no `sleep` and provides nothing is recommended
        // `sleep: allowed`: it ranks, and is said, as one that writes it,
        // so that the lines the refusal proposes hold together.
        let unwritten = pooled("", false).replace("sleep: never\n", "");
        let missing = Managed::of(&[("quiet", &unwritten), ("nas", &hardware)]).unplaced();
        assert!(
            on_nas(&missing).why.contains("nas suits it best"),
            "{missing:?}"
        );
        let [only] = <[Missing; 1]>::try_from(Managed::of(&[("quiet", &unwritten)]).unplaced())
            .expect("one line");
        assert!(
            only.why
                .contains("it writes no `sleep` and provides nothing, so that `sleep: allowed`"),
            "{}",
            only.why
        );
    }

    /// Verifies: REQ-PLANE-28. Technique: partition -- a machine installed
    /// on its own hardware, a virtual machine whose `/dev/kvm` is nested,
    /// and one whose file says neither, each listed before each other, for
    /// builds and for tests. Oracle: decision 0056 as amended 2026-12-30
    /// (no build runs in a VM, the owner's D-20261230-0015 and
    /// D-20261230-0055-4) and D-20261230-0015-7 (a test's machines run in
    /// VMs by their nature).
    #[test]
    fn builds_are_placed_without_regard_to_dev_kvm_and_tests_by_it() {
        let hardware = format!("target: installation\n{}", pooled("", false));
        let virtual_machine = format!("target: vm\n{}", pooled("", false));
        let unwritten = pooled("", false);
        let machines = [
            ("hw", hardware.as_str()),
            ("vm", virtual_machine.as_str()),
            ("plain", unwritten.as_str()),
        ];
        for first in machines {
            for second in machines {
                if first.0 == second.0 {
                    continue;
                }
                let managed = Managed::of(&[first, second]);
                let files = managed.files();
                let placed = |placement| {
                    best(&managed.project, &files, placement, Some("gw")).expect("a machine")
                };
                // Builds: the first listed, whatever its `/dev/kvm`.
                let builds = placed(Placement::Builds);
                assert_eq!(builds, first.0, "{first:?} {second:?}");
                let why = recommended_because(&managed.project, &files, Placement::Builds, &builds);
                assert!(
                    why.contains("the one sealed build environment on its own kernel"),
                    "{why}"
                );
                assert!(!why.contains("VM") && !why.contains("virtual"), "{why}");
                // Tests: a nested `/dev/kvm` after any other.
                let tests = placed(Placement::Tests);
                let wanted = if first.0 == "vm" { second.0 } else { first.0 };
                assert_eq!(tests, wanted, "{first:?} {second:?}");
                let why = recommended_because(&managed.project, &files, Placement::Tests, &tests);
                assert!(why.contains("a test's machines run in"), "{why}");
                assert!(!why.contains("sealed build environment"), "{why}");
            }
        }
        // Where only the builds are unplaced, the virtual machine listed
        // first takes them; where both are, the tests' order puts both on
        // the machine of its own hardware, and the one line says why for
        // each.
        let tested = format!(
            "target: installation\n{}",
            pooled("    holds: [tests]\n", false)
        );
        let missing = Managed::of(&[("vm", &virtual_machine), ("nas", &tested)]).unplaced();
        let [line] = <[Missing; 1]>::try_from(missing).expect("one line");
        assert_eq!(
            line.fill,
            Fill::Holds(1, 0, vec![Holds::Builds]),
            "{line:?}"
        );
        assert!(
            line.why.contains("sealed build environment"),
            "{}",
            line.why
        );
        let missing = Managed::of(&[("vm", &virtual_machine), ("nas", &hardware)]).unplaced();
        let line = on_nas(&missing);
        assert_eq!(
            line.fill,
            Fill::Holds(2, 0, vec![Holds::Builds, Holds::Tests]),
            "{line:?}"
        );
        assert!(
            line.why.contains("sealed build environment")
                && line.why.contains("installed on its own hardware"),
            "{}",
            line.why
        );
    }

    /// Verifies: REQ-PLANE-26. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_project_is_refused_its_jobs_only_where_every_machine_is_read() {
        // With no plane, a word is refused once the project's kind is known
        // -- every machine read -- and not from one file read alone.
        let managed = Managed::of(&[("nas", &pooled("    holds: [builds]\n", false))]);
        let files = managed.files();
        let mut missing = Vec::new();
        jobs(&managed.project, &files[1..], None, &mut missing).expect("not every machine read");
        let Err(Error::Invalid(invalid)) = jobs(&managed.project, &files, None, &mut missing)
        else {
            panic!("refused");
        };
        assert_eq!(
            (
                invalid.problem.as_str(),
                invalid.location.line,
                missing.len()
            ),
            ("builds in an image project", 7, 0)
        );
        // Managed, the same files are asked for the tests, which wait.
        jobs(&managed.project, &files, Some("gw"), &mut missing).expect("placed where written");
        assert_eq!(missing, Vec::new());
    }

    /// The facts a generated machine has, each a line of its file.
    fn generated(pool: bool, holds: (bool, bool), (exposed, sleeps): (bool, bool)) -> String {
        let mut file = if exposed {
            "networks:\n  - network: wan\n".to_owned()
        } else {
            "networks:\n  - network: lan\n".to_owned()
        };
        file.push_str(if sleeps {
            "sleep: allowed\n"
        } else {
            "sleep: never\n"
        });
        if pool {
            file.push_str("pools:\n  - name: tank\n    disks: 2\n");
            let words: Vec<&str> = [(holds.0, "builds"), (holds.1, "tests")]
                .into_iter()
                .filter_map(|(held, word)| held.then_some(word))
                .collect();
            if !words.is_empty() {
                writeln!(file, "    holds: [{}]", words.join(", "))
                    .expect("a string takes every write");
            }
        }
        file
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PLANE-27, REQ-PLANE-28. Technique: property. Oracle: specification.
        #[test]
        fn what_is_unplaced_is_asked_of_the_best_machine_and_its_line_places_it(
            machines in proptest::collection::vec(
                (proptest::bool::ANY, (proptest::bool::ANY, proptest::bool::ANY),
                 (proptest::bool::ANY, proptest::bool::ANY)),
                1..5,
            ),
        ) {
            // A managed project is asked for nothing only where some
            // single machine's pool holds builds and some holds tests; what
            // it is asked is on the machine of the least rank -- off the
            // perimeter, then awake -- that has a pool, the first among
            // equals; and its line, written, places it.
            let named: Vec<(String, String)> = machines
                .iter()
                .enumerate()
                .map(|(index, (pool, holds, facts))| {
                    (format!("m{index}"), generated(*pool, *holds, *facts))
                })
                .collect();
            let borrowed: Vec<(&str, &str)> =
                named.iter().map(|(name, file)| (name.as_str(), file.as_str())).collect();
            let managed = Managed::of(&borrowed);
            let held = |builds: bool| {
                machines.iter().any(|(pool, (b, t), _)| *pool && if builds { *b } else { *t })
            };
            let pooled = machines.iter().any(|(pool, ..)| *pool);
            let missing = managed.unplaced();
            // Nothing is asked where no machine has a pool: an administrator
            // builds then (D-20261229-1147-11).
            prop_assert_eq!(missing.is_empty(), !pooled || held(true) && held(false));
            if pooled {
                    let rank = |(_, _, (exposed, sleeps)): &(bool, (bool, bool), (bool, bool))| {
                        (*exposed, *sleeps)
                    };
                    let least = machines
                        .iter()
                        .filter(|(pool, ..)| *pool)
                        .map(rank)
                        .min();
                    for proposed in &missing {
                        let Fill::Holds(machine, 0, added) = &proposed.fill else {
                            panic!("{:?}", proposed.fill);
                        };
                        // The project's first machine is `gw`.
                        let chosen = &machines[machine - 1];
                        prop_assert!(chosen.0);
                        prop_assert_eq!(Some(rank(chosen)), least);
                        prop_assert!(machines[..machine - 1]
                            .iter()
                            .all(|other| !other.0 || Some(rank(other)) != least));
                        for word in added {
                            prop_assert!(!held(*word == Holds::Builds));
                        }
                    }
                    // Each line written as it says: nothing is asked again.
                    let mut written = named.clone();
                    for proposed in &missing {
                        let Fill::Holds(machine, ..) = &proposed.fill else {
                            panic!("{:?}", proposed.fill);
                        };
                        let file = &mut written[machine - 1].1;
                        *file = crate::recommended::pasted(file, &[proposed]);
                    }
                    let borrowed: Vec<(&str, &str)> =
                        written.iter().map(|(name, file)| (name.as_str(), file.as_str())).collect();
                    prop_assert_eq!(Managed::of(&borrowed).unplaced(), Vec::new());
            }
        }
    }
}
