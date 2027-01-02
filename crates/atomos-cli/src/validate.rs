// SPDX-License-Identifier: Apache-2.0

//! `atomos validate`: whether a configuration would build, here and now,
//! without building anything.

use anyhow::{Context as _, Error};
use atomos_config::{advisories, expectations};
use atomos_modulekit::module::Asking;
use atomos_modulekit::proofs::Kept;
use atomos_output::{Output, Summary};

use crate::reading::{self, Place, Reading};

/// The steps whose limit is an hour or more, each with its place in the
/// plan, its module, its limit and why it is that long. What a step installs
/// is added to its limit when it is built, from the archive's index, which
/// validating does not read: these are the limits the modules declare.
fn long_limits<'a>(
    steps: impl Iterator<Item = (&'a str, &'a str, atomos_modulekit::limit::Limit)>,
) -> Vec<[String; 4]> {
    steps
        .enumerate()
        .filter_map(|(index, (module, summary, limit))| {
            let why = limit.why()?;
            Some([
                format!("{}. {summary}", index + 1),
                module.to_owned(),
                limit.to_string(),
                why.to_owned(),
            ])
        })
        .collect()
}

/// The long limits of [`long_limits`] in their section, where there are
/// any: a table, its columns named.
fn long_said(summary: &mut Summary, long: Vec<[String; 4]>) {
    if !long.is_empty() {
        summary.section("Long limits");
        let mut table = summary.table(["Step", "Module", "Time limit", "Why"]);
        for row in long {
            table.row(row);
        }
    }
}

/// What the project's machines in `places` need of each other, whichever of
/// them are validated (Q-464): a need no machine meets refused before any
/// is said valid. A machine that does not read is said by its own
/// validation, with its file and line; what kept the project from being
/// judged is answered, to be said after the machines given have said
/// theirs. The firewall's proofs made of each machine here are kept in
/// `proofs`, the command's.
///
/// # Errors
///
/// A need no machine meets.
fn needs_judged(places: &[Place], proofs: &Kept) -> Result<Option<Error>, Error> {
    match crate::module::needs_met(places, proofs) {
        Ok(met) => met.map(|()| None).map_err(Error::from),
        Err(error) => Ok(Some(error)),
    }
}

/// Check every machine `config` names -- one, or a project's -- each bound
/// by the settings file of `settings` that names it
/// ([`crate::assignment::assigned`]), and, for more than one, what the
/// internet reaches of them all, in one place; and, for every machine of a
/// project, each of the project's acknowledgements none of them answered,
/// refused (decision 0154). A machine held by its findings goes on to the
/// next, so that every machine's are said in one run; anything else
/// refused ends there. What holds the machines at the lines of the project's
/// file is said of the project, once, after them: its findings, every
/// machine's among them, each once and answered by one block to copy. Each
/// proof of a firewall's ruleset is made once in the run and kept for it,
/// for its whole key (D-20261230-0330), and every machine's claims are
/// derived once as it is read and once as it is bound.
pub(crate) fn every(
    config: Option<&std::path::Path>,
    shows: (bool, bool),
    settings: &[std::path::PathBuf],
    (output, findings): (&Output, &crate::findings::Findings),
) -> Result<(), Error> {
    // The command's own, for each of its askings, and for no other command.
    let proofs = Kept::new();
    let located = match crate::reading::located(config) {
        Err(error) if error.is::<reading::Waits>() => {
            // The project's own file waits: nothing of it is judged here.
            output.summary(&waits("the project", &error));
            reading::said_waiting(output, Some(findings));
            return Ok(());
        }
        located => located?,
    };
    every_located(
        (config, located),
        shows,
        settings,
        (output, findings, &proofs),
    )
}

/// [`every`] of the machines `located` names, read of `config`, the
/// findings of what it reads kept in `findings` where a report of them is
/// asked for, each proof of a firewall's ruleset kept in `proofs`, the
/// command's store.
fn every_located(
    (config, located): (Option<&std::path::Path>, crate::reading::Located),
    (show_expectations, show_plan): (bool, bool),
    settings: &[std::path::PathBuf],
    (output, findings, proofs): (&Output, &crate::findings::Findings, &Kept),
) -> Result<(), Error> {
    let crate::reading::Located {
        places,
        reminders,
        acknowledged,
        project,
        ..
    } = located;
    findings.located(&places);
    let assignment = crate::assignment::assigned(&places, settings)?;
    let unread = needs_judged(&places, proofs)?;
    // What waited for the build: what the project acknowledges may be
    // answered by a finding no check here raised ([`Waited::may_answer`]).
    let mut waited = Waited::of(&places, unread.as_ref());
    let unread = unread.filter(|error| !error.is::<reading::Waits>());
    let again = read_again(config, &places, show_plan)?;
    let mut public = Vec::new();
    let mut answered = std::collections::BTreeSet::new();
    let mut held = Vec::new();
    // Whether a machine is held, whatever of it is said of the project, and
    // whether the project is judged whole, said after its machines.
    let (mut any_held, whole) = (false, project.is_some());
    // What ends the run otherwise than a finding does: what the machines
    // before it were held by -- at their own lines and at the project's --
    // said all the same, for nothing else would say it.
    let stopped = |error: Error, held: &mut Vec<Error>| {
        held.extend(held_so_far(&acknowledged, findings, whole));
        said(held, output);
        error
    };
    for machine in assignment.each() {
        let second = read_again_as(again.as_ref(), machine.place());
        match validate(
            machine,
            (show_expectations, show_plan),
            (output, second, findings, proofs),
        ) {
            Ok(validated) => {
                public.extend(validated.exposure);
                answered.extend(validated.answered);
            }
            Err(error) if error.is::<reading::Waits>() => {
                // Its remaining checks wait for the build, which runs its
                // commands: said, and the next machine is validated.
                waited.machine(machine.place());
                let file = machine.place().file().display().to_string();
                output.summary(&waits(&file, &error));
            }
            Err(mut error) => {
                // What holds it at the project's lines is kept, and said of
                // the project with every other machine's: the machine is
                // held all the same.
                let left = match error.downcast_mut::<atomos_config::error::Error>() {
                    Some(atomos_config::error::Error::Unacknowledged(stopped)) => {
                        Some(kept(stopped, findings, whole))
                    }
                    _ => None,
                };
                match left {
                    Some(true) => {
                        any_held = true;
                        held.push(error);
                    }
                    Some(false) => any_held = true,
                    None => {
                        // What waited for the build is said all the same:
                        // the error ends the run, and nothing else would.
                        reading::said_waiting(output, Some(findings));
                        return Err(stopped(error, &mut held));
                    }
                }
            }
        }
    }
    if places.len() > 1 {
        output.summary(&across(&public));
    }
    // The project's workloads and entries, said of the project once, after
    // its machines: none of them is a machine's -- and nothing of them
    // where a machine's file waits for the build.
    let platform = project.as_deref().map(crate::reading::platform).transpose();
    let platform = platform.map_err(|error| stopped(error, &mut held))?;
    let platform = platform.unwrap_or_default();
    waited.project |= platform.unmade;
    platform_said(&platform, output);
    // How old each value the build made for a workload is: no build
    // rotates one by itself (roadmap M5.37).
    crate::generations::said_of_age(project.as_deref(), crate::generations::now(), output);
    let (of_the_project, answered_here) = atomos_config::warnings::said_of_the_project(
        &acknowledged.acknowledge,
        platform.shown.findings,
    );
    crate::reading::warned(output, &of_the_project);
    let the_project = crate::findings::Files::project(std::path::Path::new(&acknowledged.file));
    findings.said(&the_project, &of_the_project);
    // What is left -- what kept the project from being judged, the project
    // held -- fails a run whose findings are whole.
    findings.said_all();
    answered.extend(answered_here);
    reading::said_waiting(output, Some(findings));
    if waited.any() {
        output.summary(&unmade(platform.unmade));
    }
    crate::reading::remind(output, &reminders);
    // What of the project's directory nothing reads, said of every machine
    // of it alone, beside its file (decision 0375).
    if let Some(project) = &project {
        crate::project_store::unreferenced(project, output);
    }
    // Each machine held, said as it is with what it was read as, then the
    // project held at its lines; the last is what the command fails with.
    // What the project acknowledges is answered by its machines' findings,
    // which one held has not said all of: an acknowledgement of the
    // project's nothing answered is refused only where none is held.
    let the_project = the_project_held(
        of_the_project,
        (&acknowledged, stopped_of_the_machines(findings, whole)),
        (!any_held).then_some((&answered, &waited)),
    );
    ended(held, the_project, unread, output)
}

/// The project in `config` read again with the other stand-in, where the
/// plan is shown (`show_plan`) and a value of its files, `places`', is a
/// command's not run: what such a value feeds is what differs between a
/// reading with one stand-in and a reading with the other (R139-7), and the
/// plan's keys it feeds are keyed at the build. None where no plan is shown
/// or no value is not run.
///
/// # Errors
///
/// The reading again fails.
fn read_again(
    config: Option<&std::path::Path>,
    places: &[Place],
    show_plan: bool,
) -> Result<Option<crate::reading::Located>, Error> {
    if !show_plan || !places.iter().any(Place::waiting) {
        return Ok(None);
    }
    reading::unkept(|| {
        crate::reading::located_with(
            config,
            atomos_engine::variables::Commands::NotRun(atomos_engine::variables::StandIn::Second),
        )
    })
    .map(Some)
}

/// The machine at `place` as `again`, the project read again with the
/// other stand-in ([`read_again`]), has it: none where it was not read
/// again.
fn read_again_as<'a>(
    again: Option<&'a crate::reading::Located>,
    place: &Place,
) -> Option<&'a Place> {
    again?
        .places
        .iter()
        .find(|other| other.name().is_some() && other.name() == place.name())
}

/// What waited for the build in one run of `validate` (R139-7), which the
/// project's acknowledgements are held to: the machines whose checks
/// waited, and whether a check of the project's own did -- what its
/// machines need of each other, the workloads' findings and observation
/// plan -- of which no one machine's finding is.
struct Waited {
    /// Every machine of the project, by its name.
    every: std::collections::BTreeSet<String>,
    /// The machines whose checks waited, by their names.
    machines: std::collections::BTreeSet<String>,
    /// Whether a check of the project's own waited.
    project: bool,
}

impl Waited {
    /// Nothing waited yet of the machines at `places` but, where what
    /// their needs of each other were judged by, `unread`, waits, a check
    /// of the project's own.
    fn of(places: &[Place], unread: Option<&Error>) -> Self {
        Self {
            every: places
                .iter()
                .filter_map(Place::name)
                .map(str::to_owned)
                .collect(),
            machines: std::collections::BTreeSet::new(),
            project: unread.is_some_and(Error::is::<reading::Waits>),
        }
    }

    /// The checks of the machine at `place` waited.
    fn machine(&mut self, place: &Place) {
        self.machines.extend(place.name().map(str::to_owned));
    }

    /// Whether any check waited.
    fn any(&self) -> bool {
        self.project || !self.machines.is_empty()
    }

    /// Whether the finding `acknowledged` answers may be one a check that
    /// waited did not raise, so that it is not refused as answering nothing
    /// (the coordinator's ruling 1 of 2026-12-31 on the review's decision
    /// 7), by its entry's subject kind ([`Self::answers`]).
    fn may_answer(
        &self,
        acknowledged: &atomos_config::schema::acknowledge::Acknowledgement,
    ) -> bool {
        self.answers(
            atomos_config::warnings::entry(&acknowledged.warning.value)
                .and_then(|entry| entry.subject),
            acknowledged
                .subject
                .as_ref()
                .map(|subject| subject.value.as_str()),
        )
    }

    /// Whether an acknowledgement of an entry whose findings are told apart
    /// by `kind`, answering the one of `subject`, may answer a finding a
    /// check that waited did not raise. Where the entry's subject is a
    /// machine ([`MACHINE`]) and the acknowledgement names one of the
    /// project's, that machine's checks waited -- another machine's, or the
    /// project's own checks of its workloads, raise no finding of it.
    /// Otherwise -- a pool, a network, an account, which a subject names
    /// whatever machine is named alike -- any check waited.
    fn answers(&self, kind: Option<&str>, subject: Option<&str>) -> bool {
        match (kind, subject) {
            (Some(MACHINE), Some(machine)) if self.every.contains(machine) => {
                self.machines.contains(machine)
            }
            _ => self.any(),
        }
    }
}

/// The subject kind of a catalogue entry whose findings are told apart by
/// the machine they are raised of ([`atomos_catalogue::Entry::subject`]):
/// no entry's is today, so that an acknowledgement is held to a machine's
/// checks by nothing but the entry it answers.
const MACHINE: &str = "machine";

/// How [`every`] ends once its machines and the project are judged: each
/// machine `held` said, then `the_project` held at its lines, the last of
/// them what the command fails with; where a refused file kept the project
/// from being judged (`unread`), the command fails with that, after the
/// project held is said.
///
/// # Errors
///
/// As above.
fn ended(
    mut held: Vec<Error>,
    the_project: Result<(), Error>,
    unread: Option<Error>,
    output: &Output,
) -> Result<(), Error> {
    match (held.pop(), the_project) {
        (Some(last), Ok(())) => {
            said(&held, output);
            Err(last)
        }
        (Some(last), Err(the_project)) => {
            held.push(last);
            said(&held, output);
            Err(the_project)
        }
        (None, the_project) => match (unread, the_project) {
            (Some(unread), Err(the_project)) => {
                said(&[the_project], output);
                Err(unread)
            }
            (Some(unread), Ok(())) => Err(unread),
            (None, the_project) => the_project,
        },
    }
}

/// What the machines judged so far were held by at the lines of the
/// project's file, as the project's one stop -- for a run that ends before
/// the project is judged: none where nothing held them there, or where the
/// project is not judged `whole` and each machine said its own.
fn held_so_far(
    acknowledged: &crate::reading::Acknowledged,
    findings: &crate::findings::Findings,
    whole: bool,
) -> Option<Error> {
    the_project_held(
        Vec::new(),
        (acknowledged, stopped_of_the_machines(findings, whole)),
        None,
    )
    .err()
}

/// What `findings` kept of the machines held at the lines of the project's
/// file, said of the project where it is judged `whole`: none where it is
/// not, each machine having said its own ([`kept`]).
fn stopped_of_the_machines(
    findings: &crate::findings::Findings,
    whole: bool,
) -> Vec<atomos_config::warnings::Stop> {
    if whole {
        findings.stopped_in_the_project()
    } else {
        Vec::new()
    }
}

/// What of `stopped`, a machine's stop, is said of the machine -- each of its
/// findings kept in `findings`: all but what holds it at the lines of the
/// project's file, which is said of the project -- once after every machine
/// where the project is judged `whole`, else once, by the first machine
/// that raised it. Whether anything is left to say of the machine.
fn kept(
    stopped: &mut atomos_config::warnings::Unacknowledged,
    findings: &crate::findings::Findings,
    whole: bool,
) -> bool {
    let said_before = findings.stopped_in_the_project();
    findings.stopped(&stopped.files);
    for file in stopped.files.iter_mut().filter(|file| file.in_the_project) {
        file.stops
            .retain(|stop| !whole && !said_before.iter().any(|said| said.named() == stop.named()));
    }
    stopped.files.retain(|file| !file.stops.is_empty());
    !stopped.files.is_empty()
}

/// Stop where the project is held at the lines of its file: by a finding
/// of its own lines, of `of_the_project`, or one its machines raise there,
/// `stopped`, each once -- that its acknowledgements leave unanswered, and,
/// where every machine said its findings, `answered`, by each of its
/// acknowledgements in `acknowledged` that answers nothing they raised --
/// but none whose finding a check that `waited` for the build may have
/// raised ([`Waited::may_answer`]): it holds the project as a machine's
/// holds the machine, its findings answered by one block to copy into its
/// file.
///
/// # Errors
///
/// [`atomos_config::warnings::Unacknowledged`], naming each.
fn the_project_held(
    of_the_project: Vec<atomos_config::warnings::Said>,
    (acknowledged, stopped): (
        &crate::reading::Acknowledged,
        Vec<atomos_config::warnings::Stop>,
    ),
    answered: Option<(
        &std::collections::BTreeSet<atomos_config::warnings::Answered>,
        &Waited,
    )>,
) -> Result<(), Error> {
    let stops: Vec<atomos_config::warnings::Stop> = stopped
        .into_iter()
        .chain(
            of_the_project
                .into_iter()
                .filter(atomos_config::warnings::stops)
                .map(|said| atomos_config::warnings::Stop {
                    warning: said.warning,
                    in_the_project: true,
                    lapsed: said.lapsed,
                }),
        )
        .chain(
            answered
                .map_or_default(|(answered, waited)| {
                    let held: Vec<atomos_config::schema::acknowledge::Acknowledgement> =
                        acknowledged
                            .acknowledge
                            .iter()
                            .filter(|one| !waited.may_answer(one))
                            .cloned()
                            .collect();
                    atomos_config::warnings::unanswered_by_the_project(
                        &acknowledged.file,
                        &held,
                        answered,
                    )
                })
                .into_iter()
                .map(|warning| atomos_config::warnings::Stop {
                    warning,
                    in_the_project: false,
                    lapsed: None,
                }),
        )
        .collect();
    if stops.is_empty() {
        return Ok(());
    }
    Err(atomos_config::warnings::Unacknowledged {
        files: vec![atomos_config::warnings::Stopped {
            path: acknowledged.file.clone(),
            in_the_project: true,
            stops,
            listed: atomos_config::warnings::listed(
                &acknowledged.acknowledge,
                acknowledged.written.as_ref(),
            ),
        }],
    }
    .at()
    .into())
}

/// What is said of `what` -- a machine's file, or the project -- whose
/// checks wait for the build ([`reading::Waits`]): its remaining checks are
/// the build's, which runs the commands its variables name (R139-7).
fn waits(what: &str, error: &Error) -> Summary {
    let mut summary = Summary::new("Configuration waits for the build");
    summary.row(["File", what]);
    // Each refusal is said apart, as the catalogue's note: here what it
    // waits for, once.
    let waits = error
        .downcast_ref::<reading::Waits>()
        .map_or_else(|| atomos_error::said(error.as_ref()), reading::Waits::named);
    summary.row(["Waits for", &waits]);
    summary
}

/// The project's checks no command made, where a check waited for the
/// build (R139-7): `atomos build` makes a machine's checks again with the
/// command's value, and none of the project's -- the acknowledgements no
/// finding answered ([`Waited::may_answer`]), and the workloads' findings and
/// observation plan where they were `unmade`
/// ([`crate::reading::Platform::unmade`]).
/// `atomos validate` makes them once the value they wait for is written as
/// a literal or read from a file.
fn unmade(platform: bool) -> Summary {
    let mut summary = Summary::new("The project's checks not made");
    let checks: Vec<&str> = [
        ("the workloads' findings", platform),
        ("the workloads' observation plan", platform),
        ("the acknowledgements no finding answered", true),
    ]
    .into_iter()
    .filter_map(|(check, not_made)| not_made.then_some(check))
    .collect();
    summary.row(["Not made", &checks.join(", ")]);
    summary.row([
        "Why",
        "a check waited for a command's value, not run here, and `atomos build` makes none \
         of them",
    ]);
    summary.row([
        "Made",
        "by `atomos validate`, once each value they wait for is written as a literal or read \
         from a file",
    ]);
    summary
}

/// Each of `held`, the errors machines were held by, said as an error.
fn said(held: &[anyhow::Error], output: &Output) {
    for error in held {
        crate::reading::failed(output, error);
    }
}

/// A machine's configuration read as a build reads it, and the plan a build
/// of it would take: what `validate` says, and what `diff` compares.
pub(crate) struct ReadAndPlanned {
    /// The configuration's file, as the command names it.
    pub(crate) display: String,
    /// The configuration, bound as the build binds it, with its claims.
    pub(crate) read: reading::Read,
    /// Its protection matrix, read off its claims as bound.
    pub(crate) protection: atomos_config::protection::matrix::Matrix,
    /// The steps a build would take.
    pub(crate) plan: atomos_engine::plan::Plan,
    /// The modules the plan's steps are of, each with why it is there.
    pub(crate) modules: atomos_modulekit::instances::Instances,
}

/// The machine at `place` read, bound by what `keys` hold and by the
/// settings at `settings` where they are named, as the build binds it
/// ([`crate::claiming::bound`]), and planned on `route` -- six steps, put on
/// the route before the first runs -- as a build reads, binds and plans it,
/// and nothing built: its own keys, for `validate`; the project's, for both
/// sides of `atomos diff`, whose baseline is a checkout, which has none.
/// The firewall's proof is the one `proofs`, the command's, kept of the
/// same ruleset and all it is proved with, where it kept one.
/// Where `providing`, its reading says too what a build on this computer
/// would lack ([`Reading::providing`]): `validate`'s.
///
/// # Errors
///
/// What reading, binding, gathering or planning it refuses.
pub(crate) fn read_and_planned(
    place: &Place,
    (keys, settings): (&reading::Keys, Option<&std::path::Path>),
    (route, providing): (&atomos_output::Route, bool),
    proofs: &Kept,
) -> Result<ReadAndPlanned, Error> {
    let reading = if providing {
        Reading::providing(route)
    } else {
        Reading::on(route)
    };
    let gathering = route.add("Gather the files and values the build reads");
    let deriving = route.add("Derive build plan");
    route.plan();

    let (display, mut read) = reading::checked(place, route, &reading)?;
    // What is refused past the reading at a value not run waits for the
    // build as what the reading refuses there does (R139-7).
    let waited = |error: Error| place.waited(error);
    // Bound as the build binds it, by the one function -- the root it
    // trusts, the host certificate kept for it, what the configuration
    // binds itself, and the settings where they are named -- making
    // nothing, so that its claims, its protection matrix and its plan are
    // the build's, and what the build would refuse of the files is refused
    // here: a stateless image's network bound nowhere among it. What a
    // machine that is installed leaves is the installer's.
    let binding = crate::claiming::Binding {
        keys: vec![keys.shared.clone()],
        machine_keys: keys.machine.clone(),
        settings,
    };
    let (protection, ()) =
        crate::claiming::bound(&display, &mut read, &binding, |_| Ok(())).map_err(waited)?;
    let config = &read.config;

    // Everything that can still fail comes before the summary: a source the
    // build cannot read is found by reading it, the way the build will, and a
    // "valid" above that error would be the one line a script looks for.
    let registry = atomos_modules::registry().context("building the module registry")?;
    // A command whose service the image does not run is refused as the
    // build refuses it, at the line that brought it (decision 0409 point 7).
    let runs: Vec<&'static atomos_programs::Program> = registry
        .runs(config)
        .into_iter()
        .map(|run| run.program)
        .collect();
    atomos_config::commands::held(config, &display, &runs)?;
    let sources = crate::program::sources_beside(place.file());
    // Against no material: validating makes no key, because a command that
    // reads a configuration should not leave a private key on the disk. A
    // generated key is therefore absent from this plan and present in the
    // build's, which is why the modules are told which of the two they are
    // planning for (`Generated::unknown`).
    let nothing_generated = atomos_modulekit::material::Generated::unknown();
    // Every module asked once for the configuration as bound, with its
    // claims as bound: what the steps read, the plan and the machine's
    // modules are read of its answers. A module that refuses the
    // configuration is said as the build would say it, reading what it
    // reads.
    let (asked, aux) = route
        .run(gathering, || {
            atomos_engine::plan::Answers::of(
                &Asking::new(config, proofs),
                &registry,
                &nothing_generated,
            )
            .and_then(|asked| {
                asked
                    .gather(&registry, &sources, None)
                    .map(|aux| (asked, aux))
            })
            .with_context(|| format!("{display}: reading what the build would read"))
        })
        .map_err(waited)?;
    let plan = route
        .run(deriving, || {
            asked
                .derive(&registry, &aux)
                .with_context(|| format!("{display}: working out what a build would do"))
        })
        .map_err(waited)?;
    let modules = asked
        .modules(&registry)
        .with_context(|| format!("{display}: working out the machine's modules"))?;
    Ok(ReadAndPlanned {
        display,
        read,
        protection,
        plan,
        modules,
    })
}

/// What [`validate`] found of one machine that is said of the project.
pub(crate) struct Validated {
    /// The machine's name and what the internet reaches of it (Q-336), for
    /// the project's list: its `exposure` decision, where it has an internet.
    pub(crate) exposure: Option<(String, String)>,
    /// The project's acknowledgements a finding of the machine answered.
    pub(crate) answered: std::collections::BTreeSet<atomos_config::warnings::Answered>,
}

/// Check a configuration, and say what it is and what a build of it would
/// do -- bound as the build binds it, by the settings file given for the
/// machine where there is one ([`crate::claiming::bound`]), its firewall's
/// proof the one `proofs`, the command's, kept where it kept one.
///
/// Answers what of it is said of the project ([`Validated`]).
pub(crate) fn validate(
    machine: crate::assignment::Assigned<'_>,
    (show_expectations, show_plan): (bool, bool),
    (output, second, findings, proofs): (
        &Output,
        Option<&Place>,
        &crate::findings::Findings,
        &Kept,
    ),
) -> Result<Validated, Error> {
    let place = machine.place();
    let route = output.route(format!("Validate {}", place.file().display()));
    let ReadAndPlanned {
        display,
        read,
        protection,
        plan,
        modules,
    } = read_and_planned(
        place,
        (&place.bound_by(), machine.settings()),
        (&route, true),
        proofs,
    )?;
    // The keys a value not run feeds, where the plan is shown: those of
    // the plan read again with the other stand-in that differ.
    let at_the_build = match second {
        Some(second) if show_plan && (read.waiting() || place.waiting()) => {
            let route = output.route(format!(
                "Plan {} again, each command's value standing in otherwise",
                place.file().display()
            ));
            let again = reading::unkept(|| {
                read_and_planned(
                    second,
                    (&second.bound_by(), machine.settings()),
                    (&route, false),
                    proofs,
                )
            })?;
            keyed_at_the_build(&keys_of(&plan), &keys_of(&again.plan))
        }
        _ => Vec::new(),
    };
    let config = &read.config;

    let claims = config.claims();
    let mut summary = Summary::new("Configuration valid");
    summary.row(["File", display.as_str()]);
    summary.row(["Name", &config.name.value.to_string()]);
    if let Some(description) = &config.description {
        summary.row(["Description", description.value.as_str()]);
    }
    summary.row(["Packages", &config.packages.len().to_string()]);
    summary.row(["Users", &config.users.len().to_string()]);
    summary.row(["Expectations", &claims.len().to_string()]);
    // Always, rather than only on request: a configuration that plans no
    // steps builds nothing, and that is worth seeing without asking for it.
    summary.row(["Build steps", &plan.len().to_string()]);
    read.told(&protection, &mut summary);
    risk(&mut summary, config);
    // What the machine's modules need on it comes with them (Q-464), and
    // is said with why, never silently: a module nothing in the file asked
    // for is one somebody reads about here first.
    pulled(&mut summary, &modules);
    // The commands the image carries are said with why, as what the
    // modules pull in is (decision 0409 point 7).
    commands(&mut summary, &atomos_config::commands::carried(config));
    lacking_said(&mut summary, &read.lacking);

    if show_plan {
        summary.section("Build plan");
        let mut table =
            summary.table(["Step", "Module", "Cache key", "Time limit", "What it does"]);
        for (index, planned) in plan.steps.iter().enumerate() {
            // The key is what the cache stores the result under, shortened to
            // its beginning: the whole thing is sixty-four characters and
            // nobody reads past the first few, while the full one is in the
            // record -- where the beginning is what finds it.
            let key = planned.key.to_string();
            table.row([
                format!("{}.", index + 1),
                planned.module.to_string(),
                if at_the_build.get(index).copied().unwrap_or_default() {
                    KEYED_AT_THE_BUILD.to_owned()
                } else {
                    key.get(..12).unwrap_or(&key).to_owned()
                },
                planned.step.limit.to_string(),
                planned.step.summary.clone(),
            ]);
        }
    }

    // Always, as the count of steps is: a limit of an hour or more is
    // justified where it is set, and read here (decision 0051).
    let long = long_limits(plan.steps.iter().map(|planned| {
        (
            planned.module.word(),
            planned.step.summary.as_str(),
            planned.step.limit,
        )
    }));
    long_said(&mut summary, long);

    if show_expectations {
        listed(&mut summary, claims);
    }
    output.summary(&summary);

    read.noted(output);
    let warnings = read.warnings();
    let answered = atomos_config::warnings::answered_by_the_project(
        config,
        warnings.iter().map(|said| &said.warning),
    );
    let files = crate::findings::Files::of(place, config);
    told(config, &warnings, (output, (findings, &files)));
    told_past_release_days(place, (output, (findings, &files)));
    Ok(Validated {
        exposure: atomos_config::decisions::derive(config)
            .into_iter()
            .find(|decision| decision.about == "exposure")
            .map(|decision| (config.name.value.to_string(), decision.decided)),
        answered,
    })
}

/// The keys of `plan`'s steps, in its order.
fn keys_of(plan: &atomos_engine::plan::Plan) -> Vec<String> {
    plan.steps
        .iter()
        .map(|planned| planned.key.to_string())
        .collect()
}

/// What the plan's table says in place of a key a value not run feeds.
const KEYED_AT_THE_BUILD: &str = "at the build";

/// Of the steps of a plan, by their keys `plan`, each whose key a value
/// not run feeds: whose key differs from its step's in `again`, the keys
/// of the plan of the same machine read with the other stand-in -- every
/// step, where the two plans are not of as many steps.
fn keyed_at_the_build(plan: &[String], again: &[String]) -> Vec<bool> {
    if plan.len() != again.len() {
        return vec![true; plan.len()];
    }
    plan.iter()
        .zip(again)
        .map(|(key, other)| key != other)
        .collect()
}

/// Says the warning of the lock list beside the project `place` names,
/// where its inputs are older than a release's days: what a machine built
/// from them says it runs from its first start (`atomos_update::held_back`).
fn told_past_release_days(
    place: &Place,
    (output, (findings, files)): (
        &Output,
        (&crate::findings::Findings, &crate::findings::Files),
    ),
) {
    if let Place::Machine { project, .. } = place
        && let Ok(Some(lock)) = crate::lock::read_from(
            &crate::lock::kept_beside(project.file()),
            crate::lock::Whose::Project,
        )
        && let Some(warning) =
            locked_past_release_days(&lock, atomos_vault::administrator::Day::today())
    {
        output.finding(warning.entry, &warning.text);
        findings.told(files, &warning);
    }
}

/// The warning of a lock list `lock` whose inputs' moment -- the version a
/// build from it is given -- is past the days a release is signed for on
/// `today` ([`atomos_update::held_back::past_release_days`]): none where it
/// is not, or names no moment.
fn locked_past_release_days(
    lock: &atomos_engine::lock::Lock,
    today: atomos_vault::administrator::Day,
) -> Option<atomos_config::warnings::Warning> {
    let seconds = i64::try_from(atomos_engine::upstream::moment_of(lock.releases())?).ok()?;
    let moment = atomos_vault::administrator::Day::at(seconds);
    let last = atomos_update::held_back::past_release_days(moment, today)?;
    Some(atomos_config::warnings::Warning::new(
        &atomos_config::warnings::INPUTS_PAST_RELEASE_DAYS,
        format!(
            "the project's lock list's inputs are of {moment}, and a release built from them is \
             taken until {last}, before today, {today}: a machine built from them says from its \
             first start that it runs an expired release -- lock newer inputs (`atomos lock \
             update`)"
        ),
    ))
}

/// What `config` raised, `warnings`, each finding of the project's lines
/// once in a run ([`crate::findings::Findings::said_once`]); and its
/// advisories -- each kept in `findings`, raised in the files given.
fn told(
    config: &atomos_config::schema::Config,
    warnings: &[atomos_config::warnings::Said],
    (output, (findings, files)): (
        &Output,
        (&crate::findings::Findings, &crate::findings::Files),
    ),
) {
    let unsaid: Vec<atomos_config::warnings::Said> = warnings
        .iter()
        .filter(|said| findings.said_once(files, said))
        .cloned()
        .collect();
    crate::reading::warned(output, &unsaid);
    // Never an error, and never silent: whether a resolver answers depends on
    // the network the target will be on, and the build host is somewhere
    // else. The same question is asked again on the machine itself, where the
    // answer means something. Information of the catalogue, by its
    // identifier (decision 0154).
    for advisory in advisories::gather(config) {
        let where_it_is = advisory
            .at
            .as_ref()
            .map_or_else(String::new, |(field, location)| {
                format!("\nfrom {field}:{}", location.line)
            });
        output.finding(advisory.entry, &format!("{}{where_it_is}", advisory.text));
        findings.told(files, &advisory);
    }
}

/// The modules the machine's modules need on it and its file does not ask
/// for, each with the chain of needs that pulled it in (Q-464).
fn pulled(summary: &mut Summary, modules: &atomos_modulekit::instances::Instances) {
    let mut pulled = modules.pulled().peekable();
    if pulled.peek().is_some() {
        summary.section("Pulled in");
    }
    for (module, chain) in pulled {
        summary.row([
            module.to_string(),
            atomos_modulekit::instances::Presence::said(chain),
        ]);
    }
}

/// The commands the image carries, each as a person types it -- `atomos
/// <noun>`, and each name of its own -- with why: the apps that recommend
/// it (decision 0409 point 7). Nothing where it carries none.
fn commands(summary: &mut Summary, carried: &[atomos_config::commands::Carried]) {
    if !carried.is_empty() {
        summary.section("Commands");
    }
    for atomos_config::commands::Carried { command, why } in carried {
        let typed: Vec<String> = command
            .command
            .iter()
            .flat_map(|command| {
                command
                    .noun
                    .map(|(noun, _)| format!("atomos {noun}"))
                    .into_iter()
                    .chain(command.names.iter().map(|name| (*name).to_owned()))
            })
            .collect();
        let why: Vec<String> = why.iter().map(ToString::to_string).collect();
        summary.row([typed.join(", "), why.join(", ")]);
    }
}

/// What a build of the machine on this computer would lack of what this
/// computer provides ([`crate::build::provided`]), in a section of its own
/// where it lacks anything: each input, with what is not there and what
/// provides it. A statement of what a build here still needs, never a
/// refusal: the configuration is valid whichever computer holds its keys.
fn lacking_said(summary: &mut Summary, lacking: &[crate::build::provided::Lacking]) {
    if lacking.is_empty() {
        return;
    }
    summary.section("A build on this computer lacks");
    for lacking in lacking {
        summary.row([lacking.input.word(), lacking.said.as_str()]);
    }
}

/// Each claim the image carries, with its level and the place it is derived
/// from, line and column -- or the default, where the file writes none.
fn listed(summary: &mut Summary, claims: &[expectations::Expectation]) {
    summary.section("Expectations");
    let mut table = summary.table(["Claim", "Level", "Derived from"]);
    for claim in claims {
        let origin = match claim.origin.place() {
            Some(_) => claim.origin.to_string(),
            None => format!("{} (default)", claim.origin.field()),
        };
        table.row([claim.id.clone(), format!("{:?}", claim.level), origin]);
    }
}

/// What the machine risks (M5.16): its level, and why. What it requires is
/// said as findings (decision 0154).
fn risk(summary: &mut Summary, config: &atomos_config::schema::Config) {
    let assessment = atomos_config::risk::assess(config);
    summary.section("Risk");
    summary.row(["level", assessment.level.word()]);
    for factor in &assessment.factors {
        summary.row([factor.about, factor.why.as_str()]);
    }
}

/// What the project's workloads and entries derive (roadmap M5.87): each
/// line with what it is about, which aspect, what follows, and the line of
/// the project file it follows from (decision 0100).
pub(crate) fn workloads(said: &[atomos_config::workload::shown::Said]) -> Summary {
    let mut summary = Summary::new("Workloads and the entries that keep their data");
    let mut table = summary.table(["Subject", "Aspect", "What follows"]);
    for line in said {
        table.row([
            line.subject.clone(),
            line.aspect.clone(),
            line.from.map_or_else(
                || line.said.clone(),
                |from| format!("{} (line {})", line.said, from.line),
            ),
        ]);
    }
    summary
}

/// The project's workloads with the entries that keep their data, then
/// every workload's observation plan: each said only when there is one.
fn platform_said(platform: &crate::reading::Platform, output: &Output) {
    if !platform.shown.said.is_empty() {
        output.summary(&workloads(&platform.shown.said));
    }
    if let Some(observation) = &platform.observation
        && !observation.is_empty()
    {
        output.summary(&observed(observation));
    }
}

/// Every workload's observation plan (roadmap M5.167): each part with what
/// it is about, which part, what is derived and the file and line it
/// follows from (decision 0100).
pub(crate) fn observed(said: &[atomos_config::observation::Said]) -> Summary {
    let mut summary = Summary::new("Observation of the workloads");
    let mut table = summary.table(["Subject", "Part", "What is derived"]);
    for line in said {
        table.row([
            line.subject.clone(),
            line.aspect.clone(),
            format!("{} ({}, line {})", line.said, line.from.0, line.from.1.line),
        ]);
    }
    summary
}

/// What the internet reaches across a project's machines (Q-336): one list,
/// so that a public service is never found only by reading every machine.
pub(crate) fn across(public: &[(String, String)]) -> Summary {
    let mut summary = Summary::new("What the internet reaches, across the project");
    if public.is_empty() {
        summary.row([
            "Nothing",
            "no machine has a network the internet reaches into",
        ]);
    }
    for (machine, reached) in public {
        summary.row([machine.as_str(), reached.as_str()]);
    }
    summary
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::limit::Limit;
    use atomos_output::Summary;

    use super::{
        MACHINE, Waited, across, commands, ended, keyed_at_the_build, locked_past_release_days,
        long_limits, long_said,
    };

    /// Verifies: REQ-CONFIG-724. Technique: partition over two plans of a
    /// machine read with the one stand-in and with the other -- keys alike
    /// and not, and plans of as many steps and not. Oracle: R139-7's form
    /// of a plan -- a step whose key differs between the two is fed by a
    /// value not run and keyed at the build; where the steps themselves
    /// differ, every one is.
    #[test]
    fn a_step_whose_key_a_value_not_run_feeds_is_keyed_at_the_build() {
        let keys =
            |keys: &[&str]| -> Vec<String> { keys.iter().map(|key| (*key).to_owned()).collect() };
        assert_eq!(
            keyed_at_the_build(&keys(&["a", "b", "c"]), &keys(&["a", "x", "y"])),
            [false, true, true]
        );
        assert_eq!(
            keyed_at_the_build(&keys(&["a", "b"]), &keys(&["a", "b", "c"])),
            [true, true]
        );
        assert_eq!(keyed_at_the_build(&keys(&["a"]), &keys(&["a"])), [false]);
    }

    /// Verifies: REQ-CONFIG-724. Technique: partition over an acknowledged
    /// entry's subject kind -- a machine, a network, none -- and what its
    /// subject names: a machine that waited, one that did not, nothing of
    /// the project. Oracle: the coordinator's ruling 1 of 2026-12-31 on the
    /// review's decision 7 and the interdiff review's finding 1 -- held to
    /// its machine's checks only where the entry's subject is a machine;
    /// a network named like a machine that did not wait is not held while
    /// any check waited.
    #[test]
    fn an_acknowledgement_is_held_to_its_machine_only_where_its_entry_s_subject_is_one() {
        let named = |names: &[&str]| -> std::collections::BTreeSet<String> {
            names.iter().map(|name| (*name).to_owned()).collect()
        };
        let waited = Waited {
            every: named(&["gw", "files"]),
            machines: named(&["gw"]),
            project: false,
        };
        assert!(waited.answers(Some(MACHINE), Some("gw")));
        assert!(!waited.answers(Some(MACHINE), Some("files")));
        assert!(waited.answers(Some(MACHINE), Some("lan")));
        assert!(waited.answers(Some("network"), Some("files")));
        assert!(waited.answers(Some("network"), Some("gw")));
        assert!(waited.answers(None, None));
        let none = Waited {
            every: named(&["gw", "files"]),
            machines: named(&[]),
            project: false,
        };
        assert!(!none.answers(Some("network"), Some("files")));
        assert!(!none.answers(Some(MACHINE), Some("lan")));
    }

    /// A command of the test's, reached as `atomos open` and typed as
    /// `xdg-open`.
    const OPEN: atomos_programs::Program = atomos_programs::Program {
        name: "atomos-open",
        package: "atomos-open",
        role: atomos_programs::Role::Command,
        path: "/usr/libexec/atomos/commands/atomos-open",
        identifier: None,
        data: &[],
        desktop: false,
        set: None,
        needs: &[],
        recommends: &[],
        command: Some(atomos_programs::Command {
            noun: Some(("open", atomos_programs::Area::Files)),
            summary: "Open a file with its application",
            names: &["xdg-open"],
        }),
        packages: &[],
        opens: &[],
        reach: atomos_programs::Reach::Carried,
        preview: None,
        plane: false,
        profile: "release",
        undumpable: false,
        opens_beneath: false,
        session: None,
        acts: &[],
        changes: &[],
    };

    /// Requirement: `validate` says each command the image carries, as a
    /// person types it, with the apps that bring it, in a section of its
    /// own; none, no section (decision 0409 point 7: what each image
    /// carries and why). Technique: equivalence classes -- none, one
    /// recommended by two apps. Oracle: the summary as written by hand.
    #[test]
    fn the_commands_an_image_carries_are_said_with_the_apps_that_bring_them() {
        let mut none = Summary::new("Configuration valid");
        commands(&mut none, &[]);
        assert_eq!(none, Summary::new("Configuration valid"));
        let mut said = Summary::new("Configuration valid");
        commands(
            &mut said,
            &[atomos_config::commands::Carried {
                command: &OPEN,
                why: vec![
                    atomos_config::commands::Why::RecommendedBy(&atomos_programs::FILES),
                    atomos_config::commands::Why::RecommendedBy(&atomos_programs::TEXT_EDITOR),
                ],
            }],
        );
        let mut expected = Summary::new("Configuration valid");
        expected.section("Commands");
        expected.row([
            "atomos open, xdg-open",
            "recommended by files, recommended by text_editor",
        ]);
        assert_eq!(said, expected);
    }

    #[test]
    fn a_lock_list_older_than_a_release_s_days_is_warned_of() {
        // The coordinator's ruling of 2026-12-30 20:45 (pinheld 1 (b)):
        // validate warns where the lock's inputs are past the thirty days a
        // release is signed for -- on its last day not yet. Oracle:
        // `atomos_update::held_back::past_release_days`.
        let release = atomos_engine::upstream::ReleaseFile {
            path: "debian/dists/trixie/InRelease".to_owned(),
            // 2026-12-01, 08:00.
            date: 1_796_112_000,
            indexes: Vec::new(),
            snapshot: None,
        };
        let lock = atomos_engine::lock::Lock::of(vec![release], Vec::new());
        let day = |text: &str| {
            text.parse::<atomos_vault::administrator::Day>()
                .expect("a day")
        };
        assert!(locked_past_release_days(&lock, day("2026-12-31")).is_none());
        let warning = locked_past_release_days(&lock, day("2027-01-01")).expect("warned");
        assert_eq!(
            warning.entry.id,
            atomos_config::warnings::INPUTS_PAST_RELEASE_DAYS.id
        );
        assert!(
            warning
                .text
                .starts_with("the project's lock list's inputs are of 2026-12-01, and a release"),
            "{}",
            warning.text
        );
        // No moment of the release's own suite: nothing to judge.
        let none = atomos_engine::lock::Lock::of(Vec::new(), Vec::new());
        assert!(locked_past_release_days(&none, day("2027-01-01")).is_none());
    }

    #[test]
    fn only_a_long_limit_is_listed_with_its_reason() {
        let steps = [
            ("kernel", "Install Linux kernel", Limit::minutes(2)),
            (
                "toolchain",
                "Build the toolchain",
                Limit::long(2 * 3600, "a toolchain built from source"),
            ),
        ];
        let listed = long_limits(steps.into_iter());
        assert_eq!(
            listed,
            vec![[
                "2. Build the toolchain".to_owned(),
                "toolchain".to_owned(),
                "2 h 0 min".to_owned(),
                "a toolchain built from source".to_owned(),
            ]]
        );
        assert_eq!(
            long_limits(steps[..1].iter().copied()),
            Vec::<[String; 4]>::new()
        );
        // Said in a table of their own, its columns named; none, no section.
        let mut said = Summary::new("Configuration valid");
        long_said(&mut said, listed.clone());
        let mut expected = Summary::new("Configuration valid");
        expected.section("Long limits");
        expected
            .table(["Step", "Module", "Time limit", "Why"])
            .row(listed[0].clone());
        assert_eq!(said, expected);
        let mut none = Summary::new("Configuration valid");
        long_said(&mut none, Vec::new());
        assert_eq!(none, Summary::new("Configuration valid"));
    }

    #[test]
    fn what_the_internet_reaches_is_listed_machine_by_machine_or_said_to_be_nothing() {
        let mut nothing = Summary::new("What the internet reaches, across the project");
        nothing.row([
            "Nothing",
            "no machine has a network the internet reaches into",
        ]);
        assert_eq!(across(&[]), nothing);

        let public = [
            (
                "gw".to_owned(),
                "WireGuard into lan on udp/51820, and nothing else".to_owned(),
            ),
            (
                "web".to_owned(),
                "web on tcp/443, and nothing else".to_owned(),
            ),
        ];
        let mut listed = Summary::new("What the internet reaches, across the project");
        listed.row(["gw", "WireGuard into lan on udp/51820, and nothing else"]);
        listed.row(["web", "web on tcp/443, and nothing else"]);
        assert_eq!(across(&public), listed);
    }

    /// What a command asks the modules of a machine: once for each
    /// configuration of it it plans (REQ-BUILD-770).
    mod asked {
        use std::collections::BTreeMap;
        use std::path::{Path, PathBuf};

        use atomos_modulekit::instances::Presence;
        use atomos_modulekit::material::Generated;
        use atomos_modulekit::module::Asking;
        use atomos_modulekit::proofs::Kept;

        use crate::claiming::{Binding, bound};
        use crate::reading::{Reading, checked, located};

        /// Every example project, as the examples' directory lists them,
        /// and the schema's reference: an example added later is examined
        /// with the others.
        fn examined() -> Vec<String> {
            let mut found: Vec<String> = std::fs::read_dir("../../examples")
                .expect("the examples")
                .map(|entry| entry.expect("an entry").path())
                .filter(|path| path.join(atomos_config::project::FILE).is_file())
                .map(|path| path.to_string_lossy().into_owned())
                .collect();
            found.sort();
            assert!(found.len() >= 6, "the examples are there: {found:?}");
            found.push("../../docs/schema/reference".to_owned());
            found
        }

        /// A project's CA root as the build writes it beside the project:
        /// one certificate, which binding reads for when it ends (Q-485)
        /// and no planning reads further.
        fn root() -> String {
            atomos_pki::authority::Root::made(
                "office",
                "office.example.com",
                std::time::SystemTime::now(),
            )
            .and_then(|root| root.certificate())
            .expect("a root")
        }

        /// The project of `named` written into `directory`: an example's
        /// files copied, or the synthetic project's written.
        fn laid(named: &str, written: Option<&BTreeMap<String, String>>, directory: &Path) {
            match written {
                None => atomos_testkit::tree::copied(Path::new(named), directory),
                Some(files) => {
                    for (path, text) in files {
                        let path = directory.join(path);
                        std::fs::create_dir_all(path.parent().expect("a directory"))
                            .expect("its directory");
                        std::fs::write(path, text).expect("a file written");
                    }
                }
            }
        }

        /// Every project [`examined`], and the synthetic heavy user project.
        fn projects() -> Vec<(String, Option<BTreeMap<String, String>>)> {
            examined()
                .into_iter()
                .map(|example| (example, None))
                .chain([(
                    "the synthetic project".to_owned(),
                    Some(atomos_synthetic::project(1)),
                )])
                .collect()
        }

        /// The project's CA root, `root`, and the SSH host authority, written
        /// beside the project whose first machine is `place`, where asked.
        fn keyed(place: &crate::reading::Place, (rooted, authorised): (bool, bool), root: &str) {
            let keys = place.shared_keys();
            std::fs::create_dir_all(&keys).expect("the project's keys");
            if rooted {
                std::fs::write(keys.join(crate::derived::CA_ROOT_FILE), root).expect("its root");
            }
            if authorised {
                let authority = atomos_vault::ssh::HostAuthority::made()
                    .and_then(|authority| authority.public())
                    .expect("an authority's public half");
                std::fs::write(
                    keys.join(crate::derived::SSH_HOST_AUTHORITY_FILE),
                    format!("{authority}\n"),
                )
                .expect("its authority");
            }
        }

        /// Verifies: REQ-BUILD-770, REQ-BUILD-774. Technique: scenario,
        /// partition -- `atomos validate` of a project of two machines, its
        /// own log heard, each machine's derivations counted by its values
        /// and the proofs by the command's store:
        /// as written, with a copy that replaces a file atomos writes, and
        /// with a test that places a file, and with the instance's root and
        /// the SSH host authority bound. Oracle: specification --
        /// REQ-BUILD-770, and Q-464's judgement, which is of each machine as
        /// its project assembles it, where every plan is of it as bound;
        /// REQ-BUILD-774 and the coordinator's ruling D-20261230-0330.
        ///
        /// `atomos validate` of a project asks every module for its steps
        /// twice a machine and no more: once for the machine as its project
        /// assembles it, for what the machines need of each other, and once
        /// for it as bound, whose steps are gathered, planned and its
        /// modules said of the one answer. It derives each machine's claims
        /// twice, once for each value -- as read, for the firewall's proof
        /// of what the machines need and the findings of the file; as
        /// bound, for its summary, its plan's proof, its findings and its
        /// matrix -- and proves each firewall's ruleset once, the machine as
        /// bound writing the ruleset it writes as read and asking it what it
        /// asks as read, its root and authority bound or not. A machine
        /// whose copy replaces a file atomos writes, or whose test places a
        /// file, has the claims of a third value derived besides, by the
        /// check of what describes that file, which reads the machine
        /// before its project introduces it to the others: a value of its
        /// own, never the machine's (the coordinator's ruling of
        /// 2026-12-30 14:45). The counts are the values' and the store's,
        /// whichever thread of the command derives or proves.
        #[test]
        fn validate_asks_every_module_once_for_each_configuration_of_a_machine() {
            let replacing = "files:\n  - from: ./sources.list\n    to: /etc/apt/sources.list\n    \
                             replaces_atomos: true\n";
            let placing = "tests:\n  - name: imported\n    command: [/usr/bin/cmp, \
                           /srv/import/readings.csv, /srv/import/readings.csv]\n    files:\n      \
                           - from: ./readings.csv\n        to: /srv/import/readings.csv\n";
            let root = root();
            for (case, added, keys) in [
                ("as written", "", false),
                ("its root and SSH host authority bound", "", true),
                ("a copy replacing a file atomos writes", replacing, false),
                ("a test placing a file", placing, false),
            ] {
                let directory = tempfile::Builder::new()
                    .prefix("atomos-asked-")
                    .tempdir()
                    .expect("a directory of the test's own");
                atomos_testkit::tree::copied(Path::new("../../examples/office"), directory.path());
                let file = directory.path().join("files.atomos.yaml");
                let written = std::fs::read_to_string(&file).expect("the machine's file");
                std::fs::write(&file, format!("{written}{added}")).expect("its addition");
                for source in ["sources.list", "readings.csv"] {
                    std::fs::write(directory.path().join(source), "").expect("a source");
                }
                let read = || {
                    located(Some(directory.path())).unwrap_or_else(|error| {
                        panic!("{case}: {}", atomos_error::said(error.as_ref()))
                    })
                };
                keyed(
                    read().places.first().expect("a machine"),
                    (keys, keys),
                    &root,
                );
                let command = read();
                let project = command.project.clone().expect("a project");
                let heard = atomos_testkit::heard::listen();
                let proofs = Kept::new();
                super::super::every_located(
                    (Some(directory.path()), command),
                    (false, true),
                    &[],
                    (
                        &atomos_output::Output::kept(false).0,
                        &crate::findings::Findings::default(),
                        &proofs,
                    ),
                )
                .unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(error.as_ref())));
                // A debug line of no catalogue's message, the machine its
                // field (decision 0352).
                let asked = |machine: &str| {
                    let named = (
                        atomos_engine::plan::MACHINE.word().to_owned(),
                        machine.to_owned(),
                    );
                    heard
                        .debug(atomos_engine::plan::MODULES_ASKED)
                        .iter()
                        .filter(|fields| fields.contains(&named))
                        .count()
                };
                assert_eq!([asked("gw01"), asked("files")], [2, 2], "{case}");
                let derived: Vec<(&str, u64)> = project
                    .machines()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
                    .iter()
                    .map(|machine| (machine.name.as_str(), machine.config.derivations()))
                    .collect();
                assert_eq!(
                    derived,
                    [("gw01", 2), ("files", 2)],
                    "{case}: each machine's claims derived as read and as bound"
                );
                assert_eq!(
                    proofs.made(),
                    2,
                    "{case}: each of two machines' rulesets proved once"
                );
            }
        }

        /// That what every reader of `claimed` read of its claims -- the
        /// firewall's proof among them -- is what a derivation of the value
        /// it has now says, and its findings what a value of its own,
        /// derived afresh, raises: a change that kept the claims of the
        /// value before (an `&mut` past [`std::ops::DerefMut`]) shows here.
        fn derived_afresh(case: &str, claimed: &atomos_config::expectations::Claimed) {
            let afresh = atomos_config::expectations::Claimed::new(
                atomos_config::schema::Config::clone(claimed),
            );
            assert_eq!(
                claimed.claims(),
                atomos_config::expectations::derive(claimed).as_slice(),
                "{case}: its claims"
            );
            assert_eq!(
                format!("{:?}", atomos_config::coverage::findings(claimed)),
                format!("{:?}", atomos_config::coverage::findings(&afresh)),
                "{case}: its coverage"
            );
            assert_eq!(
                format!(
                    "{:?}",
                    atomos_config::warnings::of_the_configuration(claimed)
                ),
                format!(
                    "{:?}",
                    atomos_config::warnings::of_the_configuration(&afresh)
                ),
                "{case}: its findings"
            );
        }

        /// The durations a display without a terminal says beside each
        /// step it ends, as a person reads them ([`atomos_output::duration`]:
        /// tenths of a second, then `s`), each said as `_`: what two runs of
        /// one command differ in by the clock alone. A figure with a tenth
        /// and no `s` after it is no duration, and stays.
        fn timeless(said: &str) -> String {
            let words: Vec<&str> = said.split(' ').collect();
            let tenths = |word: &str| {
                word.split_once('.').is_some_and(|(whole, tenth)| {
                    !whole.is_empty()
                        && whole.bytes().all(|byte| byte.is_ascii_digit())
                        && tenth.len() == 1
                        && tenth.bytes().all(|byte| byte.is_ascii_digit())
                })
            };
            words
                .iter()
                .enumerate()
                .map(|(at, word)| {
                    // A word may end a line and begin the next.
                    let (line, last) = word
                        .rsplit_once('\n')
                        .map_or(("", *word), |(line, last)| (line, last));
                    let unit = words.get(at + 1).and_then(|next| next.split('\n').next());
                    match (tenths(last), unit, word.contains('\n')) {
                        (true, Some("s"), true) => format!("{line}\n_"),
                        (true, Some("s"), false) => "_".to_owned(),
                        _ => (*word).to_owned(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        }

        /// Verifies: REQ-BUILD-774. Technique: partition -- a duration
        /// within a line, one beginning a line, and figures with a tenth
        /// that are no duration. Oracle: specification -- what
        /// [`atomos_output::duration`] says, tenths of a second and `s`.
        #[test]
        fn only_a_step_s_duration_is_left_out_of_what_is_compared() {
            assert_eq!(timeless("ended 0.3 s"), "ended _ s");
            assert_eq!(timeless("ended\n12.4 s\nnext"), "ended\n_ s\nnext");
            assert_eq!(timeless("version 2.1 of 0.5 m"), "version 2.1 of 0.5 m");
        }

        /// What one run of the command says and answers of a project: what
        /// the machines need of each other, every module's answers to each
        /// machine as assembled, in order, and of each machine validated,
        /// the bytes it said and answered, and its verdict -- every proof
        /// of a firewall's ruleset made of `proofs()`, the store each
        /// asking is handed.
        fn said(
            located: &crate::reading::Located,
            proofs: &dyn Fn() -> std::rc::Rc<Kept>,
            settings: &[PathBuf],
        ) -> Vec<String> {
            let registry = atomos_modules::registry().expect("the registry");
            let nothing = Generated::unknown();
            let project = located.project.as_ref().expect("a project");
            let mut said: Vec<String> = project
                .machines()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
                .iter()
                .map(|machine| {
                    let proofs = proofs();
                    let asking = Asking::new(&machine.config, &proofs);
                    match atomos_engine::plan::Answers::of(&asking, &registry, &nothing) {
                        Ok(answers) => format!("{}: {answers:?}", machine.name),
                        Err(error) => format!("{}: {}", machine.name, atomos_error::said(&error)),
                    }
                })
                .collect();
            let assignment = match crate::assignment::assigned(&located.places, settings) {
                Ok(assignment) => assignment,
                Err(error) => {
                    said.push(atomos_error::said(error.as_ref()));
                    return said;
                }
            };
            let findings = crate::findings::Findings::default();
            for machine in assignment.each() {
                let (output, kept) = atomos_output::Output::kept(false);
                let proofs = proofs();
                let validated = super::super::validate(
                    machine,
                    (true, true),
                    (&output, None, &findings, &*proofs),
                );
                said.push(match validated {
                    Ok(validated) => format!(
                        "{:?} {:?}",
                        validated.exposure,
                        validated
                            .answered
                            .iter()
                            .map(|answered| format!("{answered:?}"))
                            .collect::<Vec<_>>()
                    ),
                    Err(error) => atomos_error::said(error.as_ref()),
                });
                said.push(timeless(&kept.status()));
                said.push(kept.answered());
            }
            said
        }

        /// Verifies: REQ-BUILD-774. Technique: exhaustive, differential --
        /// every example project the examples' directory lists, the
        /// schema's reference and the synthetic heavy user project, each
        /// without and with the instance's root and the SSH host authority
        /// beside it, and with it and each machine bound by settings of its
        /// own, every machine of each. Oracle: reference -- the same
        /// command's every asking handed a store of its own, empty: every
        /// proof made afresh.
        ///
        /// The proofs kept for the command (D-20261230-0330) change
        /// nothing a command says or answers: the modules' every answer to
        /// each machine as assembled -- the firewall's claims answered by
        /// its proof among them -- and, of each machine validated, its
        /// verdict, the bytes it said, its findings and its claims among
        /// them, and what it answered, byte for byte, whatever the clock.
        #[test]
        fn kept_proofs_say_what_proofs_made_afresh_say() {
            let root = root();
            for (project_named, written) in projects() {
                for (keys, bound) in [
                    ((false, false), false),
                    ((true, true), false),
                    ((true, true), true),
                ] {
                    let directory = tempfile::Builder::new()
                        .prefix("atomos-kept-")
                        .tempdir()
                        .expect("a directory of the test's own");
                    laid(&project_named, written.as_ref(), directory.path());
                    let case = format!(
                        "{project_named}, rooted and authorised {}, by settings {bound}",
                        keys.0
                    );
                    let read = || {
                        located(Some(directory.path())).unwrap_or_else(|error| {
                            panic!("{case}: {}", atomos_error::said(error.as_ref()))
                        })
                    };
                    let first = read();
                    keyed(
                        first.places.first().expect("a machine of the project"),
                        keys,
                        &root,
                    );
                    // Each machine named by settings of its own, where bound.
                    let settings: Vec<PathBuf> = first
                        .places
                        .iter()
                        .filter(|_| bound)
                        .filter_map(crate::reading::Place::name)
                        .map(|name| {
                            let file = directory.path().join(format!("{name}.settings.yaml"));
                            std::fs::write(&file, format!("hostname: {name}\n"))
                                .expect("its settings");
                            file
                        })
                        .collect();
                    // As the command keeps them: one store for every asking.
                    let command = std::rc::Rc::new(Kept::new());
                    let kept = said(&read(), &|| std::rc::Rc::clone(&command), &settings);
                    assert!(!command.is_empty(), "{case}: proofs kept");
                    // The oracle: a store of its own for every asking.
                    let afresh = said(&read(), &|| std::rc::Rc::new(Kept::new()), &settings);
                    assert_eq!(kept, afresh, "{case}");
                }
            }
        }

        /// Verifies: REQ-BUILD-802. Technique: partition -- the example
        /// project `office`, none of its keys there, read as `validate`
        /// reads it and as every other command does; a summary of what
        /// lacks, and of nothing. Oracle: specification -- REQ-BUILD-802:
        /// `validate`'s reading alone looks, finds what a build here lacks
        /// and reads on, and its summary says each input in a row of a
        /// section of its own.
        #[test]
        fn validate_alone_says_what_a_build_here_lacks_and_reads_on() {
            use atomos_output::Summary;

            use crate::build::provided::{Input, Lacking};

            let directory = tempfile::Builder::new()
                .prefix("atomos-lacking-")
                .tempdir()
                .expect("a directory of the test's own");
            atomos_testkit::tree::copied(Path::new("../../examples/office"), directory.path());
            let located = located(Some(directory.path()))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            let place = located.places.first().expect("a machine of the project");
            let route = atomos_output::Output::new(false).route("Validate");
            let (_, read) = checked(place, &route, &Reading::providing(&route))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            let inputs: Vec<Input> = read.lacking.iter().map(|lacking| lacking.input).collect();
            assert!(
                inputs.starts_with(&[Input::DbKey, Input::PcrPolicyKeys]),
                "{inputs:?}"
            );
            let (_, other) = checked(place, &route, &Reading::on(&route))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            assert_eq!(other.lacking, []);
            // Each said with the command that provides it.
            let name = place.name().expect("a machine of the project");
            assert!(
                read.lacking[0]
                    .said
                    .contains("`atomos key create secure-boot-db"),
                "{:?}",
                read.lacking
            );
            assert!(
                read.lacking[1]
                    .said
                    .contains(&format!("`atomos key create pcr-policy --machine {name}")),
                "{:?}",
                read.lacking
            );

            // A row each, the input's name first and what is said of it
            // after.
            let lacking = |input, said: &str| Lacking {
                input,
                said: said.to_owned(),
            };
            let mut said = Summary::new("Configuration valid");
            super::super::lacking_said(
                &mut said,
                &[
                    lacking(Input::DbKey, "no db key here"),
                    lacking(Input::PcrPolicyKeys, "no keys of the machine"),
                ],
            );
            let mut expected = Summary::new("Configuration valid");
            expected.section("A build on this computer lacks");
            expected.row(["Secure Boot db key", "no db key here"]);
            expected.row(["PCR policy keys", "no keys of the machine"]);
            assert_eq!(said, expected);
            let mut none = Summary::new("Configuration valid");
            super::super::lacking_said(&mut none, &[]);
            assert_eq!(none, Summary::new("Configuration valid"));
        }

        /// Verifies: REQ-BUILD-770, REQ-BUILD-774. Technique: exhaustive --
        /// every example project the examples' directory lists, the
        /// schema's reference and the synthetic heavy user project, each
        /// with the instance's root and the SSH host authority beside it or
        /// not, every machine of each. Oracle: specification -- what binding
        /// puts into a configuration (`claiming::bound`): the root the
        /// machine trusts, which the trust module's step alone carries; the
        /// authority and the certificate, which only the SSH module's steps
        /// carry; the sockets' profiles, which only the steps of the modules
        /// of the networks carry; and reference -- each value's claims and
        /// findings, as read and as bound, those of a derivation of it made
        /// afresh.
        ///
        /// A machine as its project assembles it, which what the machines
        /// need of each other is judged of, and as bound, which is planned,
        /// have the same modules: the trust module has work on every
        /// machine, root bound or not, as it writes atomos's own store
        /// everywhere (decision 0391, Q-568). Their steps differ -- the
        /// root, the authority, the sockets -- so the two are asked apart,
        /// each once, and neither's answer is taken for the other's.
        #[test]
        fn binding_adds_no_module_as_the_trust_module_plans_on_every_machine() {
            let registry = atomos_modules::registry().expect("the registry");
            let nothing = Generated::unknown();
            let modules = |config: &atomos_config::expectations::Claimed| {
                let proofs = Kept::new();
                let asking = Asking::new(config, &proofs);
                atomos_engine::plan::Answers::of(&asking, &registry, &nothing)
                    .and_then(|asked| asked.modules(&registry))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            };
            let root = root();
            for (project_named, written) in projects() {
                for (rooted, authorised) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    let directory = tempfile::Builder::new()
                        .prefix("atomos-bound-")
                        .tempdir()
                        .expect("a directory of the test's own");
                    laid(&project_named, written.as_ref(), directory.path());
                    let case = format!("{project_named}, rooted {rooted}, authorised {authorised}");
                    let located = located(Some(directory.path())).unwrap_or_else(|error| {
                        panic!("{case}: {}", atomos_error::said(error.as_ref()))
                    });
                    keyed(
                        located.places.first().expect("a machine of the project"),
                        (rooted, authorised),
                        &root,
                    );
                    let project = located.project.as_ref().expect("a project");
                    for place in &located.places {
                        let name = place.name().expect("a machine's name");
                        let assembled = &project
                            .machine(name)
                            .unwrap_or_else(|error| {
                                panic!("{case}: {}", atomos_error::said(error.as_ref()))
                            })
                            .machine
                            .config;
                        let route = atomos_output::Output::new(false).route("Bind");
                        let (display, mut read) = checked(place, &route, &Reading::on(&route))
                            .unwrap_or_else(|error| {
                                panic!("{case}: {}", atomos_error::said(error.as_ref()))
                            });
                        bound(&display, &mut read, &Binding::beside(place, None), |_| {
                            Ok(())
                        })
                        .unwrap_or_else(|error| {
                            panic!("{case}: {}", atomos_error::said(error.as_ref()))
                        });
                        let (of_assembled, of_bound) = (modules(assembled), modules(&read.config));
                        derived_afresh(&format!("{name} of {case}, as read"), assembled);
                        derived_afresh(&format!("{name} of {case}, as bound"), &read.config);
                        assert!(
                            of_assembled.contains(atomos_modules::trust::ID),
                            "{name} of {case}: the trust module writes atomos's own store on \
                             every machine, root bound or not"
                        );
                        let expected = registry.instances(|id| {
                            of_assembled
                                .iter()
                                .any(|(of, presence)| of == id && presence == &Presence::Selected)
                        });
                        assert_eq!(of_bound, expected, "{name} of {case}");
                    }
                }
            }
        }
    }

    /// Verifies: how `validate` ends (S-ACK-7): each machine held said,
    /// then the project held at its lines, the last of them what it fails
    /// with; where a refused file kept the project from being judged, it
    /// fails with that, the project held said before it. Technique:
    /// partition -- held or not, the project held or not, a file refused or
    /// not. Oracle: the order S-ACK-7 says the findings in.
    #[test]
    fn the_last_of_what_holds_a_validation_is_what_it_fails_with() {
        let (output, kept) = atomos_output::Output::kept(false);
        let error = |text: &str| anyhow::anyhow!("{text}");
        let failed = |held: Vec<anyhow::Error>, project: Option<&str>, unread: Option<&str>| {
            ended(
                held,
                project.map_or(Ok(()), |project| Err(error(project))),
                unread.map(error),
                &output,
            )
            .map_err(|error| atomos_error::said(error.as_ref()))
        };
        assert_eq!(
            failed(vec![error("gw held")], None, None),
            Err("gw held".to_owned())
        );
        assert_eq!(
            failed(
                vec![error("files held"), error("mail held")],
                Some("project held"),
                None
            ),
            Err("project held".to_owned())
        );
        assert_eq!(
            failed(
                Vec::new(),
                Some("the project held again"),
                Some("storage refused")
            ),
            Err("storage refused".to_owned())
        );
        assert_eq!(
            failed(Vec::new(), None, Some("viewer refused")),
            Err("viewer refused".to_owned())
        );
        assert_eq!(
            failed(Vec::new(), Some("project alone"), None),
            Err("project alone".to_owned())
        );
        assert_eq!(failed(Vec::new(), None, None), Ok(()));
        let status = kept.status();
        let order: Vec<Option<usize>> = ["files held", "mail held", "the project held again"]
            .iter()
            .map(|said| status.find(said))
            .collect();
        assert!(
            order.iter().all(Option::is_some) && order.is_sorted(),
            "{status}"
        );
    }
}
