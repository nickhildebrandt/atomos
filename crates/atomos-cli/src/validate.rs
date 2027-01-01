// SPDX-License-Identifier: Apache-2.0

//! `atomos validate`: whether a configuration would build, here and now,
//! without building anything.

use anyhow::{Context as _, Error};
use atomos_config::{advisories, expectations};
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
/// theirs.
///
/// # Errors
///
/// A need no machine meets.
fn needs_judged(places: &[Place]) -> Result<Option<Error>, Error> {
    match crate::module::needs_met(places) {
        Ok(met) => met.map(|()| None).map_err(Error::from),
        Err(error) => Ok(Some(error)),
    }
}

/// Check every machine `config` names -- one, or a project's -- each bound
/// by the settings file of `settings` that names it
/// ([`crate::assignment::assigned`]), and, for
/// more than one, what the internet reaches of them all, in one place; and,
/// for every machine of a project, each of the project's acknowledgements
/// none of them answered, refused (decision 0154). A machine held by its
/// findings goes on to the next, so that every machine's are said in one
/// run; anything else refused ends there.
pub(crate) fn every(
    config: Option<&std::path::Path>,
    (show_expectations, show_plan): (bool, bool),
    settings: &[std::path::PathBuf],
    (output, findings): (&Output, Option<&crate::sarif::Findings>),
) -> Result<(), Error> {
    let crate::reading::Located {
        places,
        reminders,
        acknowledged,
        project,
        ..
    } = crate::reading::located(config)?;
    crate::sarif::located(findings, &places);
    let assignment = crate::assignment::assigned(&places, settings)?;
    let unread = needs_judged(&places)?;
    let mut public = Vec::new();
    let mut answered = std::collections::BTreeSet::new();
    let mut held = Vec::new();
    let mut once = Once::new();
    // The parts not built the project's files ask for: alike for each
    // machine, refused once, after every machine's findings.
    let mut not_built = None;
    for machine in assignment.each() {
        match validate(
            machine,
            (show_expectations, show_plan),
            (output, findings),
            &mut once,
        ) {
            Ok(validated) => {
                public.extend(validated.exposure);
                answered.extend(validated.answered);
            }
            Err(error) => held_or_ended(
                error,
                machine.place(),
                (output, findings),
                (&mut once, &mut not_built, &mut held),
            )?,
        }
    }
    if not_built.is_none() && places.len() > 1 {
        output.summary(&across(&public));
    }
    // The project's workloads and entries, said of the project once, after
    // its machines: none of them is a machine's.
    let platform = project
        .as_deref()
        .map(crate::reading::platform)
        .transpose()?
        .unwrap_or_default();
    if not_built.is_none() {
        platform_said(&platform, output);
        // How old each value the build made for a workload is: no build
        // rotates one by itself (roadmap M5.37).
        crate::generations::said_of_age(project.as_deref(), crate::generations::now(), output);
    }
    let (of_the_project, answered_here) = atomos_config::warnings::said_of_the_project(
        &acknowledged.acknowledge,
        platform.shown.findings,
    );
    crate::reading::warned(output, &of_the_project);
    let the_project = crate::sarif::Files::project(std::path::Path::new(&acknowledged.file));
    crate::sarif::said((findings, &the_project), &of_the_project);
    if let Some(unbuilt) = not_built {
        return Err(the_parts_after_the_project(
            unbuilt,
            (&of_the_project, &acknowledged),
            held,
            (output, findings),
        ));
    }
    // What is left -- what kept the project from being judged, the project
    // held -- fails a run whose findings are whole.
    crate::sarif::said_all(findings);
    answered.extend(answered_here);
    crate::reading::remind(output, &reminders);
    // Each machine held, said as it is with what it was read as; the last
    // is what the command fails with. What the project acknowledges is
    // answered by its machines' findings, which one held has not said all
    // of.
    if let Some(last) = held.pop() {
        said(&held, output);
        return Err(last);
    }
    unread.map_or(Ok(()), Err)?;
    the_project_held(&of_the_project, &acknowledged, &answered)
}

/// What `error`, the refusal of the machine at `place`, does to the run: a
/// machine refused for parts not built has its findings said and the
/// parts kept once in `not_built`; a machine held by its findings is held
/// in `held` -- what another machine's stop said already of the project's
/// lines not said again (`once`) -- and the run goes on; anything else
/// ends it, every hold before it said.
///
/// # Errors
///
/// `error`, where it ends the run.
fn held_or_ended(
    mut error: Error,
    place: &Place,
    (output, findings): (&Output, Option<&crate::sarif::Findings>),
    (once, not_built, held): (
        &mut Once,
        &mut Option<atomos_config::error::Error>,
        &mut Vec<Error>,
    ),
) -> Result<(), Error> {
    findings_said_before_the_parts(&mut error, place, (output, findings), once);
    // A part not built is said after every finding of every machine and of
    // the project: the machine's own stops are held as any are.
    if let Some((stops, unbuilt)) = parts_not_built(&mut error) {
        not_built.get_or_insert(unbuilt);
        match stops {
            Some(stops) => error = stops.into(),
            None => return Ok(()),
        }
    }
    // What another machine's stop said already of the project's lines is
    // not said again: the machine is held all the same.
    let left = match error.downcast_mut::<atomos_config::error::Error>() {
        Some(atomos_config::error::Error::Unacknowledged(stopped)) => {
            stopped
                .findings
                .retain(|stop| !stop.in_the_project || first_time(once, &stop.warning));
            Some(!stopped.findings.is_empty())
        }
        _ => None,
    };
    match left {
        Some(true) => {
            crate::sarif::refused(findings, &error);
            held.push(error);
            Ok(())
        }
        Some(false) => Ok(()),
        None => {
            // What the machines before it were held by is said all the
            // same: the error ends the run, and nothing else would.
            said(held, output);
            Err(error)
        }
    }
}

/// Where `error` refuses the machine at `place` for parts not built
/// ([`crate::reading::NotBuilt`]), its findings said as a machine's are --
/// once each of the project's lines in the run (`once`), and in the report
/// `findings` -- and `error` left as the refusal it carries.
fn findings_said_before_the_parts(
    error: &mut Error,
    place: &Place,
    (output, findings): (&Output, Option<&crate::sarif::Findings>),
    once: &mut Once,
) {
    // A refusal of every machine of the project at once, which `validate`
    // never asks for, carries no machine: it is left whole, to end the run
    // as any command's does, its findings first ([`crate::reading::failed`]).
    let Some((config, raised, refusal)) = error
        .downcast_mut::<crate::reading::NotBuilt>()
        .and_then(|found| Some((found.config.as_deref()?, &found.told, &mut found.refusal)))
    else {
        return;
    };
    let files = crate::sarif::Files::of(place, config);
    told(config, raised, (output, (findings, &files)), once);
    let refusal = std::mem::replace(refusal, atomos_config::error::Error::Refusals(Vec::new()));
    *error = refusal.into();
}

/// The parts not built the project's files ask for, `unbuilt`, refused
/// last: after the stops of the project's own lines, of `of_the_project`,
/// held as a machine's are (the review of unbuiltfields' fix round 1,
/// finding 1), and every hold of `held` said. What the project
/// acknowledges is not judged against what the machines raised: none of
/// them was judged whole.
fn the_parts_after_the_project(
    unbuilt: atomos_config::error::Error,
    (of_the_project, acknowledged): (
        &[atomos_config::warnings::Said],
        &crate::reading::Acknowledged,
    ),
    mut held: Vec<Error>,
    (output, findings): (&Output, Option<&crate::sarif::Findings>),
) -> Error {
    let stops = project_stops(of_the_project, acknowledged);
    if !stops.is_empty() {
        let stopped: Error = atomos_config::warnings::Unacknowledged { findings: stops }
            .at()
            .into();
        crate::sarif::refused(findings, &stopped);
        held.push(stopped);
    }
    said(&held, output);
    let unbuilt: Error = unbuilt.into();
    crate::sarif::refused(findings, &unbuilt);
    crate::sarif::said_all(findings);
    unbuilt
}

/// `error` split where it refuses parts not built
/// ([`atomos_config::unbuilt`]) and, before them, nothing but the findings
/// that stop the machine ([`crate::reading::checked`]): those findings, where
/// there are any, and the parts.
fn parts_not_built(
    error: &mut Error,
) -> Option<(
    Option<atomos_config::error::Error>,
    atomos_config::error::Error,
)> {
    use atomos_config::error::Error as Refused;
    let refused = error.downcast_mut::<Refused>()?;
    let each = match refused {
        Refused::Refusals(each) => std::mem::take(each),
        Refused::Unbuilt(_) => {
            let one = std::mem::replace(refused, Refused::Refusals(Vec::new()));
            return Some((None, one));
        }
        _ => return None,
    };
    let (unbuilt, rest): (Vec<Refused>, Vec<Refused>) = each
        .into_iter()
        .partition(|one| matches!(one, Refused::Unbuilt(_)));
    let stops_alone = rest
        .iter()
        .all(|one| matches!(one, Refused::Unacknowledged(_)));
    if unbuilt.is_empty() || !stops_alone || rest.len() > 1 {
        // Put back as it was -- a part not built is said after every other
        // refusal -- for another refusal to end the run whole.
        let mut whole = rest;
        whole.extend(unbuilt);
        *refused = Refused::Refusals(whole);
        return None;
    }
    Some((rest.into_iter().next(), Refused::every(unbuilt)?))
}

/// Stop where a finding of the project's own lines, of `of_the_project`,
/// is one its acknowledgements in `acknowledged` leave unanswered, or
/// where one of them answers nothing its machines raised, `answered`: it
/// holds the project as a machine's holds the machine.
///
/// # Errors
///
/// [`atomos_config::warnings::Unacknowledged`], naming each.
fn the_project_held(
    of_the_project: &[atomos_config::warnings::Said],
    acknowledged: &crate::reading::Acknowledged,
    answered: &std::collections::BTreeSet<atomos_config::warnings::Answered>,
) -> Result<(), Error> {
    let findings: Vec<atomos_config::warnings::Stopped> =
        project_stops(of_the_project, acknowledged)
            .into_iter()
            .chain(
                atomos_config::warnings::unanswered_by_the_project(
                    &acknowledged.file,
                    &acknowledged.acknowledge,
                    answered,
                )
                .into_iter()
                .map(|warning| atomos_config::warnings::Stopped {
                    path: acknowledged.file.clone(),
                    warning,
                    in_the_project: false,
                    lapsed: None,
                }),
            )
            .collect();
    if findings.is_empty() {
        Ok(())
    } else {
        Err(atomos_config::warnings::Unacknowledged { findings }
            .at()
            .into())
    }
}

/// Each finding of the project's own lines, of `of_the_project`, that its
/// acknowledgements in `acknowledged` leave unanswered: held at the
/// project's file.
fn project_stops(
    of_the_project: &[atomos_config::warnings::Said],
    acknowledged: &crate::reading::Acknowledged,
) -> Vec<atomos_config::warnings::Stopped> {
    of_the_project
        .iter()
        .filter(|said| atomos_config::warnings::stops(said))
        .map(|said| atomos_config::warnings::Stopped {
            path: acknowledged.file.clone(),
            in_the_project: true,
            lapsed: said.lapsed.clone(),
            warning: said.warning.clone(),
        })
        .collect()
}

/// The findings raised at a line of the project's file that one run said
/// already, each by its identifier, its subject and its facts' digest: every
/// machine of the project raises it alike, and it is said once (Q-617, the
/// review's finding 1) -- sixty machines of a large project say its one
/// owner once, not sixty times.
type Once = std::collections::BTreeSet<(&'static str, Option<String>, Option<String>)>;

/// Whether `warning`, raised at a line of the project's file, is said the
/// first time in this run -- and from now on said.
fn first_time(once: &mut Once, warning: &atomos_config::warnings::Warning) -> bool {
    once.insert((warning.id(), warning.subject.clone(), warning.digest()))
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
    /// The configuration, bound as the build binds it.
    pub(crate) read: reading::Read,
    /// Its claims and protection matrix, derived once, of the configuration
    /// as bound.
    pub(crate) claimed: crate::claiming::Claimed,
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
///
/// # Errors
///
/// What reading, binding, gathering or planning it refuses.
pub(crate) fn read_and_planned(
    place: &Place,
    keys: &reading::Keys,
    settings: Option<&std::path::Path>,
    route: &atomos_output::Route,
) -> Result<ReadAndPlanned, Error> {
    let reading = Reading::on(route);
    let gathering = route.add("Gather the files and values the build reads");
    let deriving = route.add("Derive build plan");
    route.plan();

    let (display, mut read) = reading::checked(place, route, &reading)?;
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
    let (claimed, ()) = crate::claiming::bound(&display, &mut read, &binding, |_| Ok(()))?;
    let config = &read.config;

    // Everything that can still fail comes before the summary: a source the
    // build cannot read is found by reading it, the way the build will, and a
    // "valid" above that error would be the one line a script looks for.
    let registry = atomos_modules::registry().context("building the module registry")?;
    let sources = crate::program::sources_beside(place.file());
    // Against no material: validating makes no key, because a command that
    // reads a configuration should not leave a private key on the disk. A
    // generated key is therefore absent from this plan and present in the
    // build's, which is why the modules are told which of the two they are
    // planning for (`Generated::unknown`).
    let nothing_generated = atomos_modulekit::material::Generated::unknown();
    // Every module asked once for the configuration as bound: what the
    // steps read, the plan and the machine's modules are read of its
    // answers. A module that refuses the configuration is said as the
    // build would say it, reading what it reads.
    let (asked, aux) = route.run(gathering, || {
        atomos_engine::plan::Answers::of(config, &registry, &nothing_generated)
            .and_then(|asked| asked.gather(&sources).map(|aux| (asked, aux)))
            .with_context(|| format!("{display}: reading what the build would read"))
    })?;
    let plan = route.run(deriving, || {
        asked
            .derive(&registry, &aux)
            .with_context(|| format!("{display}: working out what a build would do"))
    })?;
    let modules = asked.modules(&registry);
    Ok(ReadAndPlanned {
        display,
        read,
        claimed,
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
/// machine where there is one ([`crate::claiming::bound`]).
///
/// Answers what of it is said of the project ([`Validated`]).
pub(crate) fn validate(
    machine: crate::assignment::Assigned<'_>,
    (show_expectations, show_plan): (bool, bool),
    (output, findings): (&Output, Option<&crate::sarif::Findings>),
    once: &mut Once,
) -> Result<Validated, Error> {
    let place = machine.place();
    let route = output.route(format!("Validate {}", place.file().display()));
    let ReadAndPlanned {
        display,
        read,
        claimed,
        plan,
        modules,
    } = read_and_planned(place, &place.bound_by(), machine.settings(), &route)?;
    let config = &read.config;

    let claims = &claimed.claims;
    let mut summary = Summary::new("Configuration valid");
    summary.row(["File", display.as_str()]);
    let name = config.name.value.to_string();
    summary.row(["Name", name.as_str()]);
    if let Some(description) = &config.description {
        summary.row(["Description", description.value.as_str()]);
    }
    summary.row(["Packages", &config.packages.len().to_string()]);
    summary.row(["Users", &config.users.len().to_string()]);
    summary.row(["Expectations", &claims.len().to_string()]);
    // Always, rather than only on request: a configuration that plans no
    // steps builds nothing, and that is worth seeing without asking for it.
    summary.row(["Build steps", &plan.len().to_string()]);
    read.told(&claimed, &mut summary);
    risk(&mut summary, config);
    // What the machine's modules need on it comes with them (Q-464), and
    // is said with why, never silently: a module nothing in the file asked
    // for is one somebody reads about here first.
    pulled(&mut summary, &modules);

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
                key.get(..12).unwrap_or(&key).to_owned(),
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
    let files = crate::sarif::Files::of(place, config);
    told(config, &warnings, (output, (findings, &files)), once);
    Ok(Validated {
        exposure: atomos_config::decisions::derive(config)
            .into_iter()
            .find(|decision| decision.about == "exposure")
            .map(|decision| (config.name.value.to_string(), decision.decided)),
        answered,
    })
}

/// What `config` raised, `warnings`, each finding of the project's lines
/// once in a run ([`Once`]); and its advisories -- each kept where a
/// report of the findings is asked for, raised in the files given.
fn told(
    config: &atomos_config::schema::Config,
    warnings: &[atomos_config::warnings::Said],
    (output, findings): (
        &Output,
        (Option<&crate::sarif::Findings>, &crate::sarif::Files),
    ),
    once: &mut Once,
) {
    let unsaid: Vec<atomos_config::warnings::Said> = warnings
        .iter()
        .filter(|said| {
            !atomos_config::warnings::of_the_project(config, &said.warning)
                || first_time(once, &said.warning)
        })
        .cloned()
        .collect();
    crate::reading::warned(output, &unsaid);
    crate::sarif::said(findings, &unsaid);
    // Never an error, and never silent: whether a resolver answers depends on
    // the network the target will be on, and the build machine is somewhere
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
        crate::sarif::told(findings, &advisory);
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

/// Each claim the image carries, with its level and the line it is derived
/// from -- or the default, where the file writes none.
fn listed(summary: &mut Summary, claims: &[expectations::Expectation]) {
    summary.section("Expectations");
    let mut table = summary.table(["Claim", "Level", "Derived from"]);
    for claim in claims {
        let origin = match claim.origin.line {
            Some(line) => format!("{}{}:{line}", claim.origin.file(), claim.origin.field),
            None => format!("{} (default)", claim.origin.field),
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

    use super::{across, long_limits, long_said};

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
        use std::path::Path;

        use atomos_modulekit::instances::Presence;
        use atomos_modulekit::material::Generated;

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

        /// A stand-in for the internal CA's root as the build writes it
        /// beside the project: one certificate's armour, which binding
        /// takes whole and no planning reads further.
        const ROOT: &str = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";

        /// Every file and directory of the example `from` copied into `to`,
        /// a directory there.
        fn example_copied_into(from: &Path, to: &Path) {
            for entry in std::fs::read_dir(from).expect("the example lists") {
                let entry = entry.expect("an entry");
                let target = to.join(entry.file_name());
                if entry.file_type().expect("its type").is_dir() {
                    std::fs::create_dir(&target).expect("a directory made");
                    example_copied_into(&entry.path(), &target);
                } else {
                    std::fs::copy(entry.path(), &target).expect("a file copied");
                }
            }
        }

        /// Verifies: REQ-BUILD-770. Technique: scenario -- `atomos validate`
        /// of a project of two machines, its own log heard. Oracle:
        /// specification -- REQ-BUILD-770, and Q-464's judgement, which is
        /// of each machine as its project assembles it, where every plan is
        /// of it as bound.
        ///
        /// `atomos validate` of a project asks every module for its steps
        /// twice a machine and no more: once for the machine as its project
        /// assembles it, for what the machines need of each other, and once
        /// for it as bound, whose steps are gathered, planned and its
        /// modules said of the one answer.
        #[test]
        fn validate_asks_every_module_once_for_each_configuration_of_a_machine() {
            let directory = tempfile::Builder::new()
                .prefix("atomos-asked-")
                .tempdir()
                .expect("a directory of the test's own");
            example_copied_into(Path::new("../../examples/office"), directory.path());
            let heard = atomos_testkit::heard::listen();
            super::super::every(
                Some(directory.path()),
                (false, true),
                &[],
                (&atomos_output::Output::new(false), None),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            let asked = |machine: &str| {
                let said = format!("module(s) for their steps for {machine}");
                heard
                    .heard()
                    .iter()
                    .filter(|(_, line)| line.starts_with("asked ") && line.ends_with(&said))
                    .count()
            };
            assert_eq!([asked("gw01"), asked("files")], [2, 2]);
        }

        /// Verifies: REQ-BUILD-770. Technique: exhaustive -- every example
        /// project the examples' directory lists, the schema's reference
        /// and the synthetic heavy user project, each with the instance's root and the SSH host
        /// authority beside it or not, every machine of each. Oracle:
        /// specification -- what binding puts into a configuration
        /// (`claiming::bound`): the root the machine trusts, which the trust
        /// module alone plans by; the authority and the certificate, which
        /// only the SSH module's steps carry; the sockets' profiles, which
        /// only the steps of the modules of the networks carry.
        ///
        /// The one difference between a machine as its project assembles
        /// it, which what the machines need of each other is judged of, and
        /// as bound, which is planned: its modules are the same but for the
        /// trust module, which has work where a root is bound and none
        /// before, unless the project declares cryptographic exceptions,
        /// which it writes in both (decision 0066 as amended) -- so the two
        /// are asked apart, each once, and neither's answer is taken for the
        /// other's.
        #[test]
        fn binding_adds_the_trust_module_where_a_root_is_bound_and_no_other() {
            let registry = atomos_modules::registry().expect("the registry");
            let nothing = Generated::unknown();
            let modules = |config: &atomos_config::schema::Config| {
                atomos_engine::plan::Answers::of(config, &registry, &nothing)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                    .modules(&registry)
            };
            let projects = examined()
                .into_iter()
                .map(|example| (example, None))
                .chain([(
                    "the synthetic project".to_owned(),
                    Some(atomos_synthetic::project(1)),
                )]);
            for (project_named, written) in projects {
                for (rooted, authorised) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    let directory = tempfile::Builder::new()
                        .prefix("atomos-bound-")
                        .tempdir()
                        .expect("a directory of the test's own");
                    match &written {
                        None => example_copied_into(Path::new(&project_named), directory.path()),
                        Some(files) => {
                            for (path, text) in files {
                                let path = directory.path().join(path);
                                std::fs::create_dir_all(path.parent().expect("a directory"))
                                    .expect("its directory");
                                std::fs::write(path, text).expect("a file written");
                            }
                        }
                    }
                    let case = format!("{project_named}, rooted {rooted}, authorised {authorised}");
                    let located = located(Some(directory.path())).unwrap_or_else(|error| {
                        panic!("{case}: {}", atomos_error::said(error.as_ref()))
                    });
                    let keys = located
                        .places
                        .first()
                        .expect("a machine of the project")
                        .shared_keys();
                    std::fs::create_dir_all(&keys).expect("the project's keys");
                    if rooted {
                        std::fs::write(keys.join(crate::derived::CA_ROOT_FILE), ROOT)
                            .expect("its root");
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
                        assert!(
                            !of_assembled.contains(atomos_modules::trust::ID)
                                || !assembled.cryptographic_exceptions.is_empty(),
                            "{name} of {case}: the trust module plans by a root bound alone, \
                             or by the project's declared exceptions"
                        );
                        let trusting = rooted && assembled.trust.is_some();
                        let expected = registry.instances(|id| {
                            of_assembled
                                .iter()
                                .any(|(of, presence)| of == id && presence == &Presence::Selected)
                                || (trusting && id == atomos_modules::trust::ID)
                        });
                        assert_eq!(of_bound, expected, "{name} of {case}");
                    }
                }
            }
        }
    }
}
