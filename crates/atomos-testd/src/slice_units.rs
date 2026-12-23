// SPDX-License-Identifier: Apache-2.0

//! `slice-units-hold <slice> <controller> <property> <value> <file>
//! <stand-in> [<directive>=<value> ...]` (docs/boot/testd.md): every
//! service of a unit file in the slice or a slice beneath it that runs,
//! starts or waits for its restart -- a transient unit is none --, and the
//! stand-in the daemon starts there, hold the property of their resource
//! control at the value, as their manager says it, and each one's control
//! group holds it in the file; and the slice enables the controller below
//! it, its group's `cgroup.subtree_control` naming it.
//!
//! Asked of systemd's manager by atomos's one client of it, on the
//! manager's own socket ([`crate::units::placed`]), and of the control
//! groups' files, and judged here, never by a shell's words
//! (D-20261227-1526-3): a unit that sets no value is said `not set`, as
//! systemd says `u64::MAX`. The stand-in is started by `systemd-run` as a
//! unit placed in the slice is -- each directive of the claim's placement a
//! `--property=` -- a `sleep` killed with `SIGKILL`, and stopped once the
//! claim is asked, whichever way it ended, one left from an ask before
//! stopped first: so that a slice with no unit of its own is asked too --
//! systemd makes a slice's group only while something runs there --, and
//! so that a unit placed as the image places its units is seen holding
//! the value from its start.

use std::path::Path;
use std::time::Duration;

use atomos_test_world::claim::SliceUnits;

use crate::answer::{Answer, output_within};
use crate::units::{Placed, counted, placed_here};

/// Where the machine's control groups are, cgroup v2's one tree.
const GROUPS: &str = "/sys/fs/cgroup";

/// How long `systemd-run` and `systemctl` are given to start and to stop
/// the stand-in: the manager answers at once.
const PATIENCE: Duration = Duration::from_secs(30);

/// The file of a group that names the controllers it enables below it.
const SUBTREE_CONTROL: &str = "cgroup.subtree_control";

/// What systemd says of a property of a unit's resource control the unit
/// sets none of (`CGROUP_WEIGHT_INVALID`, `CGROUP_LIMIT_MAX`).
const UNSET: u64 = u64::MAX;

/// The claim, as its fields say it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked<'a> {
    /// The slice, a unit's name: `workload.slice`.
    slice: &'a str,
    /// The controller it enables below it.
    controller: &'a str,
    /// The property, as systemd names it.
    property: &'a str,
    /// The value each unit holds it at, and its group's file.
    value: u64,
    /// The file of each unit's group.
    file: &'a str,
    /// The unit started while the claim is asked, if any.
    stand_in: Option<StandIn<'a>>,
}

/// The unit the daemon starts in the slice while it asks: its name, and
/// the directives it is placed by, `<name>=<value>` each.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StandIn<'a> {
    /// A service's name.
    unit: &'a str,
    /// Its directives.
    placement: Vec<&'a str>,
}

/// What a claim of the kind is asked of: the services its manager says,
/// the control groups' tree, and what starts and stops the stand-in -- the
/// machine's own ([`this_machine`]), or a test's.
#[derive(Debug, Clone, Copy)]
struct Machine<'a> {
    /// Every service that runs, starts or waits for its restart, with its
    /// place and the property named ([`crate::units::placed`]).
    placed: fn(&str) -> Result<Vec<Placed>, String>,
    /// The root of the control groups' tree.
    groups: &'a Path,
    /// A command run to its end: `systemd-run`'s start of the stand-in,
    /// `systemctl`'s stop of it.
    run: fn(&[String]) -> Result<(), String>,
}

/// The machine's own.
fn this_machine() -> Machine<'static> {
    Machine {
        placed: placed_here,
        groups: Path::new(GROUPS),
        run: run_here,
    }
}

/// `argv` run on this machine, within [`PATIENCE`]: or what it said, where
/// it failed.
fn run_here(argv: &[String]) -> Result<(), String> {
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    match output_within(&argv, PATIENCE) {
        Ok(ran) if ran.worked => Ok(()),
        Ok(ran) => Err(format!("{}: {}", argv.join(" "), ran.said.trim())),
        Err(why) => Err(format!("{}: {why}", argv.join(" "))),
    }
}

/// `slice-units-hold` asked of `units`, on this machine.
pub(crate) fn about(units: &SliceUnits) -> Answer {
    about_on(&fields_of(units), this_machine())
}

/// What `units` asks, field by field as its line says it: the slice, the
/// controller, the property, its value, the file and the stand-in, `-`
/// where there is none, with each directive it is placed by after it,
/// `<name>=<value>` -- each held to what it may be ([`asked_of`]) before
/// anything is asked, as a name the daemon makes a path or a command of.
fn fields_of(units: &SliceUnits) -> Vec<String> {
    let mut fields = vec![
        units.slice.clone(),
        units.controller.clone(),
        units.property.clone(),
        units.value.to_string(),
        units.file.clone(),
    ];
    match &units.stand_in {
        None => fields.push("-".to_owned()),
        Some(stand_in) => {
            fields.push(stand_in.unit.clone());
            fields.extend(
                stand_in
                    .placement
                    .iter()
                    .map(|(directive, value)| format!("{directive}={value}")),
            );
        }
    }
    fields
}

/// [`about`], of `machine`, with the claim's `fields`.
fn about_on(fields: &[String], machine: Machine<'_>) -> Answer {
    let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
    match asked_of(&fields) {
        Ok(asked) => held(&asked, machine),
        Err(why) => Answer::Failed(why),
    }
}

/// The claim `fields` say, or why they say none: refused before anything
/// is asked.
fn asked_of<'a>(fields: &[&'a str]) -> Result<Asked<'a>, String> {
    let &[
        slice,
        controller,
        property,
        value,
        file,
        unit,
        ref placement @ ..,
    ] = fields
    else {
        return Err(format!(
            "{} field(s) are no slice, controller, property, value, file and stand-in",
            fields.len()
        ));
    };
    slice_group(slice)?;
    let plain = |what: &str, field: &str| {
        if !field.is_empty()
            && field
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'/')
        {
            Ok(())
        } else {
            Err(format!("`{field}` is no {what}"))
        }
    };
    plain("controller", controller)?;
    if property.is_empty() || !property.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(format!("`{property}` is no property of a unit's"));
    }
    let value = value
        .parse::<u64>()
        .map_err(|_| format!("`{value}` is no number a property holds"))?;
    plain("file of a control group's", file)?;
    if matches!(file, "." | "..") {
        return Err(format!("`{file}` is no file of a control group's"));
    }
    let stand_in = if unit == "-" {
        if !placement.is_empty() {
            return Err(format!(
                "a placement, {}, is given with no stand-in to place",
                placement.join(" ")
            ));
        }
        None
    } else {
        let named = unit.ends_with(".service")
            && unit != ".service"
            && !unit.starts_with(['.', '-'])
            && unit
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'/');
        if !named {
            return Err(format!("`{unit}` is no service's unit"));
        }
        for directive in placement {
            let placed = directive.split_once('=').is_some_and(|(name, _)| {
                !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
            });
            if !placed {
                return Err(format!("`{directive}` is no directive, <name>=<value>"));
            }
        }
        Some(StandIn {
            unit,
            placement: placement.to_vec(),
        })
    };
    Ok(Asked {
        slice,
        controller,
        property,
        value,
        file,
        stand_in,
    })
}

/// The control group of the slice `slice`, below the tree's root, as
/// systemd makes it: each slice in the slice its name's part before its
/// last dash names (`systemd.slice(5)`), `a-b.slice` in `a.slice` --
/// the root slice, `-.slice`, the root itself. Or why `slice` is no
/// slice's name.
fn slice_group(slice: &str) -> Result<String, String> {
    let refused = || format!("`{slice}` is no slice's name");
    if slice == "-.slice" {
        return Ok(String::new());
    }
    let stem = slice.strip_suffix(".slice").ok_or_else(refused)?;
    let named = !stem.is_empty()
        && stem.split('-').all(|part| !part.is_empty())
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        && !stem.starts_with('.');
    if !named {
        return Err(refused());
    }
    let mut groups = Vec::new();
    let mut at = 0;
    for part in stem.split('-') {
        at += part.len();
        groups.push(format!("{}.slice", &stem[..at]));
        at += 1;
    }
    Ok(groups.join("/"))
}

/// Whether a unit placed in `placed` is in `slice` or a slice beneath it:
/// the slice itself, or one whose name begins with its name's part before
/// `.slice` and a dash.
fn beneath(slice: &str, placed: &str) -> bool {
    if slice == "-.slice" {
        return true;
    }
    placed == slice
        || slice.strip_suffix(".slice").is_some_and(|stem| {
            placed
                .strip_prefix(stem)
                .and_then(|rest| rest.strip_prefix('-'))
                .and_then(|rest| rest.strip_suffix(".slice"))
                .is_some_and(|between| !between.is_empty())
        })
}

/// The words `systemd-run` starts `stand_in` with: placed by each of its
/// directives, a sleep that never ends on its own, killed with `SIGKILL`
/// when it is stopped, and collected once it ends.
fn starting(stand_in: &StandIn<'_>) -> Vec<String> {
    ["systemd-run", "--quiet", "--collect"]
        .into_iter()
        .map(str::to_owned)
        .chain(std::iter::once(format!("--unit={}", stand_in.unit)))
        .chain(
            stand_in
                .placement
                .iter()
                .map(|directive| format!("--property={directive}")),
        )
        .chain(
            ["--property=KillSignal=SIGKILL", "sleep", "infinity"]
                .into_iter()
                .map(str::to_owned),
        )
        .collect()
}

/// The words `systemctl` stops `unit` with, waiting for it to end.
fn stopping(unit: &str) -> Vec<String> {
    ["systemctl", "stop", "--", unit]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// The claim asked of `machine`: its stand-in started, where it names one,
/// the units and the files read and judged ([`judged`]), and the stand-in
/// stopped again whichever way it ended -- a stop that fails failing a
/// claim that held, as a unit left running would weigh on the next, and
/// said after what a claim that failed said.
fn held(asked: &Asked<'_>, machine: Machine<'_>) -> Answer {
    let Some(stand_in) = &asked.stand_in else {
        return judged(asked, (machine.placed)(asked.property), machine.groups);
    };
    // One an ask before left, as a daemon stopped between the two would:
    // a stand-in not there refuses its stop, which is no failure.
    let _ = (machine.run)(&stopping(stand_in.unit));
    if let Err(why) = (machine.run)(&starting(stand_in)) {
        // A start cut at its patience may have made the unit all the same:
        // stopped, so that it weighs on nothing after the last ask.
        let _ = (machine.run)(&stopping(stand_in.unit));
        return Answer::Failed(format!(
            "the stand-in {} did not start in {}: {why}",
            stand_in.unit, asked.slice
        ));
    }
    let answer = judged(asked, (machine.placed)(asked.property), machine.groups);
    match ((machine.run)(&stopping(stand_in.unit)), answer) {
        (Err(why), Answer::Failed(said)) => Answer::Failed(format!(
            "{said}; and the stand-in {} could not be stopped: {why}",
            stand_in.unit
        )),
        (Err(why), answer) if answer.holds() => Answer::Failed(format!(
            "the stand-in {} could not be stopped: {why}",
            stand_in.unit
        )),
        (_, answer) => answer,
    }
}

/// How a unit's value is written: `not set` for systemd's [`UNSET`].
fn written(value: u64) -> String {
    if value == UNSET {
        "not set".to_owned()
    } else {
        value.to_string()
    }
}

/// `placed` -- every service its manager says runs, starts or waits for its
/// restart, or why they could not be read -- and the files below `groups`
/// held to `asked`: the slice's group enabling the controller below it;
/// each service of a unit file in the slice or beneath it, and the
/// stand-in, holding the value; each one's group, where it has one,
/// holding it in the file. Failed with the first that does not, each unit
/// asked in the order of its name.
fn judged(asked: &Asked<'_>, placed: Result<Vec<Placed>, String>, groups: &Path) -> Answer {
    let Asked {
        slice,
        controller,
        property,
        value,
        file,
        ref stand_in,
    } = *asked;
    let group = match slice_group(slice) {
        Ok(group) => group,
        Err(why) => return Answer::Failed(why),
    };
    let control = groups.join(&group).join(SUBTREE_CONTROL);
    let below = match std::fs::read_to_string(&control) {
        Ok(below) => below.trim().to_owned(),
        Err(error) => {
            return Answer::Failed(format!(
                "the controllers {slice} enables below it were not read from {}: {}",
                control.display(),
                atomos_error::said(&error)
            ));
        }
    };
    if !below.split_whitespace().any(|word| word == controller) {
        return Answer::compared(
            false,
            format!("{slice} enables no {controller} controller below it, only '{below}'"),
            controller.to_owned(),
            below,
        );
    }
    let placed = match placed {
        Ok(placed) => placed,
        Err(why) => {
            return Answer::Failed(format!(
                "the services of {slice} could not be read of their manager: {why}"
            ));
        }
    };
    let own = stand_in.as_ref().map(|stand_in| stand_in.unit);
    let mut asked_of: Vec<&Placed> = placed
        .iter()
        .filter(|unit| counted(unit.active, &unit.sub))
        .filter(|unit| {
            own == Some(unit.unit.as_str()) || (beneath(slice, &unit.slice) && !unit.transient)
        })
        .collect();
    asked_of.sort_by(|one, other| one.unit.cmp(&other.unit));
    if let Some(own) = own
        && !asked_of.iter().any(|unit| unit.unit == own)
    {
        return Answer::Failed(format!(
            "the stand-in {own} is not among the services its manager runs: it ended, or was \
             never started"
        ));
    }
    if let Some(failed) = asked_of
        .iter()
        .find_map(|unit| unit_failed(unit, asked, groups))
    {
        return failed;
    }
    let stood_in = own.map_or_else(String::new, |own| {
        format!(", the stand-in {own} among them,")
    });
    Answer::Measured(format!(
        "{slice} enables {controller} below it; each of {}{stood_in} holds {property} at \
         {value}, and its group its {file} the same",
        crate::answer::counted(asked_of.len(), "service", "services")
    ))
}

/// How `unit` fails `asked`, if it does: its property at another value
/// than the claim's, or its group -- where it has one, below `groups` --
/// holding another in the file, or none that could be read.
fn unit_failed(unit: &Placed, asked: &Asked<'_>, groups: &Path) -> Option<Answer> {
    let Asked {
        property,
        value,
        file,
        ..
    } = *asked;
    let name = &unit.unit;
    let expected = value.to_string();
    if unit.value != value {
        return Some(Answer::compared(
            false,
            format!(
                "{name}'s {property} is {}, not {value}",
                written(unit.value)
            ),
            expected,
            written(unit.value),
        ));
    }
    if unit.group.is_empty() {
        return None;
    }
    let climbs = unit
        .group
        .trim_start_matches('/')
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."));
    if climbs {
        return Some(Answer::Failed(format!(
            "{name}'s group `{}` is no group below the control groups' root",
            unit.group
        )));
    }
    let path = groups.join(unit.group.trim_start_matches('/')).join(file);
    let found = match std::fs::read_to_string(&path) {
        Ok(found) => found.trim().to_owned(),
        Err(error) => {
            return Some(Answer::Failed(format!(
                "{name}'s group {}'s {file} was not read from {}: {}",
                unit.group,
                path.display(),
                atomos_error::said(&error)
            )));
        }
    };
    (found != expected).then(|| {
        Answer::compared(
            false,
            format!(
                "{name}'s group {} holds {file} '{found}', not {value}",
                unit.group
            ),
            expected,
            found,
        )
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;

    use atomos_systemd_client::unit::ActiveState;

    use super::{
        Asked, Machine, StandIn, UNSET, about_on, asked_of, beneath, fields_of, run_here,
        slice_group, starting,
    };
    use crate::answer::Answer;
    use crate::units::Placed;

    /// The claim `layers:workload_units_weighed`'s line, as the build
    /// writes it (docs/boot/testd.md, the claims file's kinds).
    const LINE: &str = "layers:workload_units_weighed\t2\tlayers:-\tslice-units-hold\t\
                        workload.slice\tcpu\tCPUWeight\t100\tcpu.weight\t\
                        atomos-layers-upper.service\tSlice=workload.slice\tCPUWeight=100\n";

    thread_local! {
        /// The services the played manager says, for the test on this
        /// thread.
        static SERVICES: RefCell<Vec<Placed>> = const { RefCell::new(Vec::new()) };
        /// The commands the played machine was asked to run, in order.
        static RAN: RefCell<Vec<Vec<String>>> = const { RefCell::new(Vec::new()) };
        /// The command the played machine fails, where one does.
        static FAILING: RefCell<Option<&'static str>> = const { RefCell::new(None) };
    }

    /// The played manager: [`SERVICES`], whose value is the property's
    /// where it is `CPUWeight`, and unset where another is asked.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the manager's reading stood in for, which can fail"
    )]
    fn played(property: &str) -> Result<Vec<Placed>, String> {
        Ok(SERVICES.with_borrow(|services| {
            services
                .iter()
                .map(|service| Placed {
                    value: if property == "CPUWeight" {
                        service.value
                    } else {
                        UNSET
                    },
                    ..service.clone()
                })
                .collect()
        }))
    }

    /// A manager that cannot be reached.
    fn unreachable(_property: &str) -> Result<Vec<Placed>, String> {
        Err("its manager could not be reached: refused".to_owned())
    }

    /// The played machine's run of `argv`: recorded, and failed where its
    /// program and first word are [`FAILING`]'s.
    fn ran(argv: &[String]) -> Result<(), String> {
        RAN.with_borrow_mut(|ran| ran.push(argv.to_vec()));
        let failing = FAILING.with_borrow(|failing| {
            failing.is_some_and(|failing| argv.get(..2).is_some_and(|two| two.join(" ") == failing))
        });
        if failing {
            Err(format!("{}: refused", argv.join(" ")))
        } else {
            Ok(())
        }
    }

    /// A service of the played manager's: `unit`, `active` as `sub`,
    /// placed in `slice`, transient or not, holding `value`, in `group`.
    fn service(
        unit: &str,
        (active, sub): (ActiveState, &str),
        (slice, transient): (&str, bool),
        value: u64,
        group: &str,
    ) -> Placed {
        Placed {
            unit: unit.to_owned(),
            active,
            sub: sub.to_owned(),
            slice: slice.to_owned(),
            transient,
            value,
            group: group.to_owned(),
        }
    }

    /// The workload as a machine holds it: a service of the image's
    /// running there, one of a slice beneath it waiting for its restart
    /// with no group, the stand-in -- transient -- running there; and what
    /// is none of it: a transient unit there and a stopped service there,
    /// neither weighed, and a base service of the base's share.
    fn workload() -> Vec<Placed> {
        let running = (ActiveState::Active, "running");
        vec![
            service(
                "web.service",
                running,
                ("workload.slice", false),
                100,
                "/workload.slice/web.service",
            ),
            service(
                "queue.service",
                (ActiveState::Activating, "auto-restart"),
                ("workload-jobs.slice", false),
                100,
                "",
            ),
            service(
                "atomos-layers-upper.service",
                running,
                ("workload.slice", true),
                100,
                "/workload.slice/atomos-layers-upper.service",
            ),
            service(
                "run-u7.service",
                running,
                ("workload.slice", true),
                UNSET,
                "/workload.slice/run-u7.service",
            ),
            service(
                "old.service",
                (ActiveState::Inactive, "dead"),
                ("workload.slice", false),
                UNSET,
                "",
            ),
            service(
                "atomos-dns.service",
                running,
                ("base-network.slice", false),
                UNSET,
                "/base.slice/base-network.slice/atomos-dns.service",
            ),
        ]
    }

    /// A tree of control groups of the test's own: the workload's slice
    /// enabling `below`, and each group of [`workload`]'s that is weighed
    /// at `web` for the image's service and `upper` for the stand-in, or
    /// not at all where none is given.
    fn tree(below: &str, web: Option<&str>, upper: Option<&str>) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let lay = |group: &str, file: &str, held: Option<&str>| {
            let place = directory.path().join(group);
            std::fs::create_dir_all(&place).expect("a group");
            if let Some(held) = held {
                std::fs::write(place.join(file), format!("{held}\n")).expect("its file");
            }
        };
        lay("workload.slice", "cgroup.subtree_control", Some(below));
        lay("workload.slice/web.service", "cpu.weight", web);
        lay(
            "workload.slice/atomos-layers-upper.service",
            "cpu.weight",
            upper,
        );
        directory
    }

    /// [`LINE`]'s fields, read as the daemon reads the claims file.
    fn fields() -> Vec<String> {
        let (claims, unreadable) = atomos_test_world::claim::read(LINE);
        assert!(unreadable.is_empty(), "{unreadable:?}");
        let [claim] = claims.as_slice() else {
            panic!("one claim: {claims:?}");
        };
        let atomos_test_world::claim::Check::SliceUnitsHold(units) = &claim.check else {
            panic!("a claim of a slice's units: {claim:?}");
        };
        fields_of(units)
    }

    /// The claim asked with `fields` of the played machine at `groups`,
    /// its manager saying `services`.
    fn asked_with(
        fields: &[&str],
        services: Vec<Placed>,
        groups: &Path,
        placed: fn(&str) -> Result<Vec<Placed>, String>,
    ) -> Answer {
        SERVICES.set(services);
        RAN.set(Vec::new());
        let fields: Vec<String> = fields.iter().map(|field| (*field).to_owned()).collect();
        about_on(
            &fields,
            Machine {
                placed,
                groups,
                run: ran,
            },
        )
    }

    /// Verifies: REQ-BOOT-271. Technique: syntax. Oracle: specification,
    /// docs/boot/testd.md -- the literal line the build writes
    /// (`atomos_config`'s wire test holds it to the same words).
    #[test]
    fn the_line_the_build_writes_is_read_field_by_field() {
        let fields = fields();
        let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
        assert_eq!(
            asked_of(&fields),
            Ok(Asked {
                slice: "workload.slice",
                controller: "cpu",
                property: "CPUWeight",
                value: 100,
                file: "cpu.weight",
                stand_in: Some(StandIn {
                    unit: "atomos-layers-upper.service",
                    placement: vec!["Slice=workload.slice", "CPUWeight=100"],
                }),
            })
        );
        assert_eq!(
            starting(&StandIn {
                unit: "atomos-layers-upper.service",
                placement: vec!["Slice=workload.slice", "CPUWeight=100"],
            }),
            [
                "systemd-run",
                "--quiet",
                "--collect",
                "--unit=atomos-layers-upper.service",
                "--property=Slice=workload.slice",
                "--property=CPUWeight=100",
                "--property=KillSignal=SIGKILL",
                "sleep",
                "infinity",
            ]
        );
    }

    /// Verifies: REQ-BOOT-271. Technique: partition -- the workload's units
    /// each weighed, a unit waiting for its restart with no group, a
    /// transient unit, a stopped one and a base unit left out. Oracle:
    /// specification, decision 0152 §2 as amended 2026-12-31.
    ///
    /// The stand-in is stopped, started placed as the claim says, asked and
    /// stopped again, in that order.
    #[test]
    fn a_workload_each_unit_of_which_is_weighed_holds() {
        let fields = fields();
        let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
        let groups = tree("cpu memory pids", Some("100"), Some("100"));
        let answer = asked_with(&fields, workload(), groups.path(), played);
        assert_eq!(
            answer,
            Answer::Measured(
                "workload.slice enables cpu below it; each of 3 services, the stand-in \
                 atomos-layers-upper.service among them, holds CPUWeight at 100, and its group \
                 its cpu.weight the same"
                    .to_owned()
            )
        );
        let ran = RAN.take();
        let words: Vec<String> = ran.iter().map(|argv| argv[..2].join(" ")).collect();
        assert_eq!(
            words,
            ["systemctl stop", "systemd-run --quiet", "systemctl stop"]
        );
        assert!(ran[1].contains(&"--property=CPUWeight=100".to_owned()));
        // An empty workload: its stand-in alone, asked.
        let alone: Vec<Placed> = workload()
            .into_iter()
            .filter(|service| service.unit == "atomos-layers-upper.service")
            .collect();
        let answer = asked_with(&fields, alone, groups.path(), played);
        assert!(
            answer.holds() && answer.detail().contains("each of 1 service, the stand-in"),
            "{answer:?}"
        );
    }

    /// [`workload`], `unit` saying no value: the breaker's drop-in
    /// (`CPUWeight=` empty), which systemd says as `u64::MAX`.
    fn unset(unit: &str) -> Vec<Placed> {
        workload()
            .into_iter()
            .map(|service| Placed {
                value: if service.unit == unit {
                    UNSET
                } else {
                    service.value
                },
                ..service
            })
            .collect()
    }

    /// A partition of the claim broken alone: what it is, the field of the
    /// claim's line asked otherwise where one is, the services the manager
    /// says, the tree's controllers below the workload and the weights of
    /// its two groups ([`tree`]), and the words the claim fails by first.
    struct Broken {
        /// What is broken.
        partition: &'static str,
        /// The field asked otherwise, by its place, and its word.
        field: Option<(usize, &'static str)>,
        /// What the manager says.
        services: Vec<Placed>,
        /// The tree.
        tree: (&'static str, Option<&'static str>, Option<&'static str>),
        /// How the claim's failure begins.
        said: &'static str,
    }

    /// Every partition the test of each field and each reading asks.
    fn broken() -> Vec<Broken> {
        let weighed = ("cpu memory pids", Some("100"), Some("100"));
        let case = |partition, field, services, tree, said| Broken {
            partition,
            field,
            services,
            tree,
            said,
        };
        vec![
            case(
                "the controller off",
                None,
                workload(),
                ("memory pids", Some("100"), Some("100")),
                "workload.slice enables no cpu controller below it, only 'memory pids'",
            ),
            case(
                "another controller asked",
                Some((1, "io")),
                workload(),
                weighed,
                "workload.slice enables no io controller below it, only 'cpu memory pids'",
            ),
            case(
                "the breaker's unit, saying no share",
                None,
                unset("web.service"),
                weighed,
                "web.service's CPUWeight is not set, not 100",
            ),
            case(
                "the breaker's stand-in, saying no share",
                None,
                unset("atomos-layers-upper.service"),
                weighed,
                "atomos-layers-upper.service's CPUWeight is not set, not 100",
            ),
            case(
                "another property asked",
                Some((2, "IOWeight")),
                workload(),
                weighed,
                "atomos-layers-upper.service's IOWeight is not set, not 100",
            ),
            case(
                "another value asked",
                Some((3, "200")),
                workload(),
                weighed,
                "atomos-layers-upper.service's CPUWeight is 100, not 200",
            ),
            case(
                "a group weighed otherwise",
                None,
                workload(),
                ("cpu memory pids", Some("50"), Some("100")),
                "web.service's group /workload.slice/web.service holds cpu.weight '50', not 100",
            ),
            case(
                "another file asked",
                Some((4, "cpu.max")),
                workload(),
                weighed,
                "atomos-layers-upper.service's group /workload.slice/atomos-layers-upper.service's \
                 cpu.max was not read from ",
            ),
            case(
                "the stand-in's group unweighed",
                None,
                workload(),
                ("cpu memory pids", Some("100"), None),
                "atomos-layers-upper.service's group /workload.slice/atomos-layers-upper.service's \
                 cpu.weight was not read from ",
            ),
            case(
                "the stand-in not running",
                None,
                workload()
                    .into_iter()
                    .filter(|service| service.unit != "atomos-layers-upper.service")
                    .collect(),
                weighed,
                "the stand-in atomos-layers-upper.service is not among the services its manager \
                 runs",
            ),
            case(
                "another slice asked, whose group is not there",
                Some((0, "other.slice")),
                workload(),
                weighed,
                "the controllers other.slice enables below it were not read from ",
            ),
        ]
    }

    /// Verifies: REQ-BOOT-271. Technique: partition, each field of the
    /// claim's and each thing it reads broken alone ([`broken`]). Oracle:
    /// specification, decision 0152 §2 as amended 2026-12-31, and the
    /// breaker's drop-in (`CPUWeight=` empty: systemd's `u64::MAX`, said
    /// `not set`).
    #[test]
    fn each_field_and_each_reading_that_disagrees_fails_by_its_own_words() {
        let line = fields();
        let line: Vec<&str> = line.iter().map(String::as_str).collect();
        for Broken {
            partition,
            field,
            services,
            tree: (below, web, upper),
            said,
        } in broken()
        {
            let mut fields = line.clone();
            if let Some((at, word)) = field {
                fields[at] = word;
            }
            let groups = tree(below, web, upper);
            let answer = asked_with(&fields, services, groups.path(), played);
            assert!(answer.fails(), "{partition}: {answer:?}");
            assert!(
                answer.detail().starts_with(said),
                "{partition}: {}",
                answer.detail()
            );
        }
        let weighed = tree("cpu memory pids", Some("100"), Some("100"));
        // A weight found otherwise is said with both values.
        let answer = asked_with(&line, unset("web.service"), weighed.path(), played);
        assert_eq!(answer.values(), Some(("100", "not set")));
        // A manager that cannot be read.
        let answer = asked_with(&line, workload(), weighed.path(), unreachable);
        assert_eq!(
            answer,
            Answer::Failed(
                "the services of workload.slice could not be read of their manager: its manager \
                 could not be reached: refused"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-BOOT-271. Technique: error guessing. Oracle:
    /// specification -- a stand-in that does not start fails the claim and
    /// nothing is read; one that cannot be stopped fails a claim that held,
    /// and never hides one that failed.
    #[test]
    fn a_stand_in_that_does_not_start_or_stop_is_said() {
        let line = fields();
        let line: Vec<&str> = line.iter().map(String::as_str).collect();
        let groups = tree("cpu memory pids", Some("100"), Some("100"));
        FAILING.set(Some("systemd-run --quiet"));
        let answer = asked_with(&line, workload(), groups.path(), played);
        assert!(
            matches!(&answer, Answer::Failed(why) if why.starts_with(
                "the stand-in atomos-layers-upper.service did not start in workload.slice: \
                 systemd-run --quiet --collect"
            )),
            "{answer:?}"
        );
        assert_eq!(
            RAN.take().len(),
            3,
            "stopped, started once and stopped again: nothing read"
        );
        FAILING.set(Some("systemctl stop"));
        let answer = asked_with(&line, workload(), groups.path(), played);
        assert!(
            matches!(&answer, Answer::Failed(why) if why.starts_with(
                "the stand-in atomos-layers-upper.service could not be stopped: systemctl stop"
            )),
            "{answer:?}"
        );
        let answer = asked_with(&line, Vec::new(), groups.path(), played);
        assert!(
            answer
                .detail()
                .starts_with("the stand-in atomos-layers-upper.service is not"),
            "{answer:?}"
        );
        assert!(
            answer.detail().contains(
                "; and the stand-in atomos-layers-upper.service could not be stopped: \
                 systemctl stop"
            ),
            "{answer:?}"
        );
        FAILING.set(None);
        // No stand-in: nothing started or stopped.
        let mut alone = line[..6].to_vec();
        alone[5] = "-";
        let answer = asked_with(&alone, workload(), groups.path(), played);
        assert!(answer.holds(), "{answer:?}");
        assert_eq!(RAN.take(), Vec::<Vec<String>>::new(), "nothing run");
    }

    /// Technique: error guessing, partition of each field. Oracle:
    /// specification, docs/boot/testd.md -- what no claim of the kind can
    /// say is refused before anything is asked.
    #[test]
    fn what_no_claim_can_say_is_refused_before_anything_is_asked() {
        let line = fields();
        let line: Vec<&str> = line.iter().map(String::as_str).collect();
        for (at, field, why) in [
            (0, "workload", "`workload` is no slice's name"),
            (0, "../x.slice", "`../x.slice` is no slice's name"),
            (0, "a--b.slice", "`a--b.slice` is no slice's name"),
            (1, "", "`` is no controller"),
            (2, "CPU-Weight", "`CPU-Weight` is no property of a unit's"),
            (3, "-1", "`-1` is no number a property holds"),
            (
                4,
                "../cpu.weight",
                "`../cpu.weight` is no file of a control group's",
            ),
            (4, "..", "`..` is no file of a control group's"),
            (5, "upper", "`upper` is no service's unit"),
            (5, "../x.service", "`../x.service` is no service's unit"),
            (6, "Slice", "`Slice` is no directive, <name>=<value>"),
            (7, "=100", "`=100` is no directive, <name>=<value>"),
        ] {
            let mut fields = line.clone();
            fields[at] = field;
            SERVICES.set(Vec::new());
            RAN.set(Vec::new());
            let fields: Vec<String> = fields.iter().map(|field| (*field).to_owned()).collect();
            let answer = about_on(
                &fields,
                Machine {
                    placed: unreachable,
                    groups: Path::new("/nonexistent"),
                    run: ran,
                },
            );
            assert_eq!(answer, Answer::Failed(why.to_owned()), "{field}");
            assert_eq!(
                RAN.take(),
                Vec::<Vec<String>>::new(),
                "{field}: nothing run"
            );
        }
        let mut placed_alone = line[..6].to_vec();
        placed_alone[5] = "-";
        placed_alone.push("Slice=workload.slice");
        assert_eq!(
            asked_of(&placed_alone),
            Err("a placement, Slice=workload.slice, is given with no stand-in to place".to_owned())
        );
        assert_eq!(
            asked_of(&line[..5]),
            Err(
                "5 field(s) are no slice, controller, property, value, file and stand-in"
                    .to_owned()
            )
        );
    }

    /// Technique: partition -- the root slice, one of the root's, one
    /// beneath another. Oracle: `systemd.slice(5)`, a slice's dashes
    /// naming the slices it is beneath.
    #[test]
    fn a_slice_s_group_and_the_slices_beneath_it_are_named_by_its_dashes() {
        assert_eq!(slice_group("-.slice"), Ok(String::new()));
        assert_eq!(
            slice_group("workload.slice"),
            Ok("workload.slice".to_owned())
        );
        assert_eq!(
            slice_group("base-network.slice"),
            Ok("base.slice/base-network.slice".to_owned())
        );
        assert_eq!(
            slice_group("a-b-c.slice"),
            Ok("a.slice/a-b.slice/a-b-c.slice".to_owned())
        );
        assert!(beneath("workload.slice", "workload.slice"));
        assert!(beneath("workload.slice", "workload-jobs.slice"));
        assert!(beneath("workload.slice", "workload-jobs-a.slice"));
        assert!(!beneath("workload.slice", "workloads.slice"));
        assert!(!beneath("workload.slice", "workload-.slice"));
        assert!(!beneath("workload.slice", "system.slice"));
        assert!(beneath("-.slice", "system.slice"));
    }

    /// Verifies: REQ-BOOT-271. Technique: partition -- a command that
    /// works, one that fails and one that cannot be started. Oracle:
    /// specification, docs/boot/testd.md -- the stand-in is started and
    /// stopped on the machine, and a command that did not work fails the
    /// claim, saying the command.
    #[test]
    fn a_command_run_on_the_machine_is_said_where_it_does_not_work() {
        assert_eq!(run_here(&["true".to_owned()]), Ok(()));
        let failed = run_here(&["false".to_owned()]);
        assert!(
            matches!(&failed, Err(why) if why.starts_with("false:")),
            "{failed:?}"
        );
        let program = "/nonexistent/atomos-no-such-program";
        let unstarted = run_here(&[program.to_owned()]);
        assert!(
            matches!(&unstarted, Err(why) if why.starts_with(&format!("{program}: "))),
            "{unstarted:?}"
        );
    }
}
