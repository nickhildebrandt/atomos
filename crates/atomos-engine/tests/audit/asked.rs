// SPDX-License-Identifier: Apache-2.0

//! Who asked for a package, and what the rule of the journal makes of a
//! service of it: told where the person alone adds the package, refused
//! where atomos brings it, whoever else asked; and who asked, as the
//! build's plan says.

use atomos_engine::audit;
use atomos_modulekit::rootfs::Rootfs;

use super::{SHIPPED, service, site_unit, unit_files};

/// The units of `thing`, a package a project adds -- `thing-worker`, its
/// errors nowhere; `thing-tray`, a person's, likewise -- and of
/// `thing-common`, what it depends on, its output to a file of its own,
/// listed under `/lib` as Debian's merged `/usr` lays it; `relay`, a
/// module's, depends on `thing-common` too, and `stray`, which nobody
/// asked for, ships a unit that sends its output nowhere where `stray`;
/// `base-tool`, Debian's base, depends on `thing-common` where `based`.
fn things(stray: bool, based: bool) -> Rootfs {
    let quiet = service("StandardError=null\n");
    let mut files = vec![
        (format!("{SHIPPED}/thing-worker.service"), quiet.clone()),
        (
            "/usr/lib/systemd/user/thing-tray.service".to_owned(),
            quiet.clone(),
        ),
        (
            format!("{SHIPPED}/thing-common.service"),
            service("StandardOutput=file:/var/log/thing.log\n"),
        ),
        (
            "/var/lib/dpkg/info/thing:amd64.list".to_owned(),
            format!(
                "/.\n{SHIPPED}/thing-worker.service\n/usr/lib/systemd/user/thing-tray.service\n"
            ),
        ),
        (
            "/var/lib/dpkg/info/thing-common.list".to_owned(),
            "/lib/systemd/system/thing-common.service\n".to_owned(),
        ),
        // Beside the lists, what is no list.
        (
            "/var/lib/dpkg/info/thing.md5sums".to_owned(),
            format!("0  {SHIPPED}/thing-worker.service\n"),
        ),
    ];
    let mut status = vec![
        "Package: thing\nDepends: thing-common (>= 1)".to_owned(),
        "Package: thing-common".to_owned(),
        "Package: relay\nDepends: thing-common".to_owned(),
        format!(
            "Package: base-tool\nPriority: required{}",
            if based { "\nDepends: thing-common" } else { "" }
        ),
    ];
    if stray {
        files.push((format!("{SHIPPED}/stray.service"), quiet));
        files.push((
            "/var/lib/dpkg/info/stray.list".to_owned(),
            format!("{SHIPPED}/stray.service\n"),
        ));
        status.push("Package: stray".to_owned());
    }
    let status = status
        .iter()
        .map(|paragraph| format!("{paragraph}\nStatus: install ok installed\nVersion: 1\n"))
        .collect::<Vec<_>>()
        .join("\n");
    files.push((atomos_debian::status::PATH.to_owned(), status));
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_str()))
        .collect();
    unit_files(&files)
}

/// What the rule of the journal says of `image`, the person having asked
/// for `person` and atomos for `atomos`: the warnings' texts, or the unit
/// it refuses.
fn told(image: &Rootfs, person: &[&str], atomos: &[&str]) -> Result<Vec<String>, String> {
    let asked = audit::Asked {
        person: person.to_vec(),
        atomos: atomos.to_vec(),
    };
    match audit::every_service_logs_to_the_journal(image, &asked) {
        Ok(told) => Ok(told
            .into_iter()
            .map(|warning| {
                assert_eq!(warning.id(), "stream-past-the-journal");
                warning.text
            })
            .collect()),
        Err(audit::Carries::Unlogged { unit, .. }) => Err(unit),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a service of a
/// package the person alone adds -- by the project's `packages`, or as
/// what such a package depends on -- whose stream no journal reads is
/// told, not refused: a warning naming the unit, the stream, the lines,
/// what is lost and the drop-in that mends it, for each manager's units;
/// errors that follow the output are the output's one finding.
/// Technique: scenario, one image with a package, its dependency and a
/// person's unit. Oracle: CONTRIBUTING section 12d as amended on
/// 2026-12-25, and the files of the case.
#[test]
fn a_service_of_a_package_the_person_alone_adds_is_told_not_refused() {
    let common = format!("{SHIPPED}/thing-common.service");
    let worker = format!("{SHIPPED}/thing-worker.service");
    let tray = "/usr/lib/systemd/user/thing-tray.service";
    assert_eq!(
        told(&things(false, false), &["thing"], &[]),
        Ok(vec![
            format!(
                "{common:?} of thing-common, which the project's `packages` brings, sends its \
                 standard output to a file of its own, /var/log/thing.log by \
                 StandardOutput=file:/var/log/thing.log in {common}: what it says there is in no \
                 journal, and the machine's logs and `journalctl -u thing-common.service` hold \
                 none of it. A drop-in /etc/systemd/system/thing-common.service.d/journal.conf \
                 holding `[Service]` and `StandardOutput=journal` sends it to the journal"
            ),
            format!(
                "{worker:?} of thing, which the project's `packages` brings, sends its standard \
                 error nowhere (null) by StandardError=null in {worker}: what it says there is \
                 in no journal, and the machine's logs and `journalctl -u thing-worker.service` \
                 hold none of it. A drop-in /etc/systemd/system/thing-worker.service.d/journal.conf \
                 holding `[Service]` and `StandardError=journal` sends it to the journal"
            ),
            format!(
                "{tray:?} of thing, which the project's `packages` brings, sends its standard \
                 error nowhere (null) by StandardError=null in {tray}: what it says there is in \
                 no journal, and the machine's logs and `journalctl -u thing-tray.service` hold \
                 none of it. A drop-in /etc/systemd/user/thing-tray.service.d/journal.conf \
                 holding `[Service]` and `StandardError=journal` sends it to the journal"
            ),
        ])
    );
    // Nothing to tell where every stream reaches the journal.
    assert_eq!(told(&unit_files(&[]), &["thing"], &[]), Ok(vec![]));
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a service of a
/// package atomos brings is refused, whoever else asked for it -- a
/// module's step by name, what a module's package or Debian's base
/// depends on -- as is one of a package nobody asked for, and a unit no
/// package ships, which atomos wrote: a package that comes both ways is
/// atomos's. Technique: partition by who brings the unit's package (the
/// person and a module by name, the person and a module's dependency, the
/// person and the base, nobody, no package). Oracle: CONTRIBUTING section
/// 12d as amended on 2026-12-25 -- refused, with the drop-in in the
/// module that installs the package.
#[test]
fn a_service_of_a_package_atomos_brings_is_refused_whoever_else_asked() {
    let common = format!("{SHIPPED}/thing-common.service");
    let worker = format!("{SHIPPED}/thing-worker.service");
    for (image, atomos, refused) in [
        (things(false, false), &["thing"][..], &common),
        (things(false, false), &["relay"][..], &common),
        (things(false, true), &[][..], &common),
        (
            things(true, false),
            &[][..],
            &format!("{SHIPPED}/stray.service"),
        ),
    ] {
        assert_eq!(
            told(&image, &["thing"], atomos),
            Err(refused.clone()),
            "{atomos:?}"
        );
    }
    // A package both the project and a module's step name is atomos's,
    // and refused; the project's alone, told.
    let only_worker = unit_files(&[
        (&worker, &service("StandardError=null\n")),
        ("/var/lib/dpkg/info/thing.list", &format!("{worker}\n")),
        (
            atomos_debian::status::PATH,
            "Package: thing\nStatus: install ok installed\nVersion: 1\n",
        ),
    ]);
    assert_eq!(
        told(&only_worker, &["thing"], &["thing"]),
        Err(worker.clone())
    );
    assert_eq!(
        told(&only_worker, &["thing"], &[]).map(|told| told.len()),
        Ok(1)
    );
    let site = site_unit();
    let mut written = vec![(site.as_str(), "[Service]\nStandardOutput=null\n")];
    written.push((atomos_debian::status::PATH, ""));
    assert_eq!(told(&unit_files(&written), &["thing"], &[]), Err(site));
    // A database that does not read is said, not guessed at.
    let unread = unit_files(&[
        (&worker, &service("StandardError=null\n")),
        (atomos_debian::status::PATH, "Package: thing\n"),
    ]);
    assert!(matches!(
        audit::every_service_logs_to_the_journal(&unread, &audit::Asked::default()),
        Err(audit::Carries::Database { .. })
    ));
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: who asked for a
/// package is read from the build's plan -- the project's `packages`, each
/// once, for the person; what every other step installs by name for
/// atomos, a name both ask for among them. Technique: partition by who
/// asks for a name (the person, a module, both), with the boundary of a
/// plan that installs nothing. Oracle: the `packages`
/// module, whose one step installs the project's list, each name once.
#[test]
fn who_asked_for_a_package_is_read_from_the_plan() {
    use atomos_engine::plan::{Plan, Planned};
    use atomos_modulekit::module::ModuleId;
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "packages:\n  - thing\n  - iperf3\n",
    )
    .expect("the case reads");
    let step = |module: &'static str, names: &[&str]| {
        let mut step = atomos_modulekit::step::Step::new(
            ModuleId::new(module),
            "a step",
            atomos_modulekit::limit::Limit::minutes(1),
        );
        step.installs = names.iter().map(|name| (*name).to_owned()).collect();
        Planned {
            step,
            module: ModuleId::new(module),
            key: atomos_engine::keys::Key::root(),
            installs: true,
        }
    };
    let plan = Plan {
        steps: vec![
            step("drivers", &["firmware", "iperf3"]),
            step("packages", &["iperf3", "thing"]),
        ],
    };
    assert_eq!(
        audit::Asked::of(&config, &plan),
        audit::Asked {
            person: vec!["thing", "iperf3"],
            atomos: vec!["firmware", "iperf3"],
        }
    );
    // A plan that installs nothing: the project's list is still the
    // person's, and nothing is atomos's.
    assert_eq!(
        audit::Asked::of(&config, &Plan { steps: vec![] }),
        audit::Asked {
            person: vec!["thing", "iperf3"],
            atomos: vec![],
        }
    );
}
