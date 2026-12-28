// SPDX-License-Identifier: Apache-2.0

//! The rule of a program's last lines: a unit any of whose programs of
//! atomos's ends by itself withholds `JOURNAL_STREAM`, so that what the
//! program says last keeps its unit (M0.472, measurement 0431).

use atomos_engine::audit;
use atomos_modulekit::rootfs::Entry;

use super::{SHIPPED, WRITTEN, unit_files};

/// What the rule of a program's last lines says of a tree of `files`: the
/// unit, the program and the key that runs it, or nothing.
fn unattributable(files: &[(&str, &str)]) -> Option<(String, String, String)> {
    match audit::every_ending_program_keeps_its_unit(&unit_files(files)) {
        Ok(()) => None,
        Err(audit::Carries::Unattributable { unit, program, key }) => Some((unit, program, key)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// A breaker of the rule of a program's last lines: the tree's files, and
/// the unit and the key the rule names.
type Breaker<'a> = (Vec<(&'a str, String)>, &'a str, &'a str);

/// Holds each of `breakers` refused by the rule of a program's last lines,
/// naming the unit, `ours` and the key, and saying what withholds the
/// variable; and let through once a drop-in of the machine's withholds it
/// last.
fn refused_and_mended(ours: &str, breakers: &[Breaker<'_>]) {
    for (files, unit, key) in breakers {
        let tree: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, contents)| (*path, contents.as_str()))
            .collect();
        assert_eq!(
            unattributable(&tree),
            Some(((*unit).to_owned(), ours.to_owned(), (*key).to_owned())),
            "{files:?}"
        );
        let refused = audit::every_ending_program_keeps_its_unit(&unit_files(&tree))
            .expect_err("refused")
            .to_string();
        assert!(
            refused.contains("UnsetEnvironment=JOURNAL_STREAM"),
            "{refused}"
        );
        assert!(refused.contains("decision 0256"), "{refused}");
        let unit_name = unit.rsplit('/').next().unwrap_or_default();
        let mend = format!("{WRITTEN}/{unit_name}.d/99-stream.conf");
        let mut mended = tree.clone();
        mended.push((&mend, "[Service]\nUnsetEnvironment=JOURNAL_STREAM\n"));
        assert_eq!(unattributable(&mended), None, "{files:?}");
    }
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection -- a
/// breaker for each way a unit's own process of atomos's ends by itself,
/// with the variable that names the stream to journald left in the unit:
/// the program of a oneshot, an instance for one connection -- its socket
/// accepting by its own file or by a drop-in --, and the variable withheld
/// and then taken back by a later drop-in. Oracle: systemd.service(5),
/// systemd.socket(5) and
/// systemd.exec(5) (`UnsetEnvironment=`, its empty assignment resetting
/// the list), and decision 0256 as amended 2026-12-26.
#[test]
fn a_unit_whose_ending_program_of_atomos_s_may_say_its_lines_natively_is_refused() {
    let ours = "/usr/lib/atomos/atomos-update";
    let oneshot = format!("{WRITTEN}/atomos-update-hardware.service");
    let template = format!("{WRITTEN}/atomos-update-report@.service");
    let socket = format!("{WRITTEN}/atomos-update-report.socket");
    let accepting = format!("{WRITTEN}/atomos-update-report.socket.d/20-accept.conf");
    let later = format!("{WRITTEN}/atomos-update-hardware.service.d/90-later.conf");
    let program = |key: &str| format!("{key}={ours} hardware\n");
    let instance = (
        template.as_str(),
        format!("[Service]\nType=simple\n{}", program("ExecStart")),
    );
    refused_and_mended(
        ours,
        &[
            (
                vec![(
                    oneshot.as_str(),
                    format!("[Service]\nType=oneshot\n{}", program("ExecStart")),
                )],
                oneshot.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    instance.clone(),
                    (
                        socket.as_str(),
                        "[Socket]\nListenStream=9\nAccept=yes\n".to_owned(),
                    ),
                ],
                template.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    instance.clone(),
                    (
                        socket.as_str(),
                        "[Socket]\nListenStream=9\nAccept=no\n".to_owned(),
                    ),
                    (accepting.as_str(), "[Socket]\nAccept=yes\n".to_owned()),
                ],
                template.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    (
                        oneshot.as_str(),
                        format!(
                            "[Service]\nType=oneshot\nUnsetEnvironment=JOURNAL_STREAM\n{}",
                            program("ExecStart")
                        ),
                    ),
                    (later.as_str(), "[Service]\nUnsetEnvironment=\n".to_owned()),
                ],
                oneshot.as_str(),
                "ExecStart",
            ),
        ],
    );
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection -- a
/// breaker for each key a command beside a serving program is run by, each
/// alone: what decides whether it runs, before it, after its start, its
/// reload, its stop and after its stop (systemd.service(5), "Command
/// lines"; `ExecStopPre` is a socket's, whose commands the rule does not
/// read). Oracle: systemd.exec(5) -- one environment for every process of
/// the unit -- and decision 0256 as amended 2026-12-26.
#[test]
fn a_command_of_atomos_s_beside_a_serving_program_is_refused_by_every_key() {
    let ours = "/usr/lib/atomos/atomos-ingress";
    let serving = format!("{WRITTEN}/atomos-ingress-clients.service");
    let keys = [
        "ExecCondition",
        "ExecStartPre",
        "ExecStartPost",
        "ExecReload",
        "ExecStop",
        "ExecStopPost",
    ];
    let breakers: Vec<Breaker<'_>> = keys
        .iter()
        .map(|key| {
            (
                vec![(
                    serving.as_str(),
                    format!(
                        "[Service]\nType=notify\nExecStart=/usr/bin/worker serve\n{key}={ours} unload\n"
                    ),
                )],
                serving.as_str(),
                *key,
            )
        })
        .collect();
    refused_and_mended(ours, &breakers);
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection -- a
/// breaker for each way another unit makes a process of atomos's one that
/// ends: a timer that starts the service by its own name or by `Unit=` --
/// in its file or in a drop-in --, and a package's oneshot under a drop-in
/// of the machine's that adds the command. Oracle: systemd.timer(5),
/// systemd.unit(5) (drop-ins) and decision 0256 as amended 2026-12-26.
#[test]
fn a_unit_another_unit_makes_one_that_ends_is_refused_with_the_variable_left() {
    let ours = "/usr/lib/atomos/atomos-update";
    let fetching = format!("{WRITTEN}/atomos-feeds.service");
    let its_timer = format!("{WRITTEN}/atomos-feeds.timer");
    let another = format!("{SHIPPED}/atomos-fetch-now.timer");
    let naming = format!("{WRITTEN}/atomos-fetch-now.timer.d/20-unit.conf");
    let packaged = format!("{SHIPPED}/sshd-keygen.service");
    let drop_in = format!("{WRITTEN}/sshd-keygen.service.d/20-atomos.conf");
    let program = |key: &str| format!("{key}={ours} hardware\n");
    let fetcher = (
        fetching.as_str(),
        format!("[Service]\nType=exec\n{}", program("ExecStart")),
    );
    refused_and_mended(
        ours,
        &[
            (
                vec![
                    fetcher.clone(),
                    (its_timer.as_str(), "[Timer]\nOnCalendar=daily\n".to_owned()),
                ],
                fetching.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    fetcher.clone(),
                    (
                        another.as_str(),
                        "[Timer]\nOnCalendar=daily\nUnit = atomos-feeds.service\n".to_owned(),
                    ),
                ],
                fetching.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    fetcher.clone(),
                    (
                        another.as_str(),
                        "[Timer]\nOnCalendar=daily\nUnit=atomos-fetch-now.service\n".to_owned(),
                    ),
                    (
                        naming.as_str(),
                        "[Timer]\nUnit=atomos-feeds.service\n".to_owned(),
                    ),
                ],
                fetching.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    (
                        packaged.as_str(),
                        "[Service]\nType=oneshot\nExecStart=/usr/bin/ssh-keygen -A\n".to_owned(),
                    ),
                    (
                        drop_in.as_str(),
                        format!("[Service]\n{}", program("ExecStartPost")),
                    ),
                ],
                packaged.as_str(),
                "ExecStartPost",
            ),
        ],
    );
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: equivalence partitioning
/// over what the rule passes: a serving program of atomos's, which says
/// its entries natively with their fields; a oneshot of a program not
/// atomos's; a template whose socket does not accept, and a command a
/// later drop-in takes back. Oracle: systemd.service(5) (an empty
/// `ExecStart=` resets the list) and systemd.socket(5) (`Accept=no` hands
/// every connection to one service).
#[test]
fn a_unit_whose_programs_of_atomos_s_serve_or_whose_ending_programs_are_another_s_passes() {
    let ours = "/usr/lib/atomos/atomos-node";
    let serving = format!("{WRITTEN}/atomos-node.service");
    let foreign = format!("{WRITTEN}/atomos-zfs-arc.service");
    let template = format!("{WRITTEN}/atomos-thing@.service");
    let socket = format!("{WRITTEN}/atomos-thing.socket");
    let packaged = format!("{SHIPPED}/console-setup.service");
    let drop_in = format!("{WRITTEN}/console-setup.service.d/20-atomos.conf");
    for tree in [
        vec![(
            serving.as_str(),
            format!("[Service]\nType=notify\nExecStart={ours} serve\n"),
        )],
        vec![(
            foreign.as_str(),
            "[Service]\nType=oneshot\nExecStart=/usr/sbin/zpool status\n".to_owned(),
        )],
        vec![
            (
                template.as_str(),
                format!("[Service]\nType=simple\nExecStart={ours} serve\n"),
            ),
            (
                socket.as_str(),
                "[Socket]\nListenStream=9\nAccept=no\n".to_owned(),
            ),
        ],
        vec![
            (
                packaged.as_str(),
                format!("[Service]\nType=oneshot\nExecStart={ours} serve\n"),
            ),
            (
                drop_in.as_str(),
                "[Service]\nExecStart=\nExecStart=/bin/setupcon --save\n".to_owned(),
            ),
        ],
    ] {
        let files: Vec<(&str, &str)> = tree
            .iter()
            .map(|(path, contents)| (*path, contents.as_str()))
            .collect();
        assert_eq!(unattributable(&files), None, "{tree:?}");
    }
    // A package's socket masked by the machine accepts nothing, and a
    // package's timer masked starts nothing; a link enabling a timer is no
    // timer of its own.
    let timed = format!("{WRITTEN}/atomos-thing.service");
    let mut masked = unit_files(&[
        (
            template.as_str(),
            &format!("[Service]\nType=simple\nExecStart={ours} serve\n"),
        ),
        (
            timed.as_str(),
            &format!("[Service]\nType=exec\nExecStart={ours} serve\n"),
        ),
        (
            &format!("{SHIPPED}/atomos-thing.socket"),
            "[Socket]\nListenStream=9\nAccept=yes\n",
        ),
        (
            &format!("{SHIPPED}/atomos-thing.timer"),
            "[Timer]\nOnCalendar=daily\n",
        ),
    ]);
    // Masked and enabled as the machine's directory says so, laid as a
    // package's tooling lays it: only the unit builder writes there.
    for (path, target) in [
        (socket.clone(), "/dev/null"),
        (format!("{WRITTEN}/atomos-thing.timer"), "/dev/null"),
        (
            format!("{WRITTEN}/timers.target.wants/atomos-thing.timer"),
            "../atomos-thing.timer",
        ),
    ] {
        masked
            .undergo(
                &[],
                vec![(
                    path.trim_start_matches('/').to_owned(),
                    Entry::symlink(target),
                )],
            )
            .expect("laid as a package lays it");
    }
    assert!(audit::every_ending_program_keeps_its_unit(&masked).is_ok());
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection: a
/// template whose socket, a package's, accepts each connection: the
/// machine's directory is read first, the package's after it. Oracle:
/// systemd.unit(5)'s unit search path.
#[test]
fn an_instance_of_a_package_s_socket_that_accepts_is_one_that_ends() {
    let ours = "/usr/lib/atomos/atomos-update";
    let template = format!("{WRITTEN}/atomos-update-receive@.service");
    let tree = unit_files(&[
        (
            template.as_str(),
            &format!("[Service]\nType=simple\nExecStart={ours} receive\n"),
        ),
        (
            &format!("{SHIPPED}/atomos-update-receive.socket"),
            "[Socket]\nListenStream=9\nAccept=yes\n",
        ),
    ]);
    assert!(matches!(
        audit::every_ending_program_keeps_its_unit(&tree),
        Err(audit::Carries::Unattributable { unit, .. }) if unit == template
    ));
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection: the
/// oneshot of the updater, its program in the image, with the variable
/// left in it -- the build refuses the image. Oracle: decision 0256 as
/// amended 2026-12-26.
#[test]
fn a_build_refuses_an_image_whose_oneshot_of_atomos_s_may_lose_its_last_lines() {
    let ours = "/usr/lib/atomos/atomos-update";
    let unit = format!("{WRITTEN}/atomos-update-hardware.service");
    let mut image = unit_files(&[(
        unit.as_str(),
        // Stopped by SIGKILL, as the updater's units are (measurement
        // 0358): refused for the variable alone.
        &format!(
            "[Service]\nType=oneshot\nPrivatePIDs=yes\nKillSignal=SIGKILL\nExecStart={ours} hardware\n"
        ),
    )]);
    image.put(ours, Entry::file("", 0o755)).expect("written");
    match audit::fit_to_ship(&image) {
        Err(audit::Carries::Unattributable { unit: named, .. }) => assert_eq!(named, unit),
        other => panic!(
            "not refused as unattributable: {}",
            other
                .err()
                .map_or_else(String::new, |error| error.to_string())
        ),
    }
}
