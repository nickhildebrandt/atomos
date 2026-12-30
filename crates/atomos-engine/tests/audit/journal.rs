// SPDX-License-Identifier: Apache-2.0

//! The rule of the journal (STD-DIAG-04): every service's standard output
//! and standard error reach the journal, or are the stream its input is;
//! a unit of a package the person alone added is told, not refused.

use atomos_engine::audit::{self, Unread};
use atomos_modulekit::rootfs::Rootfs;

use super::{SHIPPED, WRITTEN, unit_files};

/// What the rule of the journal says of a tree of `files`, which no
/// package ships: the unit, the stream and where it leads, or nothing.
fn unlogged(files: &[(&str, &str)]) -> Option<(String, &'static str, Unread)> {
    match audit::every_service_logs_to_the_journal(&unit_files(files), &audit::Asked::default()) {
        Ok(told) => {
            assert_eq!(told, [], "a unit no package ships is atomos's own");
            None
        }
        Err(audit::Carries::Unlogged {
            unit, stream, lead, ..
        }) => Some((unit, stream, lead)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// A service unit whose `[Service]` section holds `lines`.
fn service(lines: &str) -> String {
    format!("[Unit]\nDescription=x\n\n[Service]\nExecStart=/usr/bin/true\n{lines}")
}

/// The machine's unit every case of the rule of the journal is about.
fn site_unit() -> String {
    format!("{WRITTEN}/site.service")
}

/// What the rule of the journal says of `site.service`, written for the
/// machine with `lines` in its `[Service]` section, beside `files`.
fn site_with(lines: &str, files: &[(&str, &str)]) -> Option<(String, &'static str, Unread)> {
    let (site, unit) = (site_unit(), service(lines));
    let mut tree = vec![(site.as_str(), unit.as_str())];
    tree.extend(files.iter().copied());
    unlogged(&tree)
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04 (CONTRIBUTING section 12d:
/// everything an atomos machine runs logs to the journal). Requirement: a
/// service whose two streams reach the journal, or are the stream its
/// input is, is let through. Technique: partition -- by where each stream
/// is said to lead (the journal's six names, a terminal, a connection, a
/// file), by where it is unsaid or `inherit` and by the input (nothing, a
/// unit's text, a file, a terminal of each of its three names, a socket, a
/// named descriptor), with the boundary of a file's path that is relative
/// once its specifiers are resolved, or holds one systemd does not know.
/// Oracle: systemd.exec(5) and systemd's `service_fix_stdio` -- an output
/// that is unsaid or `inherit` beside an input that is no stream both ways
/// is `DefaultStandardOutput=` (`journal`); beside a terminal or a
/// connection it is that stream; errors that inherit lead where the output
/// does -- and `config_parse_exec_output`, which ignores a path that is
/// not absolute once resolved.
#[test]
fn a_service_whose_streams_the_journal_reads_or_a_conversation_carries_is_let_through() {
    let mut cases = vec![
        String::new(),
        "StandardOutput=inherit\n".to_owned(),
        "StandardOutput=inherit\nStandardError=inherit\n".to_owned(),
        "StandardInputText=hello\nStandardOutput=inherit\n".to_owned(),
        "StandardInput=data\nStandardInputData=aGVsbG8=\nStandardOutput=inherit\n".to_owned(),
        "StandardInput=file:/etc/site.conf\nStandardOutput=inherit\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=file:log\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=file:%n.log\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=file:%Q/x\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=append:/var/log/%Q\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=append:\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=fd:\n".to_owned(),
        "StandardInput=tty\nStandardInput=fd:\nStandardInput=keyboard\nStandardOutput=tty\n"
            .to_owned(),
    ];
    for journal in [
        "journal",
        "journal+console",
        "kmsg",
        "kmsg+console",
        "syslog",
        "syslog+console",
    ] {
        cases.push(format!("StandardOutput={journal}\n"));
        cases.push(format!("StandardError={journal}\n"));
        cases.push(format!("StandardOutput={journal}\nStandardError=inherit\n"));
    }
    for terminal in ["tty", "tty-force", "tty-fail"] {
        cases.push(format!("StandardInput={terminal}\n"));
        cases.push(format!(
            "StandardInput={terminal}\nStandardOutput=tty\nStandardError=journal\n"
        ));
    }
    for (input, output) in [
        ("socket", "socket"),
        ("fd", "fd:stdin"),
        ("fd:answers", "fd:answers"),
    ] {
        cases.push(format!("StandardInput={input}\n"));
        cases.push(format!(
            "StandardInput={input}\nStandardOutput={output}\nStandardError=journal\n"
        ));
        cases.push(format!("StandardInput={input}\nStandardOutput=journal\n"));
    }
    for lines in &cases {
        assert_eq!(site_with(lines, &[]), None, "{lines}");
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a service is refused
/// where either stream leads where no journal reads it -- nowhere, to a
/// file of its own, to a terminal or a connection its input is not --
/// named by its unit, its stream and the lead, the output before the
/// error. Technique: partition by lead and by stream, with the boundary
/// of a connection by another name. Oracle: systemd.exec(5) -- `fd` alone
/// names the stream's own descriptor (`stdin`, `stdout`, `stderr`).
#[test]
fn a_stream_no_journal_reads_is_refused_naming_where_it_leads() {
    let output = "standard output";
    let error = "standard error";
    let file = |path: &str| Unread::File(path.to_owned());
    for (lines, stream, lead) in [
        ("StandardOutput=null\n", output, Unread::Nowhere),
        ("StandardError=null\n", error, Unread::Nowhere),
        (
            "StandardOutput=null\nStandardError=journal\n",
            output,
            Unread::Nowhere,
        ),
        (
            "StandardOutput=file:/var/log/site.log\n",
            output,
            file("/var/log/site.log"),
        ),
        (
            "StandardError=append:/var/log/site.err\n",
            error,
            file("/var/log/site.err"),
        ),
        (
            "StandardOutput=truncate:/run/site.out\n",
            output,
            file("/run/site.out"),
        ),
        (
            "StandardInput=file:/etc/site.conf\nStandardOutput=file:/var/log/site.log\n",
            output,
            file("/var/log/site.log"),
        ),
        // A file is no conversation, even the one its input is.
        (
            "StandardInput=file:/run/site.sock\nStandardOutput=file:/run/site.sock\n\
             StandardError=journal\n",
            output,
            file("/run/site.sock"),
        ),
        (
            "StandardInput=file:/var/log/app.log\nStandardOutput=append:/var/log/app.log\n",
            output,
            file("/var/log/app.log"),
        ),
        // A `%` that ends the path stays one, as systemd's walk of
        // specifiers keeps it (`specifier_printf`): a file all the same.
        (
            "StandardOutput=append:/var/log/%\n",
            output,
            file("/var/log/%"),
        ),
        ("StandardOutput=tty\n", output, Unread::Terminal),
        (
            "StandardInput=socket\nStandardError=tty\n",
            error,
            Unread::Terminal,
        ),
        ("StandardOutput=socket\n", output, Unread::Connection),
        (
            "StandardInput=tty\nStandardError=fd:answers\n",
            error,
            Unread::Connection,
        ),
        (
            "StandardInput=fd:questions\nStandardOutput=fd:answers\n",
            output,
            Unread::Connection,
        ),
        (
            "StandardInput=socket\nStandardOutput=fd:socket\n",
            output,
            Unread::Connection,
        ),
        (
            "StandardInput=fd\nStandardOutput=fd\n",
            output,
            Unread::Connection,
        ),
    ] {
        assert_eq!(
            site_with(lines, &[]),
            Some((site_unit(), stream, lead)),
            "{lines}"
        );
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the refusal says what
/// it found as a person reads it. Technique: partition by lead. Oracle:
/// the lead's own words.
#[test]
fn where_a_stream_leads_is_said_in_words() {
    for (lead, words) in [
        (Unread::Nowhere, "nowhere (null)"),
        (
            Unread::File("/var/log/site.log".to_owned()),
            "to a file of its own, /var/log/site.log",
        ),
        (Unread::Terminal, "to a terminal its standard input is not"),
        (
            Unread::Connection,
            "to a connection its standard input is not",
        ),
    ] {
        assert_eq!(lead.to_string(), words);
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a service's streams
/// are read as systemd reads its unit -- the last assignment that names a
/// lead, of the unit's file and every drop-in over it, the drop-in of the
/// directory that takes precedence before another's of the same name, a
/// unit of a directory that takes precedence before another's of the same
/// name, a template among them. Technique: state transition over the
/// assignments in the order systemd reads them. Oracle: systemd.unit(5)'s
/// unit load path and drop-ins, and systemd's `config_parse_exec_output`,
/// which ignores a value it cannot read -- an empty one, a file by a
/// relative path -- and keeps the one before it.
#[test]
fn a_service_s_streams_are_the_last_its_unit_and_drop_ins_say() {
    let packaged = format!("{SHIPPED}/thing-worker.service");
    let template = format!("{SHIPPED}/thing-receive@.service");
    let nowhere = Some((packaged.clone(), "standard output", Unread::Nowhere));
    let quiet = service("StandardOutput=null\n");
    let said = service("StandardOutput=journal\n");
    for (drop_in, contents, expected) in [
        (
            "thing-worker.service.d/50-log.conf",
            "[Service]\nStandardOutput=journal\n",
            None,
        ),
        (
            "thing-.service.d/50-log.conf",
            "[Service]\nStandardOutput=kmsg\n",
            None,
        ),
        (
            "service.d/50-log.conf",
            "[Service]\nStandardOutput=journal+console\n",
            None,
        ),
        (
            "thing-worker.service.d/50-log.conf",
            "[Service]\nStandardOutput=\n",
            nowhere.clone(),
        ),
        (
            "thing-worker.service.d/50-log.conf",
            "[Service]\nStandardOutput=loudly\n",
            nowhere.clone(),
        ),
        (
            "thing-worker.service.d/50-log.conf",
            "[Unit]\nStandardOutput=journal\n",
            nowhere.clone(),
        ),
    ] {
        let found = unlogged(&[
            (&packaged, &quiet),
            (&format!("{WRITTEN}/{drop_in}"), contents),
        ]);
        assert_eq!(found, expected, "{drop_in}: {contents}");
    }
    // The machine's drop-in of a name takes the place of a package's.
    assert_eq!(
        unlogged(&[
            (&packaged, &quiet),
            (
                &format!("{SHIPPED}/thing-worker.service.d/50-log.conf"),
                "[Service]\nStandardOutput=journal\n"
            ),
            (
                &format!("{WRITTEN}/thing-worker.service.d/50-log.conf"),
                "[Service]\nStandardOutput=null\n"
            ),
        ]),
        nowhere
    );
    // A drop-in that says nowhere after a unit that said the journal.
    assert_eq!(
        unlogged(&[
            (&packaged, &said),
            (
                &format!("{WRITTEN}/thing-worker.service.d/90-quiet.conf"),
                "[Service]\nStandardOutput=null\n"
            ),
        ]),
        nowhere
    );
    // A template is read as each of its instances will be.
    assert_eq!(
        unlogged(&[(
            &template,
            &service("StandardInput=socket\nStandardError=file:/tmp/e\n")
        )]),
        Some((
            template.clone(),
            "standard error",
            Unread::File("/tmp/e".to_owned())
        ))
    );
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: of units of one name,
/// the one in the directory that takes precedence is the one read, and a
/// unit any directory of the manager alone holds is read. Technique:
/// partition by directory of the machine's manager's search path. Oracle:
/// systemd.unit(5), "Unit File Load Path".
#[test]
fn of_units_of_one_name_the_one_in_the_directory_that_takes_precedence_is_read() {
    let packaged = format!("{SHIPPED}/thing-worker.service");
    let quiet = service("StandardOutput=null\n");
    let said = service("StandardOutput=journal\n");
    // A unit of a directory that takes precedence over a package's is the
    // one read; one that alone holds its name is read wherever it is.
    for (path, unit, expected) in [
        (
            "/etc/systemd/system.control/thing-worker.service",
            said.as_str(),
            None,
        ),
        (
            "/usr/local/lib/systemd/system/thing-worker.service",
            said.as_str(),
            None,
        ),
        (
            "/etc/systemd/system.attached/thing-worker.service",
            said.as_str(),
            None,
        ),
    ] {
        assert_eq!(
            unlogged(&[(&packaged, &quiet), (path, unit)]),
            expected,
            "{path}"
        );
    }
    for path in [
        "/etc/systemd/system.control/thing-worker.service",
        "/usr/local/lib/systemd/system/thing-worker.service",
    ] {
        assert_eq!(
            unlogged(&[(&packaged, &said), (path, &quiet)]),
            Some((path.to_owned(), "standard output", Unread::Nowhere)),
            "{path}"
        );
    }
    assert_eq!(
        unlogged(&[
            (&packaged, &said),
            ("/lib/systemd/system/thing-worker.service", &quiet)
        ]),
        None
    );
    let local = "/usr/local/lib/systemd/system/local.service";
    assert_eq!(
        unlogged(&[(local, &quiet)]),
        Some((local.to_owned(), "standard output", Unread::Nowhere))
    );
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: what a unit leaves
/// to its manager is judged by the manager's defaults as the image
/// configures them -- a package that changes `DefaultStandardOutput=`
/// changes every unit that says nothing -- and only where systemd takes
/// them: errors the manager's default only where the output is left to
/// it too and the input is no stream both ways. Technique: partition by
/// where the setting is (its main file in /etc or in /usr/lib, a drop-in),
/// by the section, by the value (a lead, `inherit`, and a connection or a
/// file, which the manager may not name) and by what the unit says beside
/// it. Oracle: systemd-system.conf(5), and systemd's `service_fix_stdio`
/// and `setup_output` -- output that still inherits from nothing is
/// `/dev/null` for the machine's manager.
#[test]
fn what_a_unit_leaves_unsaid_is_the_manager_s_default_as_the_image_sets_it() {
    let output = Some((site_unit(), "standard output", Unread::Nowhere));
    let error = Some((site_unit(), "standard error", Unread::Nowhere));
    for (lines, path, text, expected) in [
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=null\n",
            output.clone(),
        ),
        (
            "",
            "/usr/lib/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=null\n",
            output.clone(),
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardError=null\n",
            error.clone(),
        ),
        (
            "StandardOutput=journal\n",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardError=null\n",
            None,
        ),
        (
            "StandardInput=socket\n",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardError=null\n",
            None,
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=inherit\n",
            output.clone(),
        ),
        (
            "StandardInput=tty\n",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=null\nDefaultStandardError=null\n",
            None,
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=file:/var/log/all\n",
            None,
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=socket\n",
            None,
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Journal]\nDefaultStandardOutput=null\n",
            None,
        ),
        (
            "StandardOutput=journal\nStandardError=journal\n",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=null\nDefaultStandardError=null\n",
            None,
        ),
        (
            "",
            "/usr/lib/systemd/system.conf.d/50-quiet.conf",
            "[Manager]\nDefaultStandardOutput=null\n",
            output.clone(),
        ),
        (
            "",
            "/usr/local/lib/systemd/system.conf.d/50-quiet.conf",
            "[Manager]\nDefaultStandardOutput=null\n",
            output.clone(),
        ),
    ] {
        assert_eq!(
            site_with(lines, &[(path, text)]),
            expected,
            "{lines} {path}: {text}"
        );
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: where the manager
/// leaves output to inherit, a service's output is the file its input is,
/// a file of its own the journal does not read, and refused for it.
/// Technique: partition by what the unit says of its errors. Oracle:
/// systemd's `setup_output` -- output that inherits from a file input is
/// that file -- and `service_fix_stdio`, which holds a file no stream both
/// ways.
#[test]
fn output_inherited_from_a_file_input_is_that_file_and_refused() {
    let inherit = [(
        "/etc/systemd/system.conf",
        "[Manager]\nDefaultStandardOutput=inherit\n",
    )];
    let file = Unread::File("/run/site.sock".to_owned());
    assert_eq!(
        site_with("StandardInput=file:/run/site.sock\n", &inherit),
        Some((site_unit(), "standard output", file.clone()))
    );
    assert_eq!(
        site_with(
            "StandardInput=file:/run/site.sock\nStandardError=journal\n",
            &inherit
        ),
        Some((site_unit(), "standard output", file))
    );
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a file's path is
/// judged once its specifiers are resolved, so a file of its own named by
/// a directory's specifier is refused as one named by its path -- the
/// machine's manager's by the path the image determines, a person's as
/// written. Technique: partition by specifier (the log, runtime, state,
/// cache and configuration directories, a unit's name in an absolute
/// path), by stream, input and manager. Oracle: systemd.unit(5),
/// "Specifiers", and systemd's `config_parse_exec_output` and
/// `config_parse_exec_input` -- `unit_path_printf`, then
/// `PATH_CHECK_ABSOLUTE`.
#[test]
fn a_file_named_by_its_specifiers_is_a_file_of_its_own() {
    let output = "standard output";
    let error = "standard error";
    let file = |path: &str| Unread::File(path.to_owned());
    for (lines, stream, lead) in [
        (
            "StandardOutput=append:%L/app.log\n",
            output,
            file("/var/log/app.log"),
        ),
        (
            "StandardError=file:%t/site/err\n",
            error,
            file("/run/site/err"),
        ),
        (
            "StandardOutput=truncate:%S/site/out\n",
            output,
            file("/var/lib/site/out"),
        ),
        (
            "StandardOutput=file:%C/site.out\n",
            output,
            file("/var/cache/site.out"),
        ),
        (
            "StandardOutput=file:/var/log/%n.log\n",
            output,
            file("/var/log/site.service.log"),
        ),
        (
            "StandardOutput=journal\nStandardOutput=file:%E/site.out\n",
            output,
            file("/etc/site.out"),
        ),
    ] {
        assert_eq!(
            site_with(lines, &[]),
            Some((site_unit(), stream, lead)),
            "{lines}"
        );
    }
    // An input by a specifier is the file output inherits.
    assert_eq!(
        site_with(
            "StandardInput=file:%S/site/in\nStandardError=journal\n",
            &[(
                "/etc/systemd/system.conf",
                "[Manager]\nDefaultStandardOutput=inherit\n"
            )]
        ),
        Some((site_unit(), output, file("/var/lib/site/in")))
    );
    // A person's manager determines its directories on the machine alone:
    // the path is said as written.
    let user = "/usr/lib/systemd/user/alarms.service";
    for (value, said) in [
        ("append:%L/alarms.log", "%L/alarms.log"),
        ("file:%h/alarms.err", "%h/alarms.err"),
        ("file:/tmp/%i.err", "/tmp/%i.err"),
    ] {
        assert_eq!(
            unlogged(&[(user, &service(&format!("StandardError={value}\n")))]),
            Some((user.to_owned(), error, file(said))),
            "{value}"
        );
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the manager's
/// configuration is read as systemd reads it -- its file, the first found
/// of /etc's and /usr/lib's, then its drop-ins by name, the one of the
/// directory that takes precedence before another's of the same name, only
/// `.conf` files directly in the directory. Technique: state transition
/// over the files in the order systemd reads them. Oracle:
/// systemd-system.conf(5), "Configuration Directories and Precedence".
#[test]
fn the_manager_s_configuration_is_read_in_systemd_s_order() {
    let output = Some((site_unit(), "standard output", Unread::Nowhere));
    let null = "[Manager]\nDefaultStandardOutput=null\n";
    let journal = "[Manager]\nDefaultStandardOutput=journal\n";
    for (files, expected) in [
        (
            vec![
                (
                    "/etc/systemd/system.conf",
                    "[Manager]\n#DefaultStandardOutput=journal\n",
                ),
                ("/usr/lib/systemd/system.conf", null),
            ],
            None,
        ),
        (
            vec![
                ("/usr/lib/systemd/system.conf.d/50-quiet.conf", null),
                ("/etc/systemd/system.conf.d/50-quiet.conf", journal),
            ],
            None,
        ),
        (
            vec![
                ("/etc/systemd/system.conf.d/10-quiet.conf", null),
                ("/usr/lib/systemd/system.conf.d/20-said.conf", journal),
            ],
            None,
        ),
        (
            vec![
                ("/etc/systemd/system.conf", journal),
                ("/etc/systemd/system.conf.d/90-quiet.conf", null),
                ("/etc/systemd/system.conf.d/notes.txt", journal),
                ("/etc/systemd/system.conf.d/deeper/a.conf", journal),
            ],
            output,
        ),
    ] {
        assert_eq!(site_with("", &files), expected, "{files:?}");
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the journal's own
/// daemon, whose words cannot go through itself, is the one service the
/// rule is about rather than for -- the machine's journal and a
/// namespace's, by the names of their units, for a stream that goes
/// nowhere and no other lead -- and a unit beside it, of a similar name,
/// is held to it. Technique: partition by unit name, with the boundary of
/// a name that shares the daemon's prefix, and by lead. Oracle: systemd's
/// `systemd-journald.service` and `systemd-journald@.service`, which send
/// their streams nowhere and log to the kernel's buffer
/// (systemd-journald.service(8)); measured on a desktop image of
/// 2026-12-24, whose journald unit says `StandardOutput=null`.
#[test]
fn the_journal_s_own_daemon_is_what_the_rule_is_about_and_no_unit_beside_it() {
    let quiet = service("StandardOutput=null\n");
    for name in ["systemd-journald.service", "systemd-journald@.service"] {
        assert_eq!(
            unlogged(&[(&format!("{SHIPPED}/{name}"), &quiet)]),
            None,
            "{name}"
        );
    }
    for name in [
        "systemd-journal-flush.service",
        "systemd-journald-audit.service",
    ] {
        let unit = format!("{SHIPPED}/{name}");
        assert_eq!(
            unlogged(&[(&unit, &quiet)]),
            Some((unit.clone(), "standard output", Unread::Nowhere)),
            "{name}"
        );
    }
    // Its words that go nowhere, and no other lead: a file of its own is
    // as refused for it as for any other, said by a drop-in of the machine.
    let journald = format!("{SHIPPED}/systemd-journald.service");
    for (drop_in, lead) in [
        (
            "StandardError=file:/var/log/j\n",
            Unread::File("/var/log/j".to_owned()),
        ),
        ("StandardError=tty\n", Unread::Terminal),
    ] {
        assert_eq!(
            unlogged(&[
                (&journald, &quiet),
                (
                    &format!("{WRITTEN}/systemd-journald.service.d/50-log.conf"),
                    &format!("[Service]\n{drop_in}")
                ),
            ]),
            Some((journald.clone(), "standard error", lead)),
            "{drop_in}"
        );
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a person's services
/// are held to the journal as the machine's are, read from the person's
/// manager's own directories and with its own defaults -- `user.conf`,
/// never `system.conf` -- and the machine's are named first. Technique:
/// partition by manager (the machine's, a person's), by where a unit is
/// (each directory of the person's manager) and by which manager's
/// configuration changes a default. Oracle: systemd.unit(5)'s user unit
/// load path, systemd-user.conf(5), and systemd's `setup_output` -- output
/// that inherits from nothing, for a process the person's manager starts,
/// is the manager's own, the journal its unit gives it.
#[test]
fn a_person_s_services_are_held_to_the_journal_with_their_manager_s_defaults() {
    let user = "/usr/lib/systemd/user/alarms.service";
    let plain = service("");
    let quiet = service("StandardError=null\n");
    let nowhere = |unit: &str, stream| Some((unit.to_owned(), stream, Unread::Nowhere));
    assert_eq!(unlogged(&[(user, &plain)]), None);
    for directory in [
        "/etc/xdg/systemd/user",
        "/etc/systemd/user",
        "/usr/local/share/systemd/user",
        "/usr/share/systemd/user",
        "/usr/local/lib/systemd/user",
        "/usr/lib/systemd/user",
    ] {
        let unit = format!("{directory}/site.service");
        assert_eq!(
            unlogged(&[(&unit, &quiet)]),
            nowhere(&unit, "standard error"),
            "{unit}"
        );
    }
    assert_eq!(
        unlogged(&[
            (user, &quiet),
            (
                "/etc/systemd/user/alarms.service.d/50-log.conf",
                "[Service]\nStandardError=journal\n"
            )
        ]),
        None
    );
    for (configuration, value, expected) in [
        (
            "/etc/systemd/user.conf",
            "null",
            nowhere(user, "standard output"),
        ),
        (
            "/usr/lib/systemd/user.conf.d/50-quiet.conf",
            "null",
            nowhere(user, "standard output"),
        ),
        ("/etc/systemd/user.conf", "inherit", None),
        ("/etc/systemd/system.conf", "null", None),
    ] {
        assert_eq!(
            unlogged(&[
                (user, &plain),
                (
                    configuration,
                    &format!("[Manager]\nDefaultStandardOutput={value}\n")
                )
            ]),
            expected,
            "{configuration}: {value}"
        );
    }
    let machine = format!("{WRITTEN}/zz.service");
    assert_eq!(
        unlogged(&[(user, &quiet), (&machine, &quiet)]),
        nowhere(&machine, "standard error")
    );
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the build refuses the
/// image, names the lines that lead the stream where it leads, and says
/// what to do. Technique: partition by where the line is (the unit, a
/// drop-in, the manager's configuration, an input followed). Oracle:
/// CONTRIBUTING section 12d, and the files of each case.
#[test]
fn a_build_refuses_a_service_whose_stream_no_journal_reads_and_says_where_it_belongs() {
    let image = unit_files(&[(&site_unit(), &service("StandardOutput=null\n"))]);
    let refusal = audit::every_service_logs_to_the_journal(&image, &audit::Asked::default())
        .expect_err("refused");
    assert!(
        matches!(refusal, audit::Carries::Unlogged { .. }),
        "{refusal:?}"
    );
    let said = atomos_error::said(&refusal);
    for words in [
        "/etc/systemd/system/site.service",
        "standard output nowhere (null) by StandardOutput=null in \
         /etc/systemd/system/site.service,",
        "logs to the journal",
        "DefaultStandardOutput=",
        "the stream its standard input is",
        "a drop-in of the module that installs the package",
    ] {
        assert!(said.contains(words), "{words}: {said}");
    }
    let by = |files: &[(&str, &str)]| match audit::every_service_logs_to_the_journal(
        &unit_files(files),
        &audit::Asked::default(),
    ) {
        Err(audit::Carries::Unlogged { by, .. }) => by,
        other => panic!("not refused as unlogged: {other:?}"),
    };
    let site = site_unit();
    let conf = "/etc/systemd/system.conf";
    let drop_in = format!("{WRITTEN}/site.service.d/50-quiet.conf");
    assert_eq!(
        by(&[
            (&site, &service("StandardOutput=journal\n")),
            (&drop_in, "[Service]\nStandardError=null\n"),
        ]),
        format!("StandardError=null in {drop_in}")
    );
    assert_eq!(
        by(&[
            (&site, &service("StandardError=inherit\n")),
            (conf, "[Manager]\nDefaultStandardOutput=null\n"),
        ]),
        format!("DefaultStandardOutput=null in {conf}")
    );
    assert_eq!(
        by(&[
            (
                &site,
                &service("StandardInput=file:/run/in\nStandardError=inherit\n")
            ),
            (conf, "[Manager]\nDefaultStandardOutput=inherit\n"),
        ]),
        format!(
            "DefaultStandardOutput=inherit in {conf}, then StandardInput=file:/run/in in {site}"
        )
    );
    assert_eq!(
        by(&[
            (
                &site,
                &service("StandardOutput=tty\nStandardError=inherit\n")
            ),
            (conf, "[Manager]\nDefaultStandardOutput=inherit\n"),
        ]),
        format!("StandardOutput=tty in {site}")
    );
    // Output that inherits from nothing, nothing saying so: only a
    // manager's `inherit` brings it there, so it is named.
    assert_eq!(
        by(&[
            (&site, &service("")),
            (conf, "[Manager]\nDefaultStandardOutput=inherit\n"),
        ]),
        format!("DefaultStandardOutput=inherit in {conf}")
    );
}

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
fn what_the_rule_says(
    image: &Rootfs,
    person: &[&str],
    atomos: &[&str],
) -> Result<Vec<String>, String> {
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
        what_the_rule_says(&things(false, false), &["thing"], &[]),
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
    assert_eq!(
        what_the_rule_says(&unit_files(&[]), &["thing"], &[]),
        Ok(vec![])
    );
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
            what_the_rule_says(&image, &["thing"], atomos),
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
        what_the_rule_says(&only_worker, &["thing"], &["thing"]),
        Err(worker.clone())
    );
    assert_eq!(
        what_the_rule_says(&only_worker, &["thing"], &[]).map(|told| told.len()),
        Ok(1)
    );
    let site = site_unit();
    let mut written = vec![(site.as_str(), "[Service]\nStandardOutput=null\n")];
    written.push((atomos_debian::status::PATH, ""));
    assert_eq!(
        what_the_rule_says(&unit_files(&written), &["thing"], &[]),
        Err(site)
    );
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
            own: atomos_engine::keys::Key::root(),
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

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: whatever a unit
    /// and the manager say of the streams, the rule answers and never
    /// panics; a drop-in that sends both streams to the journal always
    /// makes the unit pass; one that sends its output nowhere always makes
    /// it refused, for its output. Technique: property (two invariants
    /// over an arbitrary unit and manager configuration). Oracle: systemd.unit(5) -- the
    /// last drop-in's assignment is the one in effect.
    #[test]
    fn a_last_drop_in_decides_a_service_s_streams_whatever_came_before(
        unit in "(\\PC|\n|=|\\[Service\\]|StandardInput=(tty|socket|null|data|fd|file:/x)|StandardOutput=(inherit|null|tty|socket|fd|journal|file:/x)|StandardError=(inherit|null|journal|append:/y)){0,30}",
        manager in "(\\PC|\n|=|\\[Manager\\]|DefaultStandard(Output|Error)=(inherit|null|tty|journal|kmsg)){0,20}",
    ) {
        let drop_in = format!("{WRITTEN}/site.service.d/zz.conf");
        let conf = "/etc/systemd/system.conf";
        let site = site_unit();
        let _ = unlogged(&[(&site, &unit), (conf, &manager)]);
        let said = unlogged(&[
            (&site, &unit),
            (conf, &manager),
            (&drop_in, "[Service]\nStandardOutput=journal\nStandardError=journal\n"),
        ]);
        proptest::prop_assert_eq!(said, None);
        let quiet = unlogged(&[
            (&site, &unit),
            (conf, &manager),
            (&drop_in, "[Service]\nStandardOutput=null\n"),
        ]);
        proptest::prop_assert_eq!(
            quiet,
            Some((site.clone(), "standard output", Unread::Nowhere))
        );
    }
}
