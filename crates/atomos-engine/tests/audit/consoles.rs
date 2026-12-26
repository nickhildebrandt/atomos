// SPDX-License-Identifier: Apache-2.0

//! The consoles (D-20261226-1715): every unit of a finished image that
//! holds a terminal is one of the consoles it declares, and no text login
//! is among them.

use atomos_engine::audit;
use atomos_modulekit::rootfs::Entry;

use super::{SHIPPED, WRITTEN, granted, unit_files};

/// systemd's own units that hold a terminal, as Debian's `systemd` 257.13
/// ships each, cut to what the rule reads: what every image systemd starts
/// has.
fn systemd_s_consoles() -> Vec<(String, &'static str)> {
    vec![
        (
            format!("{SHIPPED}/emergency.service"),
            "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n\
             StandardInput=tty-force\nStandardOutput=inherit\n",
        ),
        (
            format!("{SHIPPED}/rescue.service"),
            "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell rescue\n\
             StandardInput=tty-force\n",
        ),
        (
            format!("{SHIPPED}/systemd-ask-password-console.service"),
            "[Service]\nExecStart=systemd-tty-ask-password-agent --watch --console\n",
        ),
        ("/usr/lib/systemd/systemd".to_owned(), "\u{7f}ELF"),
    ]
}

/// What the consoles' rule says of systemd's consoles and `files` beside
/// them: `None` where it holds, the unit it names where it does not.
fn console_beside(files: &[(&str, &str)]) -> Option<String> {
    let systemd = systemd_s_consoles();
    let all: Vec<(&str, &str)> = systemd
        .iter()
        .map(|(path, contents)| (path.as_str(), *contents))
        .chain(files.iter().copied())
        .collect();
    match audit::every_console_is_declared(&unit_files(&all)) {
        Ok(()) => None,
        Err(audit::Carries::Undeclared { unit } | audit::Carries::ConsoleChanged { unit, .. }) => {
            Some(unit)
        }
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units that hold a terminal -- systemd's declared ones, the keyring's
/// password agent on the serial line, a session the unit builder writes, and
/// each of systemd 257's text logins, a login of another program's and a
/// session outside the machine's own directory as the breakers. Oracle:
/// D-20261226-1715 -- no text login on any console -- and systemd.exec(5),
/// what holds a terminal.
#[test]
fn every_unit_that_holds_a_terminal_is_a_declared_console_and_a_login_is_refused() {
    // The declared set alone holds, and with the keyring's agent on the
    // serial line and a kiosk's session the unit builder wrote.
    assert_eq!(console_beside(&[]), None);
    let agent = format!("{WRITTEN}/atomos-ask-password-serial.service");
    let session = format!("{WRITTEN}/atomos-kiosk.service");
    let session_says = "[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\n\
                        StandardInput=tty-fail\nStandardOutput=journal\n";
    assert_eq!(
        console_beside(&[
            (
                &agent,
                "[Service]\nExecStart=/usr/bin/systemd-tty-ask-password-agent --watch \
                 --console=/dev/ttyS0\n",
            ),
            (&session, session_says),
        ]),
        None
    );
    // A masked login is none: systemd loads nothing of it.
    let masked_getty = format!("{SHIPPED}/getty@.service");
    let mut image = unit_files(&[(
        &masked_getty,
        "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset - $TERM\n\
         TTYPath=/dev/%I\nStandardInput=tty\n",
    )]);
    image
        .place_unit(
            "/etc/systemd/system/getty@.service",
            Entry::symlink("/dev/null"),
            granted(),
        )
        .expect("masked");
    assert!(audit::every_console_is_declared(&image).is_ok());
    // The breakers: each of systemd's text logins as Debian ships it, a
    // login of another program's, an undeclared unit whose program opens
    // the console, and a session outside the machine's own directory or on
    // no virtual terminal.
    for (path, contents) in [
        (
            format!("{SHIPPED}/getty@.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear - ${TERM}\n\
             TTYPath=/dev/%I\nStandardInput=tty\nStandardOutput=tty\n",
        ),
        (
            format!("{SHIPPED}/serial-getty@.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear \
             --keep-baud 115200,57600,38400,9600 - ${TERM}\nTTYPath=/dev/%I\n",
        ),
        (
            format!("{SHIPPED}/console-getty.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear \
             --keep-baud 115200,57600,38400,9600 - ${TERM}\nStandardInput=tty\n",
        ),
        (
            format!("{WRITTEN}/a-login.service"),
            "[Service]\nExecStart=/usr/bin/login\nStandardInput=tty-force\n",
        ),
        (
            format!("{WRITTEN}/an-agent.service"),
            "[Service]\nExecStart=/usr/bin/systemd-tty-ask-password-agent --console=/dev/hvc0\n",
        ),
        (
            format!("{SHIPPED}/an-agetty-by-its-argument.service"),
            "[Service]\nExecStart=-/sbin/agetty -L 115200 ttyS0 vt100\n",
        ),
        (
            format!("{SHIPPED}/an-agetty-by-its-path.service"),
            "[Service]\nExecStart=-/sbin/agetty -L 115200 /dev/hvc0 vt100\n",
        ),
        (
            format!("{SHIPPED}/a-line-as-its-input.service"),
            "[Service]\nExecStart=/usr/bin/a-shell\nStandardInput=file:/dev/ttyS0\n",
        ),
        (
            format!("{SHIPPED}/the-console-as-its-output.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardOutput=append:/dev/console\n",
        ),
        (
            format!("{SHIPPED}/a-terminal-as-its-output.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardOutput=tty\n",
        ),
        (
            format!("{SHIPPED}/a-terminal-as-its-errors.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardError=tty\n",
        ),
    ] {
        assert_eq!(
            console_beside(&[(&path, contents)]),
            Some(path.clone()),
            "{path}"
        );
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units shaped as a session the unit builder writes -- one of another name
/// as the builder's are shaped, one of the builder's names lacking each of
/// a session's marks in turn, and a compositor's held by no holder of its
/// own. Oracle:
/// `atomos_config::expectations::CONSOLE_SESSIONS`, the units the builder
/// writes a session for and no other, and systemd.exec(5).
#[test]
fn a_session_on_a_console_is_one_of_the_builder_s_by_name_and_by_shape() {
    for (path, contents) in [
        // A unit of another name in the machine's own directory, shaped
        // exactly as the builder's sessions are: a root shell on a console,
        // which no module may write as a session.
        (
            format!("{WRITTEN}/atomos-shell.service"),
            "[Service]\nUser=root\nExecStart=/bin/bash\nPAMName=login\nTTYPath=/dev/tty2\n\
             StandardInput=tty-fail\nStandardOutput=journal\n",
        ),
        // One of the builder's session units by name, each lacking one of
        // a session's marks in turn: no PAM, its terminal taken by force,
        // outside the machine's own directory, on a serial line.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nTTYPath=/dev/tty2\nStandardInput=tty-fail\n",
        ),
        (
            format!("{WRITTEN}/atomos-kiosk.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty2\nStandardInput=tty-force\n",
        ),
        (
            format!("{SHIPPED}/atomos-kiosk.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty2\nStandardInput=tty-fail\n",
        ),
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/ttyS0\nStandardInput=tty-fail\n",
        ),
        // A compositor's session, whose console no holder holds for it: bound
        // to none, or to another unit's holder.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty1\n",
        ),
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Unit]\nBindsTo=atomos-kiosk-console.service\n\
             [Service]\nPAMName=login\nTTYPath=/dev/tty1\n",
        ),
        // Bound to its own holder, and still taking the terminal itself.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Unit]\nBindsTo=atomos-desktop-console.service\n\
             [Service]\nPAMName=login\nTTYPath=/dev/tty1\nStandardInput=tty\n",
        ),
    ] {
        assert_eq!(
            console_beside(&[(&path, contents)]),
            Some(path.clone()),
            "{path}"
        );
    }
    // Each of the builder's names, as the builder writes it, is one: a
    // session that holds its console, and a compositor's whose console its
    // holder holds for it (decision 0293, rule 2).
    // The login screen's is held to more, below.
    for unit in atomos_config::expectations::CONSOLE_SESSIONS
        .iter()
        .filter(|session| session.kind != atomos_config::expectations::SessionKind::Greeter)
        .map(|session| session.unit)
    {
        let path = format!("{WRITTEN}/{unit}");
        assert_eq!(
            console_beside(&[(
                &path,
                "[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\nStandardInput=tty-fail\n",
            )]),
            None,
            "{path}"
        );
        let held = format!(
            "[Unit]\nBindsTo={}\n[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\n\
             StandardOutput=journal\n",
            unit.replace(".service", "-console.service")
        );
        assert_eq!(console_beside(&[(&path, held.as_str())]), None, "{path}");
    }
}

/// Verifies: REQ-LOGIN-169, and the coordinator's ruling of 2026-12-27 on
/// D-20261226-1715: the login screen's session holds its console only
/// while it logs nobody in. Technique: equivalence partitioning of the
/// session -- as the desktop module writes it, and each of what would let
/// it log somebody in as the breakers: another class, another program, an
/// account with a shell, root, an account the image lacks, a PAM service
/// that authenticates or includes another, or one the image lacks. Oracle: `pam_systemd(8)` for the
/// class, pam.conf(5) for `auth` and `@include`, passwd(5) and nologin(8)
/// for the account.
#[test]
fn the_login_screen_s_session_holds_its_console_only_while_it_logs_nobody_in() {
    use atomos_config::expectations::{GREETER_SESSION_RUNS, GREETER_SESSION_UNIT};

    let session = format!("{WRITTEN}/{GREETER_SESSION_UNIT}");
    let unit = |environment: &str, runs: &str, user: &str| {
        format!(
            "[Unit]\nBindsTo=atomos-greeter-session-console.service\n[Service]\n\
             ExecStart={runs}\nUser={user}\nPAMName=atomos-greeter\nTTYPath=/dev/tty1\n\
             Environment={environment}\nStandardOutput=journal\n"
        )
    };
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  atomos-greeter:x:990:990::/nonexistent:/usr/sbin/nologin\n\
                  ada:x:1000:1000::/home/ada:/bin/bash\n";
    let pam = "account  required  pam_unix.so\nsession  required  pam_unix.so\n\
               session  required  pam_systemd.so\n";
    let runs = GREETER_SESSION_RUNS.join(" ");
    let class = "XDG_SESSION_CLASS=greeter";
    let judged = |unit: &str, passwd: &str, pam: &str| {
        let systemd = systemd_s_consoles();
        let all: Vec<(&str, &str)> = systemd
            .iter()
            .map(|(path, contents)| (path.as_str(), *contents))
            .chain([
                (session.as_str(), unit),
                ("/etc/passwd", passwd),
                ("/etc/pam.d/atomos-greeter", pam),
            ])
            .collect();
        match audit::every_console_is_declared(&unit_files(&all)) {
            Ok(()) => None,
            Err(audit::Carries::GreeterLogsIn { unit, why }) => {
                assert_eq!(unit, session);
                Some(why)
            }
            Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
        }
    };
    assert_eq!(
        judged(&unit(class, &runs, "atomos-greeter"), passwd, pam),
        None
    );
    let breakers = [
        (
            unit("XDG_SESSION_CLASS=user", &runs, "atomos-greeter"),
            passwd,
            pam,
            "class",
        ),
        (
            unit(class, &format!("{runs} --and-a-shell"), "atomos-greeter"),
            passwd,
            pam,
            "alone",
        ),
        (unit(class, &runs, "ada"), passwd, pam, "shell"),
        (unit(class, &runs, "root"), passwd, pam, "root"),
        (
            unit(class, &runs, "nobody-here"),
            passwd,
            pam,
            "not in /etc/passwd",
        ),
        (
            unit(class, &runs, "atomos-greeter"),
            passwd,
            "auth  required  pam_unix.so\naccount  required  pam_unix.so\n",
            "authenticate nobody",
        ),
        (
            unit(class, &runs, "atomos-greeter"),
            passwd,
            "@include common-auth\nsession  required  pam_systemd.so\n",
            "@include",
        ),
        (
            unit(class, &runs, "atomos-greeter")
                .replace("PAMName=atomos-greeter", "PAMName=atomos-elsewhere"),
            passwd,
            pam,
            "/etc/pam.d/atomos-elsewhere is no file",
        ),
    ];
    for (unit, passwd, pam, said) in &breakers {
        let why = judged(unit, passwd, pam).unwrap_or_else(|| panic!("held: {unit}\n{pam}"));
        assert!(why.contains(said), "{said:?} in {why}");
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of a
/// session's console holder -- as the unit builder writes it, and running
/// another program. Oracle: `atomos_config::expectations::CONSOLES`, which
/// declares each holder and what it runs (decision 0293, rule 2).
#[test]
fn a_session_s_console_holder_is_declared_by_what_it_runs() {
    let runs = atomos_config::expectations::CONSOLE_HOLDER_RUNS.join(" ");
    for unit in [
        "atomos-kiosk-console.service",
        "atomos-desktop-console.service",
        "atomos-greeter-session-console.service",
    ] {
        let path = format!("{WRITTEN}/{unit}");
        let held = format!(
            "[Service]\nExecStart={runs}\nUser=root\nTTYPath=/dev/tty1\nStandardInput=tty-fail\n"
        );
        assert_eq!(console_beside(&[(&path, held.as_str())]), None, "{path}");
        // The same unit running a shell on the console is refused.
        let shell = "[Service]\nExecStart=/bin/bash\nUser=root\nTTYPath=/dev/tty1\n\
                     StandardInput=tty-fail\n";
        assert_eq!(
            console_beside(&[(&path, shell)]),
            Some(path.clone()),
            "{path}"
        );
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units that hold no terminal: a file that is no terminal's as input and
/// output, a terminal said and taken back by a later assignment, and words
/// that only begin like a terminal's name. Oracle: systemd.exec(5) -- what
/// holds a terminal -- and the kernel's devices.txt, a terminal's names.
#[test]
fn a_unit_that_holds_no_terminal_is_no_console() {
    // What holds no terminal is none: a file that is no terminal's, a
    // terminal said and taken back by an empty assignment, an argument
    // that only begins like one's name.
    for (path, contents) in [
        (
            "/usr/lib/systemd/system/a-log.service",
            "[Service]\nExecStart=/usr/bin/a-log\nStandardOutput=append:/var/log/a-log\n\
             StandardInput=file:/dev/null\n",
        ),
        (
            "/usr/lib/systemd/system/taken-back.service",
            "[Service]\nExecStart=/usr/bin/taken-back\nTTYPath=/dev/tty3\nTTYPath=\n\
             StandardInput=tty\nStandardInput=null\n",
        ),
        (
            "/usr/lib/systemd/system/a-word.service",
            "[Service]\nExecStart=/usr/bin/a-word --log-target=console ttyS hvc tty1x \
             /devices/tty0\n",
        ),
    ] {
        assert_eq!(console_beside(&[(path, contents)]), None, "{path}");
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning -- an image
/// systemd starts without one of its declared consoles, and a tree without
/// systemd at all. Oracle: `atomos_config::expectations::CONSOLES`, the
/// declared set the image equals.
#[test]
fn an_image_systemd_starts_has_every_console_of_systemd_s_declared() {
    let systemd = systemd_s_consoles();
    for (left_out, _) in systemd
        .iter()
        .filter(|(path, _)| path.ends_with(".service"))
    {
        let files: Vec<(&str, &str)> = systemd
            .iter()
            .filter(|(path, _)| path != left_out)
            .map(|(path, contents)| (path.as_str(), *contents))
            .collect();
        let Err(audit::Carries::ConsoleMissing { unit, carries }) =
            audit::every_console_is_declared(&unit_files(&files))
        else {
            panic!("{left_out} left out");
        };
        assert!(left_out.ends_with(unit), "{left_out}: {unit}");
        assert_ne!(carries, "");
    }
    // A tree no systemd starts is asked for none of them.
    assert!(audit::every_console_is_declared(&unit_files(&[])).is_ok());
}

#[test]
fn a_login_on_a_console_is_refused_by_the_whole_audit_saying_what_to_do() {
    let getty = format!("{SHIPPED}/serial-getty@.service");
    let Err(carries) = audit::fit_to_ship(&unit_files(&[(
        &getty,
        "[Service]\nTTYPath=/dev/%I\nStandardInput=tty\n",
    )])) else {
        panic!("a serial line's getty");
    };
    let said = carries.to_string();
    assert!(
        said.contains("/usr/lib/systemd/system/serial-getty@.service")
            && said.contains("no image has a text login on any console")
            && said.contains("D-20261226-1715")
            && said.contains("atomos_config::expectations::CONSOLES"),
        "{said}"
    );
    let Err(missing) =
        audit::fit_to_ship(&unit_files(&[("/usr/lib/systemd/systemd", "\u{7f}ELF")]))
    else {
        panic!("systemd without its consoles");
    };
    let said = missing.to_string();
    assert!(
        said.contains("has no emergency.service holding a terminal")
            && said.contains("Take it out of atomos_config::expectations::CONSOLES"),
        "{said}"
    );
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of what a
/// declared console runs -- as declared, changed by a drop-in, changed and
/// changed back by a later one, and its unit replaced in the machine's own
/// directory. Oracle: `atomos_config::expectations::CONSOLES`, each
/// console's `runs`, read as systemd.service(5) reads `ExecStart=` (an empty
/// assignment takes back what was before it).
#[test]
fn a_declared_console_runs_what_it_is_declared_to_run() {
    let emergency = format!("{SHIPPED}/emergency.service");
    let drop_in = "/usr/lib/systemd/system/emergency.service.d/10-a-shell.conf";
    let again = "/etc/systemd/system/emergency.service.d/20-back.conf";
    let shell = "[Service]\nExecStart=\nExecStart=-/bin/sh\n";
    let back = "[Service]\nExecStart=\n\
                ExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n";
    assert_eq!(console_beside(&[(drop_in, shell), (again, back)]), None);
    assert_eq!(console_beside(&[(drop_in, shell)]), Some(emergency.clone()));
    let replaced = "/etc/systemd/system/emergency.service";
    assert_eq!(
        console_beside(&[(
            replaced,
            "[Service]\nExecStart=-/sbin/sulogin --force\nStandardInput=tty-force\n",
        )]),
        Some(replaced.to_owned())
    );
    let Err(changed) = audit::every_console_is_declared(&unit_files(
        &systemd_s_consoles()
            .iter()
            .map(|(path, contents)| (path.as_str(), *contents))
            .chain([(drop_in, shell)])
            .collect::<Vec<_>>(),
    )) else {
        panic!("a console that runs a shell");
    };
    let said = changed.to_string();
    assert!(
        said.contains("[\"-/bin/sh\"]")
            && said.contains("systemd-sulogin-shell")
            && said.contains("D-20261226-1715"),
        "{said}"
    );
}
// SPDX-License-Identifier: Apache-2.0

//! The rule of the consoles (D-20261226-1715): every unit that holds a
//! terminal is a declared console, and a login on one is refused.

use atomos_engine::audit;

use super::{SHIPPED, WRITTEN, unit_files};

/// systemd's own units that hold a terminal, as Debian's `systemd` 257.13
/// ships each, cut to what the rule reads: what every image systemd starts
/// has.
fn systemd_s_consoles() -> Vec<(String, &'static str)> {
    vec![
        (
            format!("{SHIPPED}/emergency.service"),
            "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n\
             StandardInput=tty-force\nStandardOutput=inherit\n",
        ),
        (
            format!("{SHIPPED}/rescue.service"),
            "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell rescue\n\
             StandardInput=tty-force\n",
        ),
        (
            format!("{SHIPPED}/systemd-ask-password-console.service"),
            "[Service]\nExecStart=systemd-tty-ask-password-agent --watch --console\n",
        ),
        ("/usr/lib/systemd/systemd".to_owned(), "\u{7f}ELF"),
    ]
}

/// What the consoles' rule says of systemd's consoles and `files` beside
/// them: `None` where it holds, the unit it names where it does not.
fn console_beside(files: &[(&str, &str)]) -> Option<String> {
    let systemd = systemd_s_consoles();
    let all: Vec<(&str, &str)> = systemd
        .iter()
        .map(|(path, contents)| (path.as_str(), *contents))
        .chain(files.iter().copied())
        .collect();
    match audit::every_console_is_declared(&unit_files(&all)) {
        Ok(()) => None,
        Err(audit::Carries::Undeclared { unit } | audit::Carries::ConsoleChanged { unit, .. }) => {
            Some(unit)
        }
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units that hold a terminal -- systemd's declared ones, the keyring's
/// password agent on the serial line, a session the unit builder writes, and
/// each of systemd 257's text logins, a login of another program's and a
/// session outside the machine's own directory as the breakers. Oracle:
/// D-20261226-1715 -- no text login on any console -- and systemd.exec(5),
/// what holds a terminal.
#[test]
fn every_unit_that_holds_a_terminal_is_a_declared_console_and_a_login_is_refused() {
    // The declared set alone holds, and with the keyring's agent on the
    // serial line and a kiosk's session the unit builder wrote.
    assert_eq!(console_beside(&[]), None);
    let agent = format!("{WRITTEN}/atomos-ask-password-serial.service");
    let session = format!("{WRITTEN}/atomos-kiosk.service");
    let session_says = "[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\n\
                        StandardInput=tty-fail\nStandardOutput=journal\n";
    assert_eq!(
        console_beside(&[
            (
                &agent,
                "[Service]\nExecStart=/usr/bin/systemd-tty-ask-password-agent --watch \
                 --console=/dev/ttyS0\n",
            ),
            (&session, session_says),
        ]),
        None
    );
    // A masked login is none: systemd loads nothing of it.
    let masked_getty = format!("{SHIPPED}/getty@.service");
    let mut image = unit_files(&[(
        &masked_getty,
        "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset - $TERM\n\
         TTYPath=/dev/%I\nStandardInput=tty\n",
    )]);
    image
        .link("/etc/systemd/system/getty@.service", "/dev/null")
        .expect("masked");
    assert!(audit::every_console_is_declared(&image).is_ok());
    // The breakers: each of systemd's text logins as Debian ships it, a
    // login of another program's, an undeclared unit whose program opens
    // the console, and a session outside the machine's own directory or on
    // no virtual terminal.
    for (path, contents) in [
        (
            format!("{SHIPPED}/getty@.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear - ${TERM}\n\
             TTYPath=/dev/%I\nStandardInput=tty\nStandardOutput=tty\n",
        ),
        (
            format!("{SHIPPED}/serial-getty@.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear \
             --keep-baud 115200,57600,38400,9600 - ${TERM}\nTTYPath=/dev/%I\n",
        ),
        (
            format!("{SHIPPED}/console-getty.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear \
             --keep-baud 115200,57600,38400,9600 - ${TERM}\nStandardInput=tty\n",
        ),
        (
            format!("{WRITTEN}/a-login.service"),
            "[Service]\nExecStart=/usr/bin/login\nStandardInput=tty-force\n",
        ),
        (
            format!("{WRITTEN}/an-agent.service"),
            "[Service]\nExecStart=/usr/bin/systemd-tty-ask-password-agent --console=/dev/hvc0\n",
        ),
        (
            format!("{SHIPPED}/an-agetty-by-its-argument.service"),
            "[Service]\nExecStart=-/sbin/agetty -L 115200 ttyS0 vt100\n",
        ),
        (
            format!("{SHIPPED}/an-agetty-by-its-path.service"),
            "[Service]\nExecStart=-/sbin/agetty -L 115200 /dev/hvc0 vt100\n",
        ),
        (
            format!("{SHIPPED}/a-line-as-its-input.service"),
            "[Service]\nExecStart=/usr/bin/a-shell\nStandardInput=file:/dev/ttyS0\n",
        ),
        (
            format!("{SHIPPED}/the-console-as-its-output.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardOutput=append:/dev/console\n",
        ),
        (
            format!("{SHIPPED}/a-terminal-as-its-output.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardOutput=tty\n",
        ),
        (
            format!("{SHIPPED}/a-terminal-as-its-errors.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardError=tty\n",
        ),
    ] {
        assert_eq!(
            console_beside(&[(&path, contents)]),
            Some(path.clone()),
            "{path}"
        );
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units shaped as a session the unit builder writes -- one of another name
/// as the builder's are shaped, one of the builder's names lacking each of
/// a session's marks in turn, and a compositor's held by no holder of its
/// own. Oracle:
/// `atomos_config::expectations::CONSOLE_SESSIONS`, the units the builder
/// writes a session for and no other, and systemd.exec(5).
#[test]
fn a_session_on_a_console_is_one_of_the_builder_s_by_name_and_by_shape() {
    for (path, contents) in [
        // A unit of another name in the machine's own directory, shaped
        // exactly as the builder's sessions are: a root shell on a console,
        // which no module may write as a session.
        (
            format!("{WRITTEN}/atomos-shell.service"),
            "[Service]\nUser=root\nExecStart=/bin/bash\nPAMName=login\nTTYPath=/dev/tty2\n\
             StandardInput=tty-fail\nStandardOutput=journal\n",
        ),
        // One of the builder's session units by name, each lacking one of
        // a session's marks in turn: no PAM, its terminal taken by force,
        // outside the machine's own directory, on a serial line.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nTTYPath=/dev/tty2\nStandardInput=tty-fail\n",
        ),
        (
            format!("{WRITTEN}/atomos-kiosk.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty2\nStandardInput=tty-force\n",
        ),
        (
            format!("{SHIPPED}/atomos-kiosk.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty2\nStandardInput=tty-fail\n",
        ),
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/ttyS0\nStandardInput=tty-fail\n",
        ),
        // A compositor's session, whose console no holder holds for it: bound
        // to none, or to another unit's holder.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty1\n",
        ),
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Unit]\nBindsTo=atomos-kiosk-console.service\n\
             [Service]\nPAMName=login\nTTYPath=/dev/tty1\n",
        ),
        // Bound to its own holder, and still taking the terminal itself.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Unit]\nBindsTo=atomos-desktop-console.service\n\
             [Service]\nPAMName=login\nTTYPath=/dev/tty1\nStandardInput=tty\n",
        ),
    ] {
        assert_eq!(
            console_beside(&[(&path, contents)]),
            Some(path.clone()),
            "{path}"
        );
    }
    // Each of the builder's names, as the builder writes it, is one: a
    // session that holds its console, and a compositor's whose console its
    // holder holds for it (decision 0293, rule 2).
    // The login screen's is held to more, below.
    for unit in atomos_config::expectations::CONSOLE_SESSIONS
        .iter()
        .filter(|session| session.kind != atomos_config::expectations::SessionKind::Greeter)
        .map(|session| session.unit)
    {
        let path = format!("{WRITTEN}/{unit}");
        assert_eq!(
            console_beside(&[(
                &path,
                "[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\nStandardInput=tty-fail\n",
            )]),
            None,
            "{path}"
        );
        let held = format!(
            "[Unit]\nBindsTo={}\n[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\n\
             StandardOutput=journal\n",
            unit.replace(".service", "-console.service")
        );
        assert_eq!(console_beside(&[(&path, held.as_str())]), None, "{path}");
    }
}

/// Verifies: REQ-LOGIN-169, and the coordinator's ruling of 2026-12-27 on
/// D-20261226-1715: the login screen's session holds its console only
/// while it logs nobody in. Technique: equivalence partitioning of the
/// session -- as the desktop module writes it, and each of what would let
/// it log somebody in as the breakers: another class, another program, an
/// account with a shell, root, an account the image lacks, a PAM service
/// that authenticates or includes another, or one the image lacks. Oracle: `pam_systemd(8)` for the
/// class, pam.conf(5) for `auth` and `@include`, passwd(5) and nologin(8)
/// for the account.
#[test]
fn the_login_screen_s_session_holds_its_console_only_while_it_logs_nobody_in() {
    use atomos_config::expectations::{GREETER_SESSION_RUNS, GREETER_SESSION_UNIT};

    let session = format!("{WRITTEN}/{GREETER_SESSION_UNIT}");
    let unit = |environment: &str, runs: &str, user: &str| {
        format!(
            "[Unit]\nBindsTo=atomos-greeter-session-console.service\n[Service]\n\
             ExecStart={runs}\nUser={user}\nPAMName=atomos-greeter\nTTYPath=/dev/tty1\n\
             Environment={environment}\nStandardOutput=journal\n"
        )
    };
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  atomos-greeter:x:990:990::/nonexistent:/usr/sbin/nologin\n\
                  ada:x:1000:1000::/home/ada:/bin/bash\n";
    let pam = "account  required  pam_unix.so\nsession  required  pam_unix.so\n\
               session  required  pam_systemd.so\n";
    let runs = GREETER_SESSION_RUNS.join(" ");
    let class = "XDG_SESSION_CLASS=greeter";
    let judged = |unit: &str, passwd: &str, pam: &str| {
        let systemd = systemd_s_consoles();
        let all: Vec<(&str, &str)> = systemd
            .iter()
            .map(|(path, contents)| (path.as_str(), *contents))
            .chain([
                (session.as_str(), unit),
                ("/etc/passwd", passwd),
                ("/etc/pam.d/atomos-greeter", pam),
            ])
            .collect();
        match audit::every_console_is_declared(&unit_files(&all)) {
            Ok(()) => None,
            Err(audit::Carries::GreeterLogsIn { unit, why }) => {
                assert_eq!(unit, session);
                Some(why)
            }
            Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
        }
    };
    assert_eq!(
        judged(&unit(class, &runs, "atomos-greeter"), passwd, pam),
        None
    );
    let breakers = [
        (
            unit("XDG_SESSION_CLASS=user", &runs, "atomos-greeter"),
            passwd,
            pam,
            "class",
        ),
        (
            unit(class, &format!("{runs} --and-a-shell"), "atomos-greeter"),
            passwd,
            pam,
            "alone",
        ),
        (unit(class, &runs, "ada"), passwd, pam, "shell"),
        (unit(class, &runs, "root"), passwd, pam, "root"),
        (
            unit(class, &runs, "nobody-here"),
            passwd,
            pam,
            "not in /etc/passwd",
        ),
        (
            unit(class, &runs, "atomos-greeter"),
            passwd,
            "auth  required  pam_unix.so\naccount  required  pam_unix.so\n",
            "authenticate nobody",
        ),
        (
            unit(class, &runs, "atomos-greeter"),
            passwd,
            "@include common-auth\nsession  required  pam_systemd.so\n",
            "@include",
        ),
        (
            unit(class, &runs, "atomos-greeter")
                .replace("PAMName=atomos-greeter", "PAMName=atomos-elsewhere"),
            passwd,
            pam,
            "/etc/pam.d/atomos-elsewhere is no file",
        ),
    ];
    for (unit, passwd, pam, said) in &breakers {
        let why = judged(unit, passwd, pam).unwrap_or_else(|| panic!("held: {unit}\n{pam}"));
        assert!(why.contains(said), "{said:?} in {why}");
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of a
/// session's console holder -- as the unit builder writes it, and running
/// another program. Oracle: `atomos_config::expectations::CONSOLES`, which
/// declares each holder and what it runs (decision 0293, rule 2).
#[test]
fn a_session_s_console_holder_is_declared_by_what_it_runs() {
    let runs = atomos_config::expectations::CONSOLE_HOLDER_RUNS.join(" ");
    for unit in [
        "atomos-kiosk-console.service",
        "atomos-desktop-console.service",
        "atomos-greeter-session-console.service",
    ] {
        let path = format!("{WRITTEN}/{unit}");
        let held = format!(
            "[Service]\nExecStart={runs}\nUser=root\nTTYPath=/dev/tty1\nStandardInput=tty-fail\n"
        );
        assert_eq!(console_beside(&[(&path, held.as_str())]), None, "{path}");
        // The same unit running a shell on the console is refused.
        let shell = "[Service]\nExecStart=/bin/bash\nUser=root\nTTYPath=/dev/tty1\n\
                     StandardInput=tty-fail\n";
        assert_eq!(
            console_beside(&[(&path, shell)]),
            Some(path.clone()),
            "{path}"
        );
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units that hold no terminal: a file that is no terminal's as input and
/// output, a terminal said and taken back by a later assignment, and words
/// that only begin like a terminal's name. Oracle: systemd.exec(5) -- what
/// holds a terminal -- and the kernel's devices.txt, a terminal's names.
#[test]
fn a_unit_that_holds_no_terminal_is_no_console() {
    // What holds no terminal is none: a file that is no terminal's, a
    // terminal said and taken back by an empty assignment, an argument
    // that only begins like one's name.
    for (path, contents) in [
        (
            "/usr/lib/systemd/system/a-log.service",
            "[Service]\nExecStart=/usr/bin/a-log\nStandardOutput=append:/var/log/a-log\n\
             StandardInput=file:/dev/null\n",
        ),
        (
            "/usr/lib/systemd/system/taken-back.service",
            "[Service]\nExecStart=/usr/bin/taken-back\nTTYPath=/dev/tty3\nTTYPath=\n\
             StandardInput=tty\nStandardInput=null\n",
        ),
        (
            "/usr/lib/systemd/system/a-word.service",
            "[Service]\nExecStart=/usr/bin/a-word --log-target=console ttyS hvc tty1x \
             /devices/tty0\n",
        ),
    ] {
        assert_eq!(console_beside(&[(path, contents)]), None, "{path}");
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning -- an image
/// systemd starts without one of its declared consoles, and a tree without
/// systemd at all. Oracle: `atomos_config::expectations::CONSOLES`, the
/// declared set the image equals.
#[test]
fn an_image_systemd_starts_has_every_console_of_systemd_s_declared() {
    let systemd = systemd_s_consoles();
    for (left_out, _) in systemd
        .iter()
        .filter(|(path, _)| path.ends_with(".service"))
    {
        let files: Vec<(&str, &str)> = systemd
            .iter()
            .filter(|(path, _)| path != left_out)
            .map(|(path, contents)| (path.as_str(), *contents))
            .collect();
        let Err(audit::Carries::ConsoleMissing { unit, carries }) =
            audit::every_console_is_declared(&unit_files(&files))
        else {
            panic!("{left_out} left out");
        };
        assert!(left_out.ends_with(unit), "{left_out}: {unit}");
        assert_ne!(carries, "");
    }
    // A tree no systemd starts is asked for none of them.
    assert!(audit::every_console_is_declared(&unit_files(&[])).is_ok());
}

#[test]
fn a_login_on_a_console_is_refused_by_the_whole_audit_saying_what_to_do() {
    let getty = format!("{SHIPPED}/serial-getty@.service");
    let Err(carries) = audit::fit_to_ship(&unit_files(&[(
        &getty,
        "[Service]\nTTYPath=/dev/%I\nStandardInput=tty\n",
    )])) else {
        panic!("a serial line's getty");
    };
    let said = carries.to_string();
    assert!(
        said.contains("/usr/lib/systemd/system/serial-getty@.service")
            && said.contains("no image has a text login on any console")
            && said.contains("D-20261226-1715")
            && said.contains("atomos_config::expectations::CONSOLES"),
        "{said}"
    );
    let Err(missing) =
        audit::fit_to_ship(&unit_files(&[("/usr/lib/systemd/systemd", "\u{7f}ELF")]))
    else {
        panic!("systemd without its consoles");
    };
    let said = missing.to_string();
    assert!(
        said.contains("has no emergency.service holding a terminal")
            && said.contains("Take it out of atomos_config::expectations::CONSOLES"),
        "{said}"
    );
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of what a
/// declared console runs -- as declared, changed by a drop-in, changed and
/// changed back by a later one, and its unit replaced in the machine's own
/// directory. Oracle: `atomos_config::expectations::CONSOLES`, each
/// console's `runs`, read as systemd.service(5) reads `ExecStart=` (an empty
/// assignment takes back what was before it).
#[test]
fn a_declared_console_runs_what_it_is_declared_to_run() {
    let emergency = format!("{SHIPPED}/emergency.service");
    let drop_in = "/usr/lib/systemd/system/emergency.service.d/10-a-shell.conf";
    let again = "/etc/systemd/system/emergency.service.d/20-back.conf";
    let shell = "[Service]\nExecStart=\nExecStart=-/bin/sh\n";
    let back = "[Service]\nExecStart=\n\
                ExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n";
    assert_eq!(console_beside(&[(drop_in, shell), (again, back)]), None);
    assert_eq!(console_beside(&[(drop_in, shell)]), Some(emergency.clone()));
    let replaced = "/etc/systemd/system/emergency.service";
    assert_eq!(
        console_beside(&[(
            replaced,
            "[Service]\nExecStart=-/sbin/sulogin --force\nStandardInput=tty-force\n",
        )]),
        Some(replaced.to_owned())
    );
    let Err(changed) = audit::every_console_is_declared(&unit_files(
        &systemd_s_consoles()
            .iter()
            .map(|(path, contents)| (path.as_str(), *contents))
            .chain([(drop_in, shell)])
            .collect::<Vec<_>>(),
    )) else {
        panic!("a console that runs a shell");
    };
    let said = changed.to_string();
    assert!(
        said.contains("[\"-/bin/sh\"]")
            && said.contains("systemd-sulogin-shell")
            && said.contains("D-20261226-1715"),
        "{said}"
    );
}
