// SPDX-License-Identifier: Apache-2.0

//! The kiosk's login (the owner, 2026-12-22): a machine with a session for
//! people never carries the kiosk's autologin, whoever wrote the other
//! session's unit and whatever its console.

use atomos_engine::audit;

use super::{SHIPPED, WRITTEN, unit_files};

/// What the rule of the kiosk's login says of a tree of `files`: the kiosk's
/// unit and the other session's, or nothing.
fn beside_the_kiosk(files: &[(&str, &str)]) -> Option<(String, String)> {
    match audit::the_kiosk_logs_in_alone(&unit_files(files)) {
        Ok(()) => None,
        Err(audit::Carries::KioskBeside { kiosk, other }) => Some((kiosk, other)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

#[test]
fn the_kiosk_s_login_is_refused_beside_any_other_session_on_a_console() {
    // The owner, 2026-12-22: a machine with a session for people never
    // carries the kiosk's autologin. Whoever wrote the other unit -- the
    // desktop module, a package -- and whatever its console.
    let kiosk = format!("{WRITTEN}/atomos-kiosk.service");
    let session = |pam: &str, tty: &str| {
        format!(
            "[Unit]\nDescription=x\n\n[Service]\nUser={pam}\nPAMName={pam}\nTTYPath=/dev/{tty}\n"
        )
    };
    let the_kiosk = session("atomos-kiosk", "tty1");
    for (other, contents) in [
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            session("atomos-desktop", "tty1"),
        ),
        (
            format!("{SHIPPED}/greeter.service"),
            session("greeter", "tty7"),
        ),
    ] {
        assert_eq!(
            beside_the_kiosk(&[(&kiosk, &the_kiosk), (&other, &contents)]),
            Some((kiosk.clone(), other.clone())),
            "{other}"
        );
        // The control: the same session's unit with no kiosk beside it.
        assert_eq!(beside_the_kiosk(&[(&other, &contents)]), None, "{other}");
    }
    // The kiosk alone; beside the account's own service manager, a session
    // of PAM's on no console; beside a getty, on a console with no session
    // of PAM's own; and beside a unit whose drop-in empties its PAM service.
    let manager = format!("{SHIPPED}/user@.service");
    let getty = format!("{SHIPPED}/getty@.service");
    let emptied = format!("{WRITTEN}/other.service");
    let emptied_drop_in = format!("{WRITTEN}/other.service.d/50-none.conf");
    assert_eq!(beside_the_kiosk(&[(&kiosk, &the_kiosk)]), None);
    assert_eq!(
        beside_the_kiosk(&[
            (&kiosk, &the_kiosk),
            (&manager, "[Service]\nPAMName=systemd-user\n"),
            (&getty, "[Service]\nTTYPath=/dev/%I\n"),
            (&emptied, &session("other", "tty2")),
            (&emptied_drop_in, "[Service]\nPAMName=\n"),
        ]),
        None
    );
    // And the whole audit says it, with what to do.
    let Err(carries) = audit::fit_to_ship(&unit_files(&[
        (&kiosk, &the_kiosk),
        (
            &format!("{WRITTEN}/atomos-desktop.service"),
            &session("atomos-desktop", "tty1"),
        ),
    ])) else {
        panic!("a kiosk beside a desktop's session");
    };
    let said = carries.to_string();
    assert!(
        said.contains("a machine with a session for people never carries the kiosk's")
            && said.contains("keep `kiosk` for a machine that shows one thing"),
        "{said}"
    );
}
