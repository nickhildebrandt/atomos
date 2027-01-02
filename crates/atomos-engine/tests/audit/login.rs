// SPDX-License-Identifier: Apache-2.0

//! The login daemon's own rules of a finished image: its PAM service
//! (acts-r33) -- an image that starts the daemon's unit, or activates it by
//! a socket, carries the service, every facility of it ended in `pam_deny`
//! -- and its two kept places, each reached by its path written out (the
//! coordinator's ruling of 2027-01-02 09:24).

use atomos_engine::audit;

use super::{SHIPPED, WRITTEN, unit_files};

/// The desktop module's stack of the daemon's service.
const STACK: &str = "auth      [success=done default=die]  pam_unix.so\n\
                     auth      required                    pam_deny.so\n\
                     account   [success=done default=die]  pam_unix.so\n\
                     account   required                    pam_deny.so\n\
                     password  required                    pam_deny.so\n\
                     session   required                    pam_deny.so\n";

/// What the rule says of a tree of `files`: nothing where it holds, why
/// where it does not.
fn open(files: &[(&str, &str)]) -> Option<audit::PamFault> {
    match audit::the_login_daemon_s_pam_service_ends_in_pam_deny(&unit_files(files)) {
        Ok(()) => None,
        Err(audit::Carries::DaemonPam { service, why }) => {
            assert_eq!(service, "/etc/pam.d/atomos-login");
            Some(why)
        }
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Verifies: REQ-LOGIN-35. Technique: equivalence partitioning of the
/// image -- no daemon, the daemon's unit laid by a module or a package's,
/// a socket that activates it by its name or by `Service=` -- each with
/// the module's service, without one, and with one open past its stack.
/// Oracle: systemd.socket(5)'s `Service=` and a socket's name, pam.conf(5).
#[test]
fn an_image_that_starts_the_login_daemon_carries_its_pam_service_ended_in_pam_deny() {
    let service =
        "[Unit]\nDescription=x\n\n[Service]\nExecStart=/usr/lib/atomos/atomos-login serve\n";
    let pam = "/etc/pam.d/atomos-login";
    let open_stack = "auth required pam_unix.so nullok\naccount required pam_unix.so\n";
    // No daemon: nothing is asked of the file, there or not.
    assert_eq!(open(&[]), None);
    assert_eq!(open(&[(pam, open_stack)]), None);
    let laid = format!("{WRITTEN}/atomos-login.service");
    let shipped = format!("{SHIPPED}/atomos-login.service");
    let named = format!("{WRITTEN}/atomos-login.socket");
    let other = format!("{WRITTEN}/login-elsewhere.socket");
    let by_name = "[Unit]\nDescription=x\n\n[Socket]\nListenStream=/run/x\n";
    let by_service = "[Unit]\nDescription=x\n\n[Socket]\nListenStream=/run/x\n\
                      Service=atomos-login.service\n";
    for started in [
        (laid.as_str(), service),
        (shipped.as_str(), service),
        (named.as_str(), by_name),
        (other.as_str(), by_service),
    ] {
        assert_eq!(open(&[started, (pam, STACK)]), None, "{started:?}");
        assert_eq!(
            open(&[started]),
            Some(audit::PamFault::NoFile),
            "{started:?}"
        );
        assert_eq!(
            open(&[started, (pam, open_stack)]),
            Some(audit::PamFault::NullOk {
                line: "auth required pam_unix.so nullok".to_owned(),
            }),
            "{started:?}"
        );
    }
    // A socket of another service activates no daemon.
    assert_eq!(open(&[(other.as_str(), by_name)]), None);
}

/// Verifies: REQ-LOGIN-15, REQ-SECRETS-79. Technique: partition (each form
/// of reaching a place, each of the daemon's two places). Oracle: the
/// coordinator's ruling of 2027-01-02 09:24 -- the login daemon's unit
/// names both places in `ReadWritePaths=` and `RequiresMountsFor=`, without
/// `StateDirectory=`, and the audit stays red where a unit of a required
/// place names it in neither form -- and decision 0094.
#[test]
fn the_login_daemon_reaches_both_its_places_by_their_paths_and_requires_their_mounts() {
    let unit = "/etc/systemd/system/atomos-login.service";
    // The unit of `mounts`, its `[Unit]` lines, and `lines`, its `[Service]`
    // lines beside its account.
    let said = |mounts: &str, lines: &str| {
        audit::every_state_is_classified(&unit_files(&[
            (
                "/etc/passwd",
                "root:x:0:0::/root:/bin/sh\n\
                 atomos-login:x:494:494::/nonexistent:/usr/sbin/nologin\n",
            ),
            ("/etc/group", "root:x:0:\natomos-login:x:494:\n"),
            (
                unit,
                &format!("[Unit]\n{mounts}[Service]\nUser=atomos-login\n{lines}"),
            ),
        ]))
    };
    let both = "/var/lib/atomos-persons /var/lib/atomos-login";
    let (required, written) = (
        format!("RequiresMountsFor={both}\n"),
        format!("ReadWritePaths={both}\n"),
    );
    assert!(
        said(&required, &written).is_ok(),
        "{}",
        atomos_error::said(&said(&required, &written).expect_err("refused"))
    );
    let unreached = "not both ReadWritePaths= and RequiresMountsFor= of it beside no \
                     StateDirectory= of it, User=atomos-login, its group atomos-login";
    let persons = "/var/lib/atomos-persons";
    for (mounts, lines, place) in [
        // Neither form.
        (String::new(), String::new(), persons),
        // A state directory of each, which systemd gives its owner and
        // mode again at every start: the repair the ruling takes out.
        (
            String::new(),
            "StateDirectory=atomos-persons atomos-login\nStateDirectoryMode=0700\n".to_owned(),
            persons,
        ),
        // Both paths written out beside a state directory of them.
        (
            required.clone(),
            format!("{written}StateDirectory=atomos-persons atomos-login\n"),
            persons,
        ),
        // Written, and no mount required: the daemon would outlive its
        // file system at a stop.
        (String::new(), written.clone(), persons),
        // A mount required, and the place not writable.
        (required.clone(), String::new(), persons),
        // The mounts said among the service's lines, where systemd reads
        // no `RequiresMountsFor=`.
        (String::new(), format!("{written}{required}"), persons),
        // Written as a place that may be missing.
        (
            required.clone(),
            "ReadWritePaths=-/var/lib/atomos-persons -/var/lib/atomos-login\n".to_owned(),
            persons,
        ),
        // The second place held as the first is: its mount not required.
        (
            format!("RequiresMountsFor={persons}\n"),
            written.clone(),
            "/var/lib/atomos-login",
        ),
    ] {
        let Err(audit::Carries::Unkept {
            unit: named,
            place: refused,
            found,
            written: model,
        }) = said(&mounts, &lines)
        else {
            panic!("{mounts}{lines}: not refused as unkept");
        };
        assert_eq!(named, unit);
        assert_eq!(refused, place, "{mounts}{lines}");
        assert_eq!(found, unreached, "{mounts}{lines}");
        assert_eq!(model, "atomos-login:atomos-login 0700");
    }
    // Another account's: refused by its owner, whatever its form.
    let Err(audit::Carries::Unkept { found, .. }) =
        said(&required, &format!("{written}User=nobody\n"))
    else {
        panic!("another account's unit not refused");
    };
    assert_eq!(found, "User=nobody, its group ");
}
