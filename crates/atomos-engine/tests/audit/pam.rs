// SPDX-License-Identifier: Apache-2.0

//! PAM's services (roadmap M4.353): on an image that carries Linux-PAM, its
//! fallback is atomos's stack that refuses, byte for byte; and every unit
//! that opens a session through PAM names a service whose own stack is in
//! the image, so that none falls to it.

use atomos_engine::audit::{self, PamStack};

use super::{SHIPPED, WRITTEN, kernel_tree};

/// Linux-PAM's library as Debian's libpam0g lays it: the name programs ask
/// for, a link to the file.
const LIBPAM: [(&str, &str); 2] = [
    (
        "/usr/lib/x86_64-linux-gnu/libpam.so.0",
        "->libpam.so.0.85.1",
    ),
    ("/usr/lib/x86_64-linux-gnu/libpam.so.0.85.1", "\u{7f}ELF"),
];

/// The fallback as the memory module lays it, written out: the header
/// every file of atomos's begins with, then each facility said and refused
/// (the coordinator's ruling of 2027-01-01 12:37, "`pam_deny` and
/// `pam_warn`").
const OURS: &str = "# Written by atomos: every PAM service without a stack of its own refused, \
                    and the refusal said to the journal (roadmap M4.353).\n\
                    # Changes here are replaced on the next build; change the configuration \
                    instead.\n\
                    auth\trequired\tpam_warn.so\n\
                    auth\trequired\tpam_deny.so\n\
                    account\trequired\tpam_warn.so\n\
                    account\trequired\tpam_deny.so\n\
                    password\trequired\tpam_warn.so\n\
                    password\trequired\tpam_deny.so\n\
                    session\trequired\tpam_warn.so\n\
                    session\trequired\tpam_deny.so\n";

/// Debian's, libpam-runtime 1.7.0-5's, its comments aside.
const DEBIAN_S: &str = "@include common-auth\n@include common-account\n\
                        @include common-password\n@include common-session\n";

/// What the rule of the fallback says of a tree of `files`, Linux-PAM's
/// library beside them where `pam`: what is at the fallback's place
/// instead of the stack, or nothing.
fn fallback_found(pam: bool, files: &[(&str, &str)]) -> Option<String> {
    let library: &[(&str, &str)] = if pam { &LIBPAM } else { &[] };
    let all: Vec<(&str, &str)> = library.iter().chain(files).copied().collect();
    match audit::the_fallback_refuses(&kernel_tree(&all)) {
        Ok(()) => None,
        Err(audit::Carries::Pam(PamStack::FallbackOtherwise { path, found })) => {
            assert_eq!(path, "/etc/pam.d/other");
            Some(found)
        }
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Verifies: REQ-LOGIN-192. Technique: equivalence partitioning of what is
/// at `/etc/pam.d/other` -- atomos's stack, Debian's, atomos's with one line
/// missing or without its header, a link, a directory, nothing -- on an
/// image with Linux-PAM and on one without, and a decision table (MC/DC) of
/// the two conditions that say an image carries Linux-PAM. Oracle: the
/// coordinator's rulings of 2026-12-25 on the systemd recipe and of
/// 2027-01-01 12:37 ("`pam_deny` and `pam_warn`"), and pam.d(5): the
/// fallback is read for every service without a stack of its own.
#[test]
fn the_fallback_of_an_image_with_pam_is_atomos_s_stack_that_refuses_and_nothing_else() {
    let other = "/etc/pam.d/other";
    assert_eq!(fallback_found(true, &[(other, OURS)]), None);
    // An image without Linux-PAM -- a base line's -- is asked nothing: the
    // decision's two conditions, each alone, as their table's rows
    // (MC/DC): another library in `/usr/lib`, and Linux-PAM's name
    // outside it.
    assert_eq!(fallback_found(false, &[(other, DEBIAN_S)]), None);
    assert_eq!(fallback_found(false, &[]), None);
    for beside in [
        ("/usr/lib/x86_64-linux-gnu/libc.so.6", "\u{7f}ELF"),
        ("/opt/vendor/lib/libpam.so.0", "\u{7f}ELF"),
    ] {
        assert_eq!(
            fallback_found(false, &[beside, (other, DEBIAN_S)]),
            None,
            "{beside:?}"
        );
    }
    let another = Some("a stack of another text".to_owned());
    assert_eq!(fallback_found(true, &[(other, DEBIAN_S)]), another);
    // The password facility left to the services' own, and the stack
    // without the header that says why.
    let without_password = OURS.replace("password\trequired\tpam_deny.so\n", "");
    assert_eq!(fallback_found(true, &[(other, &without_password)]), another);
    let headless: String = OURS
        .split_inclusive('\n')
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(fallback_found(true, &[(other, &headless)]), another);
    assert_eq!(
        fallback_found(true, &[(other, "->/usr/lib/pam.d/other")]),
        Some("a link to /usr/lib/pam.d/other".to_owned())
    );
    assert_eq!(
        fallback_found(true, &[("/etc/pam.d/other/x", "")]),
        Some("no file of its own".to_owned())
    );
    assert_eq!(fallback_found(true, &[]), Some("not there".to_owned()));
    // The refusal says what PAM does with Debian's, and who lays atomos's.
    let Err(refused) =
        audit::the_fallback_refuses(&kernel_tree(&[LIBPAM[0], LIBPAM[1], (other, DEBIAN_S)]))
    else {
        panic!("Debian's fallback passed");
    };
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with("/etc/pam.d/other in the finished image is a stack of another text")
            && said.contains("pam_unix")
            && said.contains("The memory module lays it"),
        "{said}"
    );
}

/// What the rule of a session's service says of a tree of `files`: the
/// unit and its service, and whether it is refused as unreadable rather
/// than without a stack; or nothing.
fn unstacked(files: &[(&str, &str)]) -> Option<(String, String, bool)> {
    match audit::every_session_s_service_has_its_stack(&kernel_tree(files)) {
        Ok(()) => None,
        Err(audit::Carries::Pam(PamStack::Unstacked { unit, service })) => {
            Some((unit, service, false))
        }
        Err(audit::Carries::Pam(PamStack::Unreadable { unit, service })) => {
            Some((unit, service, true))
        }
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// A service unit's text that opens its session through `pam`.
fn session(pam: &str) -> String {
    format!("[Unit]\nDescription=x\n\n[Service]\nExecStart=/usr/bin/true\nPAMName={pam}\n")
}

/// Verifies: REQ-LOGIN-192. Technique: equivalence partitioning of where a
/// unit's service's stack is -- `/etc/pam.d`, `/usr/lib/pam.d`, reached by
/// a link, a link that reaches nothing, a directory, a vendor's directory
/// alone, nowhere --, and of where `PAMName=` is said -- the unit, a drop-in
/// that sets or empties it, a package's unit, a unit of a person's manager.
/// Oracle: Debian's libpam 1.7.0-5, which reads `/etc/pam.d/%s` and
/// `/usr/lib/pam.d/%s` and then the fallback; systemd.exec(5) on `PAMName=`
/// and the drop-ins' order.
#[test]
fn every_unit_s_pam_service_has_a_stack_pam_reads_and_none_falls_to_the_fallback() {
    let unit = format!("{WRITTEN}/atomos-kiosk.service");
    let said = session("atomos-kiosk");
    let refused = |service: &str| Some((unit.clone(), service.to_owned(), false));
    // No session, no stack asked for.
    assert_eq!(
        unstacked(&[(&unit, "[Service]\nExecStart=/usr/bin/true\n")]),
        None
    );
    // Its stack where Debian's libpam reads one, by a file or a link to one.
    for stack in [
        (
            "/etc/pam.d/atomos-kiosk",
            "session required pam_systemd.so\n",
        ),
        (
            "/usr/lib/pam.d/atomos-kiosk",
            "session required pam_systemd.so\n",
        ),
        ("/etc/pam.d/atomos-kiosk", "->../../usr/lib/pam.d/kiosk"),
    ] {
        assert_eq!(
            unstacked(&[
                (&unit, &said),
                stack,
                ("/usr/lib/pam.d/kiosk", "account required pam_unix.so\n"),
            ]),
            None,
            "{stack:?}"
        );
    }
    // Nowhere PAM reads it: no file, a link that reaches none, a
    // directory, the vendor's directory of a Linux-PAM as released alone.
    for stack in [
        ("/etc/pam.d/other", "auth required pam_deny.so\n"),
        ("/etc/pam.d/atomos-kiosk", "->/usr/lib/pam.d/gone"),
        ("/etc/pam.d/atomos-kiosk/x", ""),
        (
            "/usr/share/pam/pam.d/atomos-kiosk",
            "session required pam_systemd.so\n",
        ),
    ] {
        assert_eq!(
            unstacked(&[(&unit, &said), stack]),
            refused("atomos-kiosk"),
            "{stack:?}"
        );
    }
    // A drop-in's word is the last: emptied, no session; another service,
    // that one's stack.
    let drop_in = format!("{WRITTEN}/atomos-kiosk.service.d/10-x.conf");
    let stacked = (
        "/etc/pam.d/atomos-kiosk",
        "session required pam_systemd.so\n",
    );
    assert_eq!(
        unstacked(&[
            (&unit, &session("gone")),
            (&drop_in, "[Service]\nPAMName=\n")
        ]),
        None
    );
    assert_eq!(
        unstacked(&[
            (&unit, &said),
            stacked,
            (&drop_in, "[Service]\nPAMName=gone\n")
        ]),
        refused("gone")
    );
    // A package's unit, as Debian's systemd ships the person's manager's,
    // with its stack where the package lays it; and a unit of a person's
    // manager whose service has none.
    let manager = format!("{SHIPPED}/user@.service");
    assert_eq!(
        unstacked(&[
            (&manager, &session("systemd-user")),
            ("/usr/lib/pam.d/systemd-user", "@include common-account\n"),
        ]),
        None
    );
    let person_s = "/usr/lib/systemd/user/atomos-x.service";
    assert_eq!(
        unstacked(&[(person_s, &session("gone"))]),
        Some((person_s.to_owned(), "gone".to_owned(), false))
    );
    let Err(refused) =
        audit::every_session_s_service_has_its_stack(&kernel_tree(&[(&unit, &said)]))
    else {
        panic!("a service with no stack passed");
    };
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("through the PAM service \"atomos-kiosk\"")
            && said.contains("fallback's, which refuses"),
        "{said}"
    );
}

/// Verifies: REQ-LOGIN-192. Technique: equivalence partitioning of the
/// names a unit gives `PAMName=`, each kind of byte its own class: read as
/// written -- a digit, `_` and `.` beside small letters and `-`, and spaces
/// around the name, which systemd does not keep -- and read otherwise -- a
/// capital, a `/`, a specifier, `.` and `..`, whatever is in the image.
/// Oracle: Debian's libpam 1.7.0-5, which opens `/etc/pam.d/%s` with the
/// name as given; systemd.exec(5) on `PAMName=`.
#[test]
fn a_unit_s_pam_service_is_read_as_written_or_refused_as_unreadable() {
    let unit = format!("{WRITTEN}/atomos-kiosk.service");
    for (name, said) in [
        ("polkit-1", session("polkit-1")),
        ("a_b.c", session("a_b.c")),
        ("atomos-kiosk", session(" atomos-kiosk ")),
    ] {
        let stack = format!("/etc/pam.d/{name}");
        assert_eq!(
            unstacked(&[
                (&unit, &said),
                (&stack, "session required pam_systemd.so\n")
            ]),
            None,
            "{name}"
        );
    }
    for name in ["Login", "a/login", "%i", ".", ".."] {
        assert_eq!(
            unstacked(&[
                (&unit, &session(name)),
                ("/etc/pam.d/login", "auth required pam_deny.so\n"),
                ("/etc/pam.d/a/login", "auth required pam_deny.so\n"),
            ]),
            Some((unit.clone(), name.to_owned(), true)),
            "{name}"
        );
    }
}
