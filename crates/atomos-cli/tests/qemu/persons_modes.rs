// SPDX-License-Identifier: Apache-2.0

//! What a person's programs make is theirs alone by its mode
//! (REQ-PERM-295), on a desktop machine with two persons
//! ([`crate::acceptance::person_mask`]).

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::desktop::{
    DesktopMachine, PROCESSORS, a_desktop_built_beside, a_desktop_started, until_logged_in,
};
use crate::acceptance::login::{Anew, logged_in_anew, logged_in_as};
use crate::acceptance::person_mask::{
    in_an_ssh_login, root_s_report, run0_refused, starts_that_said, the_mask_taken_away, unmasked,
};

/// Verifies: REQ-PERM-295. Technique: scenario, with the setting taken
/// away as its breaker. Oracle: the coordinator's decision of 2027-01-01
/// (attack-r60-2): whatever a person's program makes has no bit for the
/// group or for others; umask(2) and `/proc/<pid>/status`'s `Umask:`.
/// Escape: ESC-88.
#[test]
fn what_each_person_s_programs_make_is_theirs_alone_by_its_mode() {
    // Two persons: ada, whose desktop session runs, and eve, who logs in by
    // SSH alone. Each says, in an SSH login of their own, the login's mask,
    // a directory and a file made in the home, and the mask of every
    // process of theirs -- eve's own service manager, which her login
    // starts, among them; root says the mask of its `runuser -l` into each,
    // a directory and a file made by a unit of ada's own service manager,
    // the mode of every entry of ada's home her desktop session's programs
    // made, the mask of every process of ada's -- her desktop session's
    // programs and her manager's services --, the mask of `run0` into ada
    // where the machine lets root start it, and every entry of either home
    // with a bit for the group or for others. None is there. Then the
    // setting taken away -- atomos's lines of Debian's sessions -- eve's
    // next SSH login is named, and nothing else.
    let at = workspace();
    let (key, eve) = a_desktop_built_beside(&at, "eve");
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_started(&at, &at, &key, PROCESSORS).session();
    until_logged_in(&machine, port, &key);
    let root = at.join("keys/ssh-root");
    let mut said = String::new();
    for (user, by, script) in [
        ("ada", &key, in_an_ssh_login("")),
        ("eve", &eve, in_an_ssh_login("")),
        ("root", &root, root_s_report("eve")),
    ] {
        let (ran, answer) = logged_in_as(user, port, by, &script);
        assert!(ran, "{user}'s script did not end well:\n{answer}");
        said.push_str(&answer);
    }
    println!("PERSONUMASK\n{said}PERSONUMASK END");
    assert_eq!(unmasked(&said), Vec::<String>::new(), "{said}");
    let told = starts_that_said(&said);
    // A rise back to the person by `run0`, wherever the machine lets root
    // start it.
    let rise = (!run0_refused(&said)).then_some("run0-ada umask");
    for start in [
        "ssh-ada umask",
        "ssh-ada made",
        "ssh-ada process bash",
        "ssh-eve umask",
        "ssh-eve made",
        "ssh-eve process systemd",
        "runuser-ada umask",
        "runuser-eve umask",
        "service-ada umask",
        "service-ada made",
        "session-ada made",
        "session-ada process systemd",
        "session-ada process atomos-composit",
        "session-ada process atomos-shell",
    ]
    .into_iter()
    .chain(rise)
    {
        assert!(told.contains(start), "{start} said nothing:\n{said}");
    }
    // The breaker: the setting taken away, eve's next login is named -- on a
    // connection of its own, as the one kept for her keeps the session, and
    // the mask, it was opened with.
    let (ran, answer) = logged_in_as("root", port, &root, &the_mask_taken_away());
    assert!(ran, "the setting was not taken away:\n{answer}");
    let (ran, broken) = logged_in_anew(
        "eve",
        port,
        &eve,
        &in_an_ssh_login("-unmasked"),
        Anew::Session,
    );
    assert!(ran, "eve's script did not end well:\n{broken}");
    println!("PERSONUMASK UNMASKED\n{broken}PERSONUMASK UNMASKED END");
    let named = unmasked(&broken);
    assert!(
        !named.is_empty()
            && named
                .iter()
                .all(|start| start.starts_with("ssh-eve-unmasked: ")),
        "{named:?}\n{broken}"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
