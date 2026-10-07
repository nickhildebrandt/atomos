// SPDX-License-Identifier: Apache-2.0

//! The accounts Debian makes, as copied into this crate (Q-090).

/// base-passwd's two lists, against base-passwd's own on a Debian machine:
/// the copy has not drifted from what every image starts with.
#[test]
#[ignore = "an oracle: needs base-passwd, and the mechanism stage runs it"]
fn base_passwds_lists_are_what_base_passwd_ships() {
    for (ours, theirs) in [
        (
            include_str!("../data/base-passwd/passwd.master"),
            "/usr/share/base-passwd/passwd.master",
        ),
        (
            include_str!("../data/base-passwd/group.master"),
            "/usr/share/base-passwd/group.master",
        ),
    ] {
        let shipped = std::fs::read_to_string(theirs).expect("base-passwd's list");
        assert_eq!(ours, shipped, "data/base-passwd has drifted from {theirs}");
    }
}

/// The packages' list, against the release this machine is -- a machine that
/// is Debian stable itself, which is what every image is built from (§12c): a
/// list of an older release is one to write again with
/// `data/package-accounts.py`.
#[test]
#[ignore = "an oracle: needs a Debian machine, and the mechanism stage runs it"]
fn the_packages_accounts_are_of_the_release_this_machine_is() {
    let os_release = std::fs::read_to_string("/usr/lib/os-release")
        .or_else(|_| std::fs::read_to_string("/etc/os-release"))
        .expect("the machine says what it is");
    let codename = os_release
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_CODENAME="))
        .expect("and which release")
        .trim_matches('"');
    assert_eq!(
        atomos_config::accounts::release(),
        codename,
        "data/package-accounts.tab is of another release: run data/package-accounts.py {codename}"
    );
}
