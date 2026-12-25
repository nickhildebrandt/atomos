// SPDX-License-Identifier: Apache-2.0

//! The buses' policy files in a finished image (roadmap M22.37,
//! REQ-PERM-115): each is compiled by the bus's own compiler where the bus
//! reads it, and an image whose bus would refuse one is refused, naming the
//! bus, the file, its place and why.

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Entry, Rootfs};

/// A policy file the bus refuses: who sits at a seat is no principal.
const AT_CONSOLE: &str = "<busconfig>\n  <policy at_console=\"true\"/>\n</busconfig>\n";

/// The compiler's refusal of [`AT_CONSOLE`] in the file `file`, whole.
fn at_console_refused(file: &str) -> String {
    format!(
        "{file}, line 2, column 3: at_console is refused: who sits at a seat is no principal \
         the bus can verify; a seat's rights are its session's and polkit's"
    )
}

/// What the audit says of a refusal `why` of the bus `bus`'s files, whole.
fn bus_policy_refused(bus: &str, why: &str) -> String {
    format!(
        "the finished image's {bus} bus policy does not compile -- {why} -- and atomos's bus \
         compiles the same files by the same compiler as it starts, so the bus would not start \
         on any machine built from this configuration (roadmap M22.37). Change the file, or \
         leave out the module or the package that ships it"
    )
}

/// An image of the accounts root and `service`, holding each of `files`
/// -- its path as the image keys it, its text -- and each of `links` -- its
/// path as the image keys it, its target -- with every directory above
/// them.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn bus_policies(files: &[(&str, &str)], links: &[(&str, &str)]) -> Rootfs {
    let accounts = [
        (
            "etc/passwd",
            "root:x:0:0::/root:/bin/sh\nservice:x:101:101::/:/usr/sbin/nologin\n",
        ),
        ("etc/group", "root:x:0:\nservice:x:101:\n"),
    ];
    let mut entries = std::collections::BTreeMap::new();
    let paths = accounts
        .iter()
        .chain(files)
        .map(|(path, _)| *path)
        .chain(links.iter().map(|(path, _)| *path));
    for path in paths {
        for above in std::path::Path::new(path).ancestors().skip(1) {
            let above = above.to_string_lossy();
            if !above.is_empty() {
                entries.insert(above.into_owned(), Entry::directory(0o755));
            }
        }
    }
    for (path, text) in accounts.iter().chain(files) {
        entries.insert((*path).to_owned(), Entry::file(*text, 0o644));
    }
    let mut image = Rootfs::seeded(entries).expect("a tree the image can hold");
    for (path, target) in links {
        image.link(&format!("/{path}"), target).expect("a link");
    }
    image
}

/// Verifies: M22.37, REQ-PERM-115. Technique: error guessing, a breaker: `at_console`, which the compiler refuses, in the system bus's directory of a package's files. Oracle: the compiler's refusal, which names its place as every located reader does (CONTRIBUTING.md, "Error handling").
/// The build refuses an image whose bus would not start for a policy file it
/// holds, naming the bus, the file, the line, the column and why -- the
/// broker's own compiler run over the image's files.
#[test]
fn a_bus_policy_file_the_bus_would_refuse_stops_the_image_naming_its_place_and_why() {
    let image = bus_policies(
        &[("usr/share/dbus-1/system.d/console.conf", AT_CONSOLE)],
        &[],
    );
    let Err(audit::Carries::BusPolicy { bus, why }) = audit::fit_to_ship(&image) else {
        panic!("a policy of at_console is refused");
    };
    assert_eq!(bus, "system");
    let refused = at_console_refused("/usr/share/dbus-1/system.d/console.conf");
    assert_eq!(why, refused);
    let said = audit::every_bus_policy_compiles(&image)
        .expect_err("refused")
        .to_string();
    assert_eq!(said, bus_policy_refused("system", &refused));
}

/// Verifies: M22.37, REQ-PERM-115. Technique: partition, the valid class of every kind of file the bus reads. Oracle: dbus-daemon(1)'s "CONFIGURATION FILE", whose forms these are.
/// An image whose policy files compile ships: a policy of a user the image's
/// own `/etc/passwd` defines, a `<limit>`, which the compiler sets aside, and
/// files of both buses in both directories.
#[test]
fn bus_policy_files_that_compile_with_the_image_s_own_accounts_ship() {
    let image = bus_policies(
        &[
            (
                "usr/share/dbus-1/system.d/org.example.Service.conf",
                "<busconfig>\n  <policy user=\"service\">\n    \
                 <allow own=\"org.example.Service\"/>\n  </policy>\n  \
                 <policy context=\"default\">\n    \
                 <allow send_destination=\"org.example.Service\"/>\n  </policy>\n  \
                 <limit name=\"max_replies_per_connection\">1024</limit>\n</busconfig>\n",
            ),
            (
                "etc/dbus-1/session.d/org.example.Session.conf",
                "<busconfig>\n  <policy context=\"default\">\n    \
                 <allow own=\"org.example.Session\"/>\n  </policy>\n</busconfig>\n",
            ),
            (
                "etc/dbus-1/system-local.conf",
                "<busconfig>\n  <policy user=\"101\">\n    \
                 <allow own=\"org.example.Local\"/>\n  </policy>\n</busconfig>\n",
            ),
        ],
        &[],
    );
    audit::every_bus_policy_compiles(&image)
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
    audit::fit_to_ship(&image).unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
}

/// Verifies: M22.37, REQ-PERM-115. Technique: partition, by what the link is (a file's, a directory's) and what it leads to (a file that compiles, one refused). Oracle: `path_resolution(7)`, as the bus's own `open(2)` follows a link.
/// A policy file is read where the bus reads it, through every symbolic link: a
/// file that is a link to another under `/usr/share/dbus-1`, and a directory of
/// the bus's that is a link to another.
#[test]
fn a_bus_policy_file_is_read_through_its_links_as_the_bus_reads_it() {
    let compiles = "<busconfig>\n  <policy context=\"default\">\n    \
                    <allow own=\"org.example.Linked\"/>\n  </policy>\n</busconfig>\n";
    // A file's link, to a file that compiles and to one refused.
    let linked = |target: &str| {
        bus_policies(
            &[
                ("usr/share/dbus-1/kept/compiles.conf", compiles),
                ("usr/share/dbus-1/kept/console.conf", AT_CONSOLE),
            ],
            &[("usr/share/dbus-1/system.d/linked.conf", target)],
        )
    };
    audit::every_bus_policy_compiles(&linked("../kept/compiles.conf"))
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
    let Err(audit::Carries::BusPolicy { bus, why }) =
        audit::every_bus_policy_compiles(&linked("/usr/share/dbus-1/kept/console.conf"))
    else {
        panic!("a link read as the file it names");
    };
    assert_eq!(bus, "system");
    assert_eq!(
        why,
        at_console_refused("/usr/share/dbus-1/system.d/linked.conf")
    );
    // A directory of the bus's that is a link to another.
    let image = bus_policies(
        &[("usr/share/dbus-1/elsewhere.d/console.conf", AT_CONSOLE)],
        &[("etc/dbus-1/system.d", "/usr/share/dbus-1/elsewhere.d")],
    );
    let Err(audit::Carries::BusPolicy { why, .. }) = audit::every_bus_policy_compiles(&image)
    else {
        panic!("a directory's link read as the directory it names");
    };
    assert_eq!(why, at_console_refused("/etc/dbus-1/system.d/console.conf"));
}

/// Verifies: M22.37, REQ-PERM-115. Technique: partition, by the bus. Oracle: dbus-daemon(1)'s `session.conf`, which includes `/etc/dbus-1/session.d`.
/// The session bus's files are held to the compiler as the system bus's are,
/// and a refusal names the session bus.
#[test]
fn a_refused_file_of_the_session_bus_is_refused_naming_the_session_bus() {
    let image = bus_policies(&[("etc/dbus-1/session.d/console.conf", AT_CONSOLE)], &[]);
    let Err(audit::Carries::BusPolicy { bus, why }) = audit::fit_to_ship(&image) else {
        panic!("a session bus's policy of at_console is refused");
    };
    assert_eq!(bus, "session");
    let refused = at_console_refused("/etc/dbus-1/session.d/console.conf");
    assert_eq!(why, refused);
    let said = audit::every_bus_policy_compiles(&image)
        .expect_err("refused")
        .to_string();
    assert_eq!(said, bus_policy_refused("session", &refused));
}
