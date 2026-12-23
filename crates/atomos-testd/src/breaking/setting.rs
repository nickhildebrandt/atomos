// SPDX-License-Identifier: Apache-2.0

//! How a kernel setting's claim is broken on a running machine: the last
//! setting its name matches under `/proc/sys` given another value, and
//! what it held -- with what the kernel derives from its change -- given
//! back (docs/boot/testd.md, "How each claim is broken").

use std::path::Path;

use atomos_error::said;

use super::Undo;

/// A claim that the settings `name` matches under `root` hold `value` --
/// or, not `held`, hold another -- broken: the last of them, in the order
/// of their paths -- an interface's where the name matches every
/// interface's, `all` and `default` sorting first -- given another value
/// ([`atomos_testd::setting::another`]), or the value itself; and what it
/// held, to give it back -- with what the kernel derives from its change
/// ([`atomos_testd::setting::derived`]) as it was, given back after it.
pub(super) fn set_otherwise(
    root: &Path,
    name: &str,
    value: &str,
    held: bool,
) -> Result<Undo, String> {
    let last = atomos_testd::setting::settings(name, root)
        .map_err(|error| said(&error))?
        .last;
    let value = if held {
        atomos_testd::setting::another(value)
    } else {
        atomos_testd::setting::words(value)
    };
    let was = std::fs::read(&last)
        .map_err(|error| format!("reading {}: {}", last.display(), said(&error)))?;
    let mut held = vec![(last.clone(), was)];
    for derived in atomos_testd::setting::derived(root, &last) {
        let was = std::fs::read(&derived)
            .map_err(|error| format!("reading {}: {}", derived.display(), said(&error)))?;
        held.push((derived, was));
    }
    atomos_testd::setting::write(&last, &value).map_err(|error| said(&error))?;
    Ok(Undo::Writes(held))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    use super::super::tests::{by_its_kind, scratch};
    use super::super::{ByItsKind, Outcome, applied};
    use super::set_otherwise;
    use crate::held;

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_kernel_setting_is_given_another_value_on_its_last_match_and_given_back() {
        // Requirement: a kernel setting's claim is broken as its kind is
        // (docs/boot/testd.md, "How each claim is broken"), on the last
        // setting its name matches, and mended to what it held. Technique: a
        // tree standing for /proc/sys. Oracle: the files' contents.
        assert_eq!(
            by_its_kind("kernel-setting", &["net.ipv4.conf.*.send_redirects", "0"]),
            Ok((
                ByItsKind::Set {
                    root: PathBuf::from("/proc/sys"),
                    name: "net.ipv4.conf.*.send_redirects".to_owned(),
                    value: "0".to_owned(),
                    held: true,
                },
                Outcome::Otherwise
            ))
        );
        assert_eq!(
            by_its_kind("kernel-setting-not", &["kernel.sysrq", "1"]),
            Ok((
                ByItsKind::Set {
                    root: PathBuf::from("/proc/sys"),
                    name: "kernel.sysrq".to_owned(),
                    value: "1".to_owned(),
                    held: false,
                },
                Outcome::Otherwise
            ))
        );
        let root = scratch("setting");
        let card = |name: &str| {
            root.path()
                .join(format!("net/ipv4/conf/{name}/send_redirects"))
        };
        for name in ["all", "eth0.10", "lo"] {
            std::fs::create_dir_all(card(name).parent().expect("a parent")).expect("made");
            std::fs::write(card(name), "0\n").expect("written");
        }
        let undo = applied(
            ByItsKind::Set {
                root: root.path().to_owned(),
                name: "net.ipv4.conf.*.send_redirects".to_owned(),
                value: "0".to_owned(),
                held: true,
            },
            held::MACHINE,
        )
        .expect("broken");
        // The last, by its path: the loopback's.
        let held = |name: &str| std::fs::read_to_string(card(name)).expect("read");
        assert_eq!(
            [held("all"), held("eth0.10"), held("lo")],
            ["0\n", "0\n", "1\n"]
        );
        undo.apply(held::MACHINE).expect("mended");
        assert_eq!(held("lo"), "0\n");
        // Held to another: given the value itself.
        let undo = set_otherwise(
            root.path(),
            "net/ipv4/conf/eth0.10/send_redirects",
            "1",
            false,
        )
        .expect("broken");
        assert_eq!(held("eth0.10"), "1\n");
        undo.apply(held::MACHINE).expect("mended");
        assert_eq!(held("eth0.10"), "0\n");
        // IPv4's forwarding of every interface: put back, and after it what
        // its change derives -- here the redirects the kernel turns on as
        // forwarding goes back off, written as the kernel would.
        for (path, value) in [
            ("net/ipv4/ip_forward", "0\n"),
            ("net/ipv4/conf/all/accept_redirects", "0\n"),
        ] {
            std::fs::write(root.path().join(path), value).expect("written");
        }
        let undo = set_otherwise(root.path(), "net.ipv4.ip_forward", "0", true).expect("broken");
        let setting = |path: &str| std::fs::read_to_string(root.path().join(path)).expect("read");
        assert_eq!(setting("net/ipv4/ip_forward"), "1\n");
        std::fs::write(
            root.path().join("net/ipv4/conf/all/accept_redirects"),
            "1\n",
        )
        .expect("written");
        undo.apply(held::MACHINE).expect("mended");
        assert_eq!(
            [
                setting("net/ipv4/ip_forward"),
                setting("net/ipv4/conf/all/accept_redirects")
            ],
            ["0\n", "0\n"]
        );
        // A name that matches nothing, and a setting the kernel refuses: no
        // breaker, and why.
        let why = set_otherwise(root.path(), "net.ipv4.conf.wg*.send_redirects", "0", true)
            .map(|_| ())
            .expect_err("nothing to break");
        assert!(why.contains("matches no setting under"), "{why}");
        std::fs::write(root.path().join("held"), "0\n").expect("written");
        std::fs::set_permissions(
            root.path().join("held"),
            std::fs::Permissions::from_mode(0o000),
        )
        .expect("a mode");
        let why = set_otherwise(root.path(), "held", "0", true)
            .map(|_| ())
            .expect_err("not readable");
        assert!(why.starts_with("reading "), "{why}");
    }
}
