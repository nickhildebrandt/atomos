// SPDX-License-Identifier: Apache-2.0

//! The claims about the kernel's settings, `kernel-setting` and
//! `kernel-setting-not`, answered from `/proc/sys` by the daemon itself
//! (`atomos_testd::setting`).

use std::path::Path;

use atomos_error::said;

use super::{Answer, shorten};

/// [`about`], asked of the running kernel's own settings, under
/// [`atomos_testd::setting::ROOT`].
pub(super) fn of_the_machine(kind: &str, fields: &[&str]) -> Option<Answer> {
    about(Path::new(atomos_testd::setting::ROOT), kind, fields)
}

/// The claims about a kernel setting, read under `root` -- `/proc/sys` --
/// by its name (`atomos_testd::setting`): every setting the name matches
/// holds the value, word by word, or -- `kernel-setting-not` -- holds
/// another. A name that matches no setting fails either: a claim over
/// nothing would hold whatever the kernel did.
pub(super) fn about(root: &Path, kind: &str, fields: &[&str]) -> Option<Answer> {
    let held = match kind {
        "kernel-setting" => true,
        "kernel-setting-not" => false,
        _ => return None,
    };
    let [name, value] = fields else {
        return None;
    };
    let settings = match atomos_testd::setting::settings(name, root) {
        Ok(settings) => settings,
        Err(error) => return Some(Answer::Failed(said(&error))),
    };
    let value = atomos_testd::setting::words(value);
    let mut found = Vec::with_capacity(settings.count());
    for path in settings.each() {
        match atomos_testd::setting::read(path) {
            Ok(holds) => found.push((path, holds)),
            Err(error) => return Some(Answer::Failed(said(&error))),
        }
    }
    let of = if settings.count() > 1 {
        format!(", of the {} settings {name} matches", settings.count())
    } else {
        String::new()
    };
    Some(
        match found.iter().find(|(_, holds)| (*holds == value) != held) {
            // What the kernel holds, one setting's value a line: as asked
            // where it held, another where `-not` held.
            None => Answer::Ok(super::value(
                found
                    .iter()
                    .map(|(_, holds)| holds.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
            )),
            Some((path, holds)) if held => Answer::compared(
                false,
                format!("{} holds {:?}{of}", path.display(), shorten(holds)),
                value,
                shorten(holds),
            ),
            Some((path, _)) => Answer::Failed(format!(
                "{} holds {value:?}{of}, and is to hold another",
                path.display()
            )),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{Answer, about};
    use crate::answer::value;

    /// A tree that stands for /proc/sys, with a setting of each kind a
    /// claim asks: one value, several, every interface's, and one that
    /// cannot be read as text.
    fn kernel_settings() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        for (path, value) in [
            ("net/ipv4/ip_forward", &b"1\n"[..]),
            ("net/ipv4/ip_local_port_range", b"32768\t60999\n"),
            ("net/ipv4/conf/all/send_redirects", b"0\n"),
            ("net/ipv4/conf/eth0.10/send_redirects", b"0\n"),
            ("net/ipv4/conf/lo/send_redirects", b"1\n"),
            ("net/ipv4/unread", b"\xff\n"),
        ] {
            let at = root.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, value).expect("written");
        }
        root
    }

    #[test]
    fn a_kernel_setting_holds_where_every_setting_its_name_matches_holds_the_value() {
        // Requirement: a kernel setting is read under /proc/sys by its name,
        // a `*` over every interface. Technique: a tree standing for
        // /proc/sys. Oracle: specification (docs/boot/testd.md,
        // `kernel-setting`).
        let root = kernel_settings();
        let asked = |kind: &str, name: &str, value: &str| {
            about(root.path(), kind, &[name, value]).expect("a setting's claim")
        };
        let at = |path: &str| root.path().join(path).display().to_string();
        assert_eq!(
            asked("kernel-setting", "net.ipv4.ip_forward", "1"),
            Answer::Ok(value("1"))
        );
        assert_eq!(
            asked("kernel-setting-not", "net.ipv4.ip_forward", "0"),
            Answer::Ok(value("1"))
        );
        // Word by word, as the kernel prints several.
        assert_eq!(
            asked(
                "kernel-setting",
                "net.ipv4.ip_local_port_range",
                "32768 60999"
            ),
            Answer::Ok(value("32768 60999"))
        );
        assert_eq!(
            asked("kernel-setting", "net.ipv4.ip_forward", "0"),
            Answer::compared(
                false,
                format!("{} holds \"1\"", at("net/ipv4/ip_forward")),
                "0".to_owned(),
                "1".to_owned()
            )
        );
        assert_eq!(
            asked("kernel-setting-not", "net.ipv4.ip_forward", "1"),
            Answer::Failed(format!(
                "{} holds \"1\", and is to hold another",
                at("net/ipv4/ip_forward")
            ))
        );
    }

    #[test]
    fn a_kernel_setting_over_every_interface_holds_on_each_and_one_over_nothing_never() {
        // Requirement: a `*` names every interface's setting, and a name
        // that matches nothing never holds. Technique and oracle as above.
        let root = kernel_settings();
        let asked = |kind: &str, name: &str, value: &str| {
            about(root.path(), kind, &[name, value]).expect("a setting's claim")
        };
        let at = |path: &str| root.path().join(path).display().to_string();
        // Every interface's, by a `*`, and a dot within a part written `/`.
        assert_eq!(
            asked("kernel-setting", "net.ipv4.conf.*.send_redirects", "0"),
            Answer::compared(
                false,
                format!(
                    "{} holds \"1\", of the 3 settings net.ipv4.conf.*.send_redirects matches",
                    at("net/ipv4/conf/lo/send_redirects")
                ),
                "0".to_owned(),
                "1".to_owned()
            )
        );
        assert_eq!(
            asked("kernel-setting-not", "net.ipv4.conf.*.send_redirects", "0"),
            Answer::Failed(format!(
                "{} holds \"0\", of the 3 settings net.ipv4.conf.*.send_redirects matches, and is \
                 to hold another",
                at("net/ipv4/conf/all/send_redirects")
            ))
        );
        assert_eq!(
            asked(
                "kernel-setting",
                "net.ipv4.conf.eth0/10.send_redirects",
                "0"
            ),
            Answer::Ok(value("0"))
        );
        // Nothing matched, no name at all, and a value that cannot be read:
        // failed, never held.
        for (name, why) in [
            (
                "net.ipv4.conf.wg*.send_redirects",
                "matches no setting under".to_owned(),
            ),
            (
                "net.ipv4.forwarding",
                "holds no setting net/ipv4/forwarding".to_owned(),
            ),
            ("net..ipv4", "is no sysctl key".to_owned()),
            ("net.ipv4.unread", at("net/ipv4/unread")),
        ] {
            for kind in ["kernel-setting", "kernel-setting-not"] {
                let Answer::Failed(said) = asked(kind, name, "0") else {
                    panic!("{kind} {name} did not fail");
                };
                assert!(said.contains(&why), "{kind} {name}: {said}");
            }
        }
        // Another kind, or another number of fields: not a setting's claim.
        assert_eq!(about(root.path(), "file-equals", &["a", "b"]), None);
        assert_eq!(about(root.path(), "kernel-setting", &["a"]), None);
    }
}
