// SPDX-License-Identifier: Apache-2.0

//! The claims about a key of one of systemd's own configuration files,
//! `systemd-setting`, answered from the file and its drop-ins as systemd
//! reads them, by the daemon itself (`atomos_testd::configuration`).

use std::path::Path;

use atomos_error::said;
use atomos_testd::configuration::in_effect;
use atomos_testd::setting::words;

use super::{Answer, shorten};

/// The claim that `key` in `[section]` of the configuration `file` under
/// `root` -- the machine's `/` -- holds the value, word by word, as the last
/// of the file and its drop-ins that assigns it says. A key none assigns
/// fails: the daemon's own default is not what the claim says.
pub(super) fn about(root: &Path, kind: &str, fields: &[&str]) -> Option<Answer> {
    if kind != "systemd-setting" {
        return None;
    }
    let [file, section, key, value] = fields else {
        return None;
    };
    let value = words(value);
    Some(match in_effect(root, file, section, key) {
        Err(error) => Answer::Failed(said(&error)),
        Ok(None) => Answer::Failed(format!(
            "no file of {file} assigns {key}= in [{section}]: the daemon's own default holds"
        )),
        Ok(Some((found, _))) if words(&found) == value => Answer::Ok,
        Ok(Some((found, path))) => Answer::compared(
            false,
            format!("{} says {key}={:?}", path.display(), shorten(&found)),
            value,
            shorten(&found),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::{Answer, about};

    #[test]
    fn a_systemd_setting_holds_where_the_last_assignment_says_the_value() {
        // Requirement: a key of systemd's configuration is held to the value
        // the daemon takes, its drop-ins read in their order. Technique:
        // equivalence classes of the answer -- held, said otherwise by a
        // later drop-in, assigned nowhere, unreadable, another kind. Oracle:
        // specification (docs/boot/testd.md, `systemd-setting`).
        let root = tempfile::tempdir().expect("a directory");
        let at = |path: &str| root.path().join(path);
        std::fs::create_dir_all(at("etc/systemd/coredump.conf.d")).expect("made");
        std::fs::write(
            at("etc/systemd/coredump.conf.d/atomos.conf"),
            "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
        )
        .expect("written");
        let asked = |key: &str, value: &str| {
            about(
                root.path(),
                "systemd-setting",
                &["systemd/coredump.conf", "Coredump", key, value],
            )
            .expect("a setting's claim")
        };
        assert_eq!(asked("Storage", "none"), Answer::Ok);
        assert_eq!(asked("ProcessSizeMax", " 0 "), Answer::Ok);
        std::fs::create_dir_all(at("run/systemd/coredump.conf.d")).expect("made");
        let broken = at("run/systemd/coredump.conf.d/zz-atomos-broken.conf");
        std::fs::write(&broken, "[Coredump]\nStorage=external\n").expect("written");
        assert_eq!(
            asked("Storage", "none"),
            Answer::compared(
                false,
                format!("{} says Storage=\"external\"", broken.display()),
                "none".to_owned(),
                "external".to_owned()
            )
        );
        let Answer::Failed(why) = asked("MaxUse", "0") else {
            panic!("a key nobody assigns held");
        };
        assert_eq!(
            why,
            "no file of systemd/coredump.conf assigns MaxUse= in [Coredump]: the daemon's own \
             default holds"
        );
        std::fs::write(&broken, b"\xff").expect("written");
        let Answer::Failed(why) = asked("Storage", "none") else {
            panic!("an unreadable drop-in held");
        };
        assert!(why.contains("could not be read"), "{why}");
        // Another kind, or another number of fields: not this claim.
        assert_eq!(about(root.path(), "file-equals", &["a", "b"]), None);
        assert_eq!(
            about(root.path(), "systemd-setting", &["a", "b", "c"]),
            None
        );
    }
}
