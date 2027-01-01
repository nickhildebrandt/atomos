// SPDX-License-Identifier: Apache-2.0

//! What dpkg and openssh-server's script leave in a tree as the sandbox
//! installs the package: its status, its list and its units enabled.

use std::collections::BTreeMap;

use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// The units openssh-server ships whose starting the `ssh` module decides,
/// each with the target its script enables it for and its `Type=`.
pub(super) const PACKAGED_UNITS: [(&str, &str, &str); 2] = [
    ("ssh.service", "multi-user.target", "simple"),
    ("sshd-keygen.service", "multi-user.target", "oneshot"),
];

/// What dpkg and openssh-server's script leave in `entries`, of `image`: the
/// package installed, the units it ships listed as its, and each of
/// [`PACKAGED_UNITS`] enabled for the target its `[Install]` section names.
pub(super) fn debians_scripts(image: &Rootfs, entries: &mut BTreeMap<String, Entry>) {
    use std::fmt::Write as _;
    let mut put = |path: &str, entry: Entry| {
        let mut parent = std::path::Path::new(path).parent();
        while let Some(directory) = parent.filter(|directory| !directory.as_os_str().is_empty()) {
            entries
                .entry(directory.display().to_string())
                .or_insert_with(|| Entry::directory(0o755));
            parent = directory.parent();
        }
        entries.insert(path.to_owned(), entry);
    };
    let status = format!(
        "{}\nPackage: openssh-server\nStatus: install ok installed\nVersion: 1:10.0p1-7\n",
        String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
    );
    put("var/lib/dpkg/status", Entry::file(status, 0o644));
    let listed = PACKAGED_UNITS
        .iter()
        .fold(String::new(), |mut listed, (unit, _, _)| {
            let _ = writeln!(listed, "/usr/lib/systemd/system/{unit}");
            listed
        });
    put(
        "var/lib/dpkg/info/openssh-server.list",
        Entry::file(listed, 0o644),
    );
    for (unit, target, kind) in PACKAGED_UNITS {
        let link = format!("etc/systemd/system/{target}.wants/{unit}");
        put(
            &format!("usr/lib/systemd/system/{unit}"),
            Entry::file(
                format!(
                    "[Service]\nType={kind}\nExecStart=/usr/bin/true\n\n[Install]\n\
                     WantedBy={target}\n"
                ),
                0o644,
            ),
        );
        put(
            &link,
            Entry {
                content: Content::Symlink(format!("/usr/lib/systemd/system/{unit}")),
                ..Entry::file("", 0o777)
            },
        );
    }
}
