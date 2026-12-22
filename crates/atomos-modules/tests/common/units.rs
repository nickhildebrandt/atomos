// SPDX-License-Identifier: Apache-2.0

//! Units the unit module renders, read back: what the unit module's tests
//! share.

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Mount, Service};

/// The directives of a rendered unit, by name, with the last value winning —
/// which is how systemd reads a file where one appears twice.
pub(crate) fn directives(unit: &str) -> std::collections::BTreeMap<String, String> {
    unit.lines()
        .filter(|line| !line.starts_with('[') && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect()
}

/// The unit `install` writes for a service.
pub(crate) fn unit_of(service: &Service) -> String {
    let mut rootfs = Rootfs::new();
    systemd::install(&mut rootfs, service)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let file = format!("/etc/systemd/system/{}.service", service.name);
    String::from_utf8(rootfs.read(&file).expect("the unit is written").to_vec())
        .expect("a unit is text")
}

/// A service that asks for nothing.
pub(crate) fn plain() -> Service {
    Service::new("thing", "A thing that runs").running(&["/usr/bin/thing"])
}

/// Unbound's hardening drop-in, as the build writes it.
pub(crate) const UNBOUND_HARDENING: &str =
    "/etc/systemd/system/unbound.service.d/90-atomos-hardening.conf";

/// The words that start a daemon an oracle starts in the sandbox of `unit`
/// as far as the address families it may open: the last
/// `RestrictAddressFamilies=` of the unit `image` holds at `unit`, installed
/// as the seccomp filter systemd installs for it, written to `filter`
/// (CONTRIBUTING §7, `atomos_testkit::oracle::confined`).
pub(crate) fn confined(image: &Rootfs, unit: &str, filter: &std::path::Path) -> String {
    let written = crate::common::files::text(image, unit);
    let families: Vec<&str> = written
        .lines()
        .filter_map(|line| line.strip_prefix("RestrictAddressFamilies="))
        .next_back()
        .unwrap_or_else(|| panic!("{unit} restricts the families its daemon opens"))
        .split(' ')
        .collect();
    atomos_testkit::oracle::confined(&families, filter)
}

/// What `sshd-keygen.service` asks in Debian: a first boot, and two questions
/// about `/etc/ssh` that the drop-in has to keep.
pub(crate) const PACKAGED_KEYGEN: &str = "[Unit]\n\
    Description=OpenBSD Secure Shell server key generation\n\
    ConditionFirstBoot=yes\n\
    ConditionPathIsReadWrite=/etc/ssh\n\
    ConditionPathIsSymbolicLink=!/etc/ssh\n\
    [Service]\n\
    Type=oneshot\n\
    ExecStart=/usr/bin/ssh-keygen -A\n";

/// A mount of the pool `system`'s dataset `srv` at this path.
pub(crate) fn mount_at(path: &str) -> Mount {
    Mount {
        what: "/dev/disk/by-label/system".to_owned(),
        path: path.to_owned(),
        kind: "btrfs".to_owned(),
        options: vec!["subvol=/srv".to_owned()],
        because: "The dataset srv of the pool system".to_owned(),
    }
}
