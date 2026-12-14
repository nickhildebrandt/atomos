// SPDX-License-Identifier: Apache-2.0

//! Units the unit module renders, read back: what the unit module's tests
//! share.

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Service};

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
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let file = format!("/etc/systemd/system/{}.service", service.name);
    String::from_utf8(rootfs.read(&file).expect("the unit is written").to_vec())
        .expect("a unit is text")
}

/// A service that asks for nothing.
pub(crate) fn plain() -> Service {
    Service::new("thing", "A thing that runs").running(&["/usr/bin/thing"])
}
