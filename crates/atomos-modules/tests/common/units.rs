// SPDX-License-Identifier: Apache-2.0

//! Units the unit module renders, read back: what the unit module's tests
//! share.

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, First, Service, Timer};
use atomos_program_manifest::{Kind, Limits, ProgramManifest, Restart, Variable};

/// The directives of a rendered unit, by name, with the last value winning —
/// which is how systemd reads a file where one appears twice.
pub(crate) fn directives(unit: &str) -> std::collections::BTreeMap<String, String> {
    unit.lines()
        .filter(|line| !line.starts_with('[') && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect()
}

/// The lines of `unit` that set `directive`, each value as written.
pub(crate) fn values_of<'a>(unit: &'a str, directive: &str) -> Vec<&'a str> {
    let prefix = format!("{directive}=");
    unit.lines()
        .filter_map(|line| line.strip_prefix(prefix.as_str()))
        .collect()
}

/// The unit `install` writes for a service.
pub(crate) fn unit_of(service: &Service) -> String {
    let mut rootfs = Rootfs::new();
    systemd::install(&mut rootfs, atomos_modules::systemd::ID, service)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let file = format!("/etc/systemd/system/{}.service", service.program.name);
    String::from_utf8(rootfs.read(&file).expect("the unit is written").to_vec())
        .expect("a unit is text")
}

/// `name`, a name a unit sets.
pub(crate) fn variable(name: &'static str) -> Variable {
    Variable::new(name).expect("a name a unit sets")
}

/// A program that asks for nothing, and is bounded as every program that
/// runs beyond its start is (decision 0411 item 8): throttled above a
/// mebibyte, four tasks.
pub(crate) fn plain() -> ProgramManifest {
    ProgramManifest {
        limits: Limits::throttled(1 << 20, 4),
        ..ProgramManifest::new("thing", "A thing that runs").running(&["/usr/bin/thing"])
    }
}

/// A service of the program that asks for nothing.
pub(crate) fn plain_service() -> Service {
    Service::declared(plain())
}

/// Unbound's unit, atomos's own, as the build writes it and the running
/// machine's claim asks systemd for it.
pub(crate) fn unbound_unit() -> String {
    atomos_config::expectations::resolver_unit_file()
}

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

/// The module the units here are enabled for, as the unit builder's own.
pub(crate) const BUILDER: atomos_modulekit::module::ModuleId = atomos_modules::systemd::ID;

/// The oneshot `thing`, which a timer starts.
pub(crate) fn timed() -> Service {
    let mut program = ProgramManifest::new("thing", "Do the thing").running(&["/usr/bin/true"]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    Service::declared(program)
}

/// A timer for `service`, monthly, at its date alone.
pub(crate) fn monthly(service: &Service) -> Timer<'_> {
    Timer {
        service,
        description: "Do the thing every month",
        calendar: "monthly",
        spread: "1d",
        first: First::AtItsDate,
    }
}
