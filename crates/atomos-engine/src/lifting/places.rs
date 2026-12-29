// SPDX-License-Identifier: Apache-2.0

//! Where bytes atomos did not write may land, and where they never may:
//! the closed list of activation points and trust anchors (decision 0326
//! point 13, the study's D-11), kept here alone; what the package step
//! owns; the places a booted machine writes, which no program of the
//! image may be run from (D-30's lifting clause); and the schedulers
//! atomos does not run.
//!
//! Every path is an image's key: no leading `/`.

use core::fmt;

use atomos_objects::NormalPath;

/// An activation point or a trust anchor: a place whose bytes run, or are
/// trusted, outside every review -- refused naming the path, and held until
/// acknowledged path by path only where no typed form can exist (decision
/// 0326 point 13). The closed list, whole: a place that is not one of these
/// is no activation point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Point {
    /// A systemd generator, which writes units at every boot and at every
    /// reload (systemd.generator(7)), and an environment generator.
    Generator,
    /// A drop-in for every unit of a type -- `service.d/` beside the units
    /// (systemd.unit(5)) -- which reaches every service atomos writes.
    TopLevelDropIn,
    /// systemd-tmpfiles' configuration beyond a directory made: a file
    /// written, a link laid, an owner or a mode changed at every boot
    /// (tmpfiles.d(5)). A file of `d` lines alone has its typed form, the
    /// `Tmpfiles` resource.
    Tmpfiles,
    /// A udev rule that runs a program or starts a unit -- `RUN`,
    /// `PROGRAM`, `IMPORT{program}`, or a unit `SYSTEMD_WANTS` names (udev(7),
    /// systemd.device(5)) -- as root at every event it matches.
    UdevProgram,
    /// modprobe's `install` or `remove`, a command run as root in place of
    /// loading or unloading a module (modprobe.d(5)).
    ModprobeCommand,
    /// A bus's activation file, which starts a program for a name asked
    /// for on the bus (D-Bus specification, "Message Bus Starting
    /// Services").
    BusActivation,
    /// A kernel parameter naming a program the kernel runs as root --
    /// `core_pattern`, to which it pipes every crash (core(5)), `modprobe`,
    /// which it runs for every module it asks for, `poweroff_cmd` and
    /// `hotplug` (the kernel's sysctl/kernel documentation). Its typed form
    /// is the `Sysctl` resource.
    KernelProgram,
    /// The service manager's own configuration, `system.conf`, `user.conf`
    /// and their drop-ins (systemd-system.conf(5)), whose
    /// `DefaultEnvironment=` and `ManagerEnvironment=` reach every service.
    /// Its typed form is the `DropIn` resource on the manager.
    ManagerConfiguration,
    /// A binary format of binfmt.d(5): an interpreter the kernel runs for
    /// every file of the format executed, with the file's credentials
    /// where its flags say so.
    BinaryFormat,
    /// The dynamic loader's `/etc/ld.so.preload`, loaded into every
    /// program (ld.so(8)).
    LoaderPreload,
    /// The dynamic loader's search path, `/etc/ld.so.conf` and its
    /// directory (ldconfig(8)).
    LoaderPath,
    /// PAM's configuration (pam.d(5)), which decides who logs in.
    Pam,
    /// The name service switch's configuration and its modules
    /// (nsswitch.conf(5)), which decide who an account is.
    NameService,
    /// sudo's configuration (sudoers(5)).
    Sudoers,
    /// polkit's actions and rules (polkit(8)), which decide who may ask a
    /// privileged service.
    Polkit,
    /// A store of trusted certificate authorities.
    TrustStore,
    /// dpkg's configuration directory.
    PackageManagerConfiguration,
    /// apt's configuration directory.
    PackageFetcherConfiguration,
}

impl Point {
    /// The closed list, whole, in its order.
    pub const ALL: [Self; 18] = [
        Self::Generator,
        Self::TopLevelDropIn,
        Self::Tmpfiles,
        Self::UdevProgram,
        Self::ModprobeCommand,
        Self::BusActivation,
        Self::KernelProgram,
        Self::ManagerConfiguration,
        Self::BinaryFormat,
        Self::LoaderPreload,
        Self::LoaderPath,
        Self::Pam,
        Self::NameService,
        Self::Sudoers,
        Self::Polkit,
        Self::TrustStore,
        Self::PackageManagerConfiguration,
        Self::PackageFetcherConfiguration,
    ];

    /// Whether a typed form of it exists, which a person declares instead:
    /// then it is refused, never acknowledged (decision 0326 point 13).
    #[must_use]
    pub const fn typed(self) -> bool {
        matches!(self, Self::KernelProgram | Self::ManagerConfiguration)
    }

    /// How a project declares what it meant by laying it: its typed form,
    /// or an acknowledgement of the path with the bytes it holds.
    #[must_use]
    pub const fn declared(self) -> &'static str {
        match self {
            Self::KernelProgram => {
                "a project that means it declares the kernel parameter as a Sysctl resource of its \
                 own"
            }
            Self::ManagerConfiguration => {
                "a project that means it declares a DropIn resource on the service manager, \
                 system.conf or user.conf"
            }
            _ => "a project that means it acknowledges this path for the facts its finding names",
        }
    }

    /// The point a path is by its place alone; the four that are so by
    /// what a file says -- [`Point::Tmpfiles`], [`Point::UdevProgram`],
    /// [`Point::ModprobeCommand`] and [`Point::KernelProgram`] -- are found
    /// by reading the file as its kind ([`super::kinds`]).
    #[must_use]
    pub fn at(key: &str) -> Option<Self> {
        if UNIT_DIRECTORIES.into_iter().any(|directory| {
            key.strip_prefix(directory)
                .and_then(|rest| rest.strip_prefix('/'))
                .and_then(|rest| rest.split_once('/'))
                .is_some_and(|(first, _)| top_level_drop_in(first))
        }) {
            return Some(Self::TopLevelDropIn);
        }
        if name_service_module(key) {
            return Some(Self::NameService);
        }
        PLACES
            .into_iter()
            .find(|(place, _)| within(key, place))
            .map(|(_, point)| point)
    }
}

/// The directories of the units, each of which a drop-in for every unit
/// of a type may lie in (systemd.unit(5)).
const UNIT_DIRECTORIES: [&str; 8] = [
    "etc/systemd/system",
    "etc/systemd/system.control",
    "etc/systemd/system.attached",
    "usr/local/lib/systemd/system",
    "usr/lib/systemd/system",
    "etc/systemd/user",
    "usr/local/lib/systemd/user",
    "usr/lib/systemd/user",
];

/// The closed list's places that are so by their path alone, a file or a
/// directory each, with the point each is: everything of [`Point`] but a
/// drop-in for every unit of a type and a name service's module, which
/// are so by their names, and what is so by what a file says.
const PLACES: [(&str, Point); 48] = [
    ("etc/systemd/system-generators", Point::Generator),
    ("etc/systemd/user-generators", Point::Generator),
    (
        "etc/systemd/system-environment-generators",
        Point::Generator,
    ),
    ("etc/systemd/user-environment-generators", Point::Generator),
    ("usr/local/lib/systemd/system-generators", Point::Generator),
    ("usr/local/lib/systemd/user-generators", Point::Generator),
    (
        "usr/local/lib/systemd/system-environment-generators",
        Point::Generator,
    ),
    (
        "usr/local/lib/systemd/user-environment-generators",
        Point::Generator,
    ),
    ("usr/lib/systemd/system-generators", Point::Generator),
    ("usr/lib/systemd/user-generators", Point::Generator),
    (
        "usr/lib/systemd/system-environment-generators",
        Point::Generator,
    ),
    (
        "usr/lib/systemd/user-environment-generators",
        Point::Generator,
    ),
    ("usr/share/dbus-1/system-services", Point::BusActivation),
    ("usr/share/dbus-1/services", Point::BusActivation),
    (
        "usr/local/share/dbus-1/system-services",
        Point::BusActivation,
    ),
    ("usr/local/share/dbus-1/services", Point::BusActivation),
    ("etc/dbus-1/system-services", Point::BusActivation),
    ("etc/dbus-1/services", Point::BusActivation),
    ("etc/systemd/system.conf", Point::ManagerConfiguration),
    ("etc/systemd/user.conf", Point::ManagerConfiguration),
    ("etc/systemd/system.conf.d", Point::ManagerConfiguration),
    ("etc/systemd/user.conf.d", Point::ManagerConfiguration),
    (
        "usr/local/lib/systemd/system.conf.d",
        Point::ManagerConfiguration,
    ),
    (
        "usr/local/lib/systemd/user.conf.d",
        Point::ManagerConfiguration,
    ),
    ("usr/lib/systemd/system.conf.d", Point::ManagerConfiguration),
    ("usr/lib/systemd/user.conf.d", Point::ManagerConfiguration),
    ("etc/binfmt.d", Point::BinaryFormat),
    ("usr/local/lib/binfmt.d", Point::BinaryFormat),
    ("usr/lib/binfmt.d", Point::BinaryFormat),
    ("etc/ld.so.preload", Point::LoaderPreload),
    ("etc/ld.so.conf", Point::LoaderPath),
    ("etc/ld.so.conf.d", Point::LoaderPath),
    ("etc/pam.conf", Point::Pam),
    ("etc/pam.d", Point::Pam),
    ("usr/lib/pam.d", Point::Pam),
    ("etc/nsswitch.conf", Point::NameService),
    ("etc/sudoers", Point::Sudoers),
    ("etc/sudoers.d", Point::Sudoers),
    ("etc/polkit-1", Point::Polkit),
    ("usr/share/polkit-1", Point::Polkit),
    ("etc/ssl/certs", Point::TrustStore),
    ("etc/ca-certificates", Point::TrustStore),
    ("etc/ca-certificates.conf", Point::TrustStore),
    ("usr/share/ca-certificates", Point::TrustStore),
    ("usr/local/share/ca-certificates", Point::TrustStore),
    ("etc/pki", Point::TrustStore),
    ("etc/dpkg/dpkg.cfg.d", Point::PackageManagerConfiguration),
    ("etc/apt/apt.conf.d", Point::PackageFetcherConfiguration),
];

/// Whether `key` is or lies above a place of the closed list, or one of
/// the units' directories a drop-in for every unit of a type lies in:
/// where a link would lead a reader of that place to files no lifting
/// read.
#[must_use]
pub fn above_the_closed_list(key: &str) -> bool {
    PLACES
        .into_iter()
        .map(|(place, _)| place)
        .chain(UNIT_DIRECTORIES)
        .any(|place| within(place, key))
}

/// What it is, as a refusal names it.
impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Generator => "a systemd generator",
            Self::TopLevelDropIn => "a drop-in for every unit of a type",
            Self::Tmpfiles => "systemd-tmpfiles' configuration beyond a directory made",
            Self::UdevProgram => "a udev rule that runs a program or starts a unit",
            Self::ModprobeCommand => "modprobe's install or remove command",
            Self::BusActivation => "a bus's activation file",
            Self::KernelProgram => "a kernel parameter naming a program the kernel runs as root",
            Self::ManagerConfiguration => "the service manager's own configuration",
            Self::BinaryFormat => "a binary format the kernel runs an interpreter for",
            Self::LoaderPreload => "the dynamic loader's preload list",
            Self::LoaderPath => "the dynamic loader's search path",
            Self::Pam => "PAM's configuration",
            Self::NameService => "the name service switch",
            Self::Sudoers => "sudo's configuration",
            Self::Polkit => "polkit's actions and rules",
            Self::TrustStore => "a store of trusted certificate authorities",
            Self::PackageManagerConfiguration => "dpkg's configuration",
            Self::PackageFetcherConfiguration => "apt's configuration",
        })
    }
}

/// Whether a directory's name beside the units is a drop-in directory for
/// every unit of a type, `service.d` -- or for every unit whose name begins
/// with a prefix, `foo-.service.d` (systemd.unit(5)).
fn top_level_drop_in(name: &str) -> bool {
    let Some(unit) = name.strip_suffix(".d") else {
        return false;
    };
    let kind = match unit.rsplit_once('.') {
        None => unit,
        Some((prefix, kind)) if prefix.ends_with('-') => kind,
        Some(_) => return false,
    };
    UNIT_TYPES.contains(&kind)
}

/// The types of systemd's units (systemd.unit(5)).
pub(super) const UNIT_TYPES: [&str; 11] = [
    "service",
    "socket",
    "device",
    "mount",
    "automount",
    "swap",
    "target",
    "path",
    "timer",
    "slice",
    "scope",
];

/// Whether a path is a module of the name service switch, which glibc
/// loads by its name, `libnss_<service>.so.2`, from the loader's
/// directories (nsswitch.conf(5)).
fn name_service_module(key: &str) -> bool {
    key.rsplit_once('/').is_some_and(|(directory, name)| {
        (directory.starts_with("usr/lib") || directory.starts_with("usr/local/lib"))
            && name.starts_with("libnss_")
            && name.contains(".so")
    })
}

/// Whether `key` is `directory` or lies below it.
pub(super) fn within(key: &str, directory: &str) -> bool {
    key == directory
        || key
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a path is the package step's own -- dpkg's database, apt's
/// state, sources and keyrings -- which no other action changes: a change
/// there would install a package or a source beside the step that owns
/// them (decision 0326 point 14; the coordinator's amendment of
/// 2026-12-23: a command whose output changes them is refused by name).
#[must_use]
pub fn package_step_s(key: &str) -> bool {
    [
        "var/lib/dpkg",
        "var/lib/apt",
        "etc/apt",
        "etc/dpkg",
        "usr/share/keyrings",
    ]
    .into_iter()
    .any(|directory| within(key, directory))
}

/// The places a booted machine writes, from which no program of the image
/// is run, no library loaded and no link leads (the study's D-30, its
/// lifting clause): `/var`, `/home`, `/srv`, `/tmp`, `/run`, and each
/// pool's datasets.
const WRITABLE: [&str; 5] = ["/var", "/home", "/srv", "/tmp", "/run"];

/// Whether `path`, absolute, lies in a place a booted machine writes:
/// `/var`, `/home`, `/srv`, `/tmp`, `/run`, or one of `pools`. The path is
/// read as systemd and the kernel read it -- quotes taken off wherever they
/// stand, a specifier of systemd.unit(5) filled in, slashes doubled, `.`
/// and a trailing slash saying nothing --; one that climbs by `..`, which
/// the kernel reads through whatever link it climbs out of, is still no
/// path in its one spelling, holds an escape, or names a place by a
/// specifier not read here, is taken to be such a place, never to be
/// none. A relative path is no place.
#[must_use]
pub fn writable(path: &str, pools: &[NormalPath]) -> bool {
    let unquoted: String = path.chars().filter(|c| !matches!(c, '"' | '\'')).collect();
    let Some(path) = specified(&unquoted) else {
        return true;
    };
    if !path.starts_with('/') {
        return false;
    }
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            // The kernel climbs from where a link led, which the text
            // does not say.
            ".." => return true,
            name => components.push(name),
        }
    }
    let Ok(path) = NormalPath::read(&format!("/{}", components.join("/"))) else {
        return true;
    };
    WRITABLE
        .into_iter()
        .filter_map(|place| NormalPath::read(place).ok())
        .chain(pools.iter().cloned())
        .any(|place| path.within(&place))
}

/// A path with the specifier it starts with filled in, as systemd fills
/// it for a system service (systemd.unit(5), "Specifiers"): the state,
/// cache, log, runtime and temporary directories, the home and the
/// configuration's. None where it holds an escape or another specifier,
/// which may name any place.
fn specified(path: &str) -> Option<String> {
    if path.contains('\\') {
        return None;
    }
    let Some(rest) = path.strip_prefix('%') else {
        return (!path.contains('%')).then(|| path.to_owned());
    };
    let (specifier, rest) = rest.split_at_checked(1)?;
    let place = match specifier {
        "S" => "/var/lib",
        "C" => "/var/cache",
        "L" => "/var/log",
        "t" => "/run",
        "T" => "/tmp",
        "V" => "/var/tmp",
        "h" => "/home",
        "E" => "/etc",
        _ => return None,
    };
    (!rest.contains('%')).then(|| format!("{place}{rest}"))
}

/// A scheduler atomos does not run: what a file laid for one says is never
/// done (decision 0326 point 14). A timer unit is the typed form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scheduler {
    /// cron's tables and its periodic directories.
    Cron,
    /// System V's init scripts and their run-level links.
    Init,
}

impl Scheduler {
    /// The scheduler a path is laid for, if any.
    #[must_use]
    pub fn of(key: &str) -> Option<Self> {
        let cron = [
            "etc/cron.d",
            "etc/cron.hourly",
            "etc/cron.daily",
            "etc/cron.weekly",
            "etc/cron.monthly",
            "etc/cron.yearly",
            "var/spool/cron",
        ]
        .into_iter()
        .any(|directory| within(key, directory))
            || key == "etc/crontab";
        let init = within(key, "etc/init.d")
            || key == "etc/rc.local"
            || key
                .strip_prefix("etc/rc")
                .and_then(|rest| rest.split_once(".d"))
                .is_some_and(|(level, rest)| {
                    matches!(level, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "S")
                        && (rest.is_empty() || rest.starts_with('/'))
                });
        if cron {
            Some(Self::Cron)
        } else if init {
            Some(Self::Init)
        } else {
            None
        }
    }
}

/// What it is, as a finding names it.
impl fmt::Display for Scheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cron => "cron",
            Self::Init => "System V's init",
        })
    }
}

#[cfg(test)]
mod tests {
    //! The lab's twenty footprints (the study `foreignsoftware`'s §4.2) as
    //! layers, data only, held to the closed list and the table: each run
    //! refused and found by the identifiers its paths call for.

    use std::collections::BTreeSet;

    use atomos_composition::resource::Output;
    use atomos_config::warnings::Warning;
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    use crate::lifting::tests::{path, provenance, tree};
    use crate::lifting::{Action, Refused, Surroundings, lift};
    use crate::sandbox::Changes;

    /// What the lab's footprint says lay at a path, as a layer lays it.
    #[derive(Clone, Copy)]
    enum Laid {
        /// A file of the product's own.
        File,
        /// A unit whose program is the one named.
        Unit(&'static str),
        /// A link to the target.
        Link(&'static str),
        /// A file of these lines.
        Text(&'static str),
        /// Elasticsearch's keystore, a Lucene codec's file.
        Keystore,
        /// A certificate's bundle in PKCS #12.
        Pkcs12,
    }

    impl Laid {
        fn entry(self) -> Entry {
            match self {
                Self::File => Entry::file("bytes", 0o644),
                Self::Unit(program) => Entry::file(
                    format!("[Unit]\nDescription=lab\n[Service]\nExecStart={program}\n"),
                    0o644,
                ),
                Self::Link(target) => Entry::symlink(target),
                Self::Text(text) => Entry::file(text, 0o644),
                Self::Keystore => Entry::file(
                    [&[0x3f, 0xd7, 0x6c, 0x17, 22][..], b"elasticsearch.keystore"].concat(),
                    0o660,
                ),
                Self::Pkcs12 => Entry::file(
                    vec![
                        0x30, 0x0f, 0x02, 0x01, 0x03, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48,
                        0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
                    ],
                    0o660,
                ),
            }
        }
    }

    /// One run of the lab: its product, what its footprint names that
    /// lifting's table has a row for, what it claims, and the identifiers
    /// it is refused and found by.
    struct Run {
        product: &'static str,
        laid: &'static [(&'static str, Laid)],
        claims: &'static [&'static str],
        refused: &'static [&'static str],
        found: &'static [&'static str],
    }

    const UNIT: Laid = Laid::Unit("/usr/bin/lab");
    const ROOT_ONLY: &str = "root:x:0:0:root:/root:/bin/bash\n";
    const LANDED: &str = "landed-out-of-place";
    const HELD: &str = "activation-point-laid";
    const SCHEDULED: &str = "cron-or-init-script";
    const TAKEN_BACK: &str = "enablement-taken-back";

    /// The lab's twenty-five runs of twenty products
    /// (`research/foreignsoftware/lab/*/R-footprint.json`), as data: their
    /// paths, never their programs, of which nothing is run.
    const RUNS: [Run; 25] = [
        Run {
            product: "docker",
            laid: &[
                (
                    "etc/passwd",
                    Laid::Text(
                        "root:x:0:0:root:/root:/bin/bash\nsystemd-network:x:998:998::/:/usr/sbin/nologin\n",
                    ),
                ),
                ("usr/bin/docker", Laid::File),
                (
                    "usr/lib/systemd/system/docker.service",
                    Laid::Unit("/usr/bin/dockerd"),
                ),
                (
                    "etc/systemd/system/multi-user.target.wants/containerd.service",
                    Laid::Link("/usr/lib/systemd/system/containerd.service"),
                ),
                ("etc/apt/sources.list.d/docker.list", Laid::File),
                ("etc/apt/keyrings/docker.asc", Laid::File),
                ("etc/init.d/docker", Laid::File),
                ("etc/pam.d/common-auth", Laid::File),
                (
                    "usr/share/polkit-1/actions/io.systemd.credentials.policy",
                    Laid::File,
                ),
                ("etc/ld.so.cache", Laid::File),
                ("var/log/apt/history.log", Laid::File),
            ],
            claims: &["/usr/bin/docker"],
            refused: &[LANDED],
            found: &[HELD, SCHEDULED, TAKEN_BACK],
        },
        Run {
            product: "docker, its own switches",
            laid: &[
                ("usr/lib/systemd/system/containerd.service", UNIT),
                (
                    "etc/systemd/system/sockets.target.wants/docker.socket",
                    Laid::Link("/usr/lib/systemd/system/docker.socket"),
                ),
                ("etc/apt/sources.list.d/docker.list", Laid::File),
                ("etc/init.d/docker", Laid::File),
                (
                    "etc/alternatives/iptables",
                    Laid::Link("/usr/sbin/iptables-nft"),
                ),
            ],
            claims: &[],
            refused: &[LANDED],
            found: &[SCHEDULED, TAKEN_BACK],
        },
        Run {
            product: "elasticsearch",
            laid: &[
                (
                    "etc/passwd",
                    Laid::Text(
                        "root:x:0:0:root:/root:/bin/bash\nelasticsearch:x:100:101::/nonexistent:/bin/false\n",
                    ),
                ),
                ("etc/group", Laid::Text("root:x:0:\nelasticsearch:x:101:\n")),
                ("usr/share/elasticsearch/lib/elasticsearch.jar", Laid::File),
                ("etc/elasticsearch/elasticsearch.keystore", Laid::Keystore),
                ("etc/elasticsearch/certs/http.p12", Laid::Pkcs12),
                (
                    "usr/lib/sysctl.d/elasticsearch.conf",
                    Laid::Text("vm.max_map_count=262144\n"),
                ),
                (
                    "usr/lib/tmpfiles.d/elasticsearch.conf",
                    Laid::Text("d /run/elasticsearch 0755 elasticsearch elasticsearch - -\n"),
                ),
                (
                    "usr/lib/systemd/system/elasticsearch.service",
                    Laid::Unit("/usr/share/elasticsearch/bin/systemd-entrypoint"),
                ),
            ],
            claims: &["/usr/share/elasticsearch", "/etc/elasticsearch"],
            refused: &["generated-secret"],
            found: &[],
        },
        Run {
            product: "elasticsearch, its own switches",
            laid: &[
                ("usr/share/elasticsearch/lib/elasticsearch.jar", Laid::File),
                ("etc/elasticsearch/elasticsearch.keystore", Laid::Keystore),
            ],
            claims: &["/usr/share/elasticsearch", "/etc/elasticsearch"],
            refused: &["generated-secret"],
            found: &[],
        },
        Run {
            product: "flatpak",
            laid: &[
                ("usr/bin/flatpak", Laid::File),
                ("root/.cache/dconf/user", Laid::File),
                ("usr/lib/pam.d/systemd-user", Laid::File),
                (
                    "usr/lib/udev/rules.d/70-uaccess.rules",
                    Laid::Text(
                        "ENV{MAJOR}==\"\", GOTO=\"end\"\nSUBSYSTEM==\"sound\", TAG+=\"uaccess\"\n",
                    ),
                ),
            ],
            claims: &["/usr/bin/flatpak"],
            refused: &[LANDED],
            found: &[HELD],
        },
        Run {
            product: "GitHub's runner",
            laid: &[
                ("opt/actions-runner/run.sh", Laid::File),
                ("var/log/dpkg.log", Laid::File),
            ],
            claims: &["/opt/actions-runner"],
            refused: &[],
            found: &[],
        },
        Run {
            product: "glances",
            laid: &[
                ("opt/glances/bin/glances", Laid::File),
                ("root/.cache/pip/http-v2/3/9/1/c/3/391c", Laid::File),
            ],
            claims: &["/opt/glances"],
            refused: &[LANDED],
            found: &[],
        },
        Run {
            product: "glances, its own switches",
            laid: &[
                ("opt/glances/bin/glances", Laid::File),
                ("root/.local/share/glances/glances.log", Laid::File),
            ],
            claims: &["/opt/glances"],
            refused: &[LANDED],
            found: &[],
        },
        Run {
            product: "grafana",
            laid: &[
                (
                    "etc/passwd",
                    Laid::Text(
                        "root:x:0:0:root:/root:/bin/bash\ngrafana:x:100:101::/usr/share/grafana:/bin/false\n",
                    ),
                ),
                ("etc/group", Laid::Text("root:x:0:\ngrafana:x:101:\n")),
                ("usr/share/grafana/bin/grafana", Laid::File),
                (
                    "etc/grafana/grafana.ini",
                    Laid::Text("[security]\nsecret_key = 0000\n"),
                ),
                (
                    "usr/lib/systemd/system/grafana-server.service",
                    Laid::Unit("/usr/share/grafana/bin/grafana"),
                ),
                ("etc/apt/sources.list.d/grafana.list", Laid::File),
                ("etc/apt/keyrings/grafana.gpg", Laid::File),
            ],
            claims: &["/usr/share/grafana", "/etc/grafana"],
            refused: &[LANDED],
            found: &[],
        },
        Run {
            product: "jellyfin",
            laid: &[
                ("usr/lib/jellyfin/bin/jellyfin", Laid::File),
                ("etc/sudoers", Laid::File),
                ("etc/pam.d/sudo", Laid::File),
                ("etc/init.d/sudo", Laid::File),
                (
                    "etc/systemd/system/jellyfin.service.d/jellyfin.service.conf",
                    Laid::Text("[Service]\nEnvironmentFile=/etc/default/jellyfin\n"),
                ),
                ("etc/apt/sources.list.d/jellyfin.sources", Laid::File),
            ],
            claims: &["/usr/lib/jellyfin"],
            refused: &[LANDED],
            found: &[HELD, SCHEDULED],
        },
        Run {
            product: "keepassxc",
            laid: &[(
                "opt/keepassxc/squashfs-root/usr/share/polkit-1/actions/org.keepassxc.KeePassXC.policy",
                Laid::File,
            )],
            claims: &["/opt/keepassxc"],
            refused: &[],
            found: &[],
        },
        Run {
            product: "minecraft",
            laid: &[
                ("opt/minecraft/server.jar", Laid::File),
                (
                    "etc/alternatives/java",
                    Laid::Link("/usr/lib/jvm/java-21-openjdk-amd64/bin/java"),
                ),
            ],
            claims: &["/opt/minecraft"],
            refused: &[LANDED],
            found: &[],
        },
        Run {
            product: "netdata",
            laid: &[
                (
                    "etc/passwd",
                    Laid::Text(
                        "root:x:0:0:root:/root:/bin/bash\nnetdata:x:999:999::/opt/netdata/var/lib/netdata:/usr/sbin/nologin\n",
                    ),
                ),
                ("etc/group", Laid::Text("root:x:0:\nnetdata:x:999:\n")),
                ("opt/netdata/bin/netdata", Laid::File),
                (
                    "opt/netdata/var/lib/netdata/netdata.api.key",
                    Laid::Text("00000000-0000-4000-8000-000000000000\n"),
                ),
                ("etc/cron.daily/netdata-updater", Laid::File),
                ("etc/init.d/netdata", Laid::File),
                (
                    "usr/lib/tmpfiles.d/netdata.conf",
                    Laid::Text("d /run/netdata 0755 netdata netdata -\n"),
                ),
            ],
            claims: &["/opt/netdata"],
            refused: &[],
            found: &[SCHEDULED],
        },
        Run {
            product: "netdata, its own switches",
            laid: &[
                ("opt/netdata/bin/netdata", Laid::File),
                ("etc/init.d/netdata", Laid::File),
            ],
            claims: &["/opt/netdata"],
            refused: &[],
            found: &[SCHEDULED],
        },
        Run {
            product: "node",
            laid: &[("opt/node/bin/node", Laid::File)],
            claims: &["/opt/node"],
            refused: &[],
            found: &[],
        },
        Run {
            product: "node_exporter",
            laid: &[
                (
                    "etc/passwd",
                    Laid::Text(
                        "root:x:0:0:root:/root:/bin/bash\nnode_exporter:x:999:999::/nonexistent:/usr/sbin/nologin\n",
                    ),
                ),
                ("etc/group", Laid::Text("root:x:0:\nnode_exporter:x:999:\n")),
                ("opt/node_exporter/node_exporter", Laid::File),
                (
                    "etc/systemd/system/node_exporter.service",
                    Laid::Unit("/opt/node_exporter/node_exporter"),
                ),
            ],
            claims: &["/opt/node_exporter"],
            refused: &[],
            found: &[],
        },
        Run {
            product: "node-red",
            laid: &[
                ("opt/node-red/red.js", Laid::File),
                ("root/.npm/_logs/debug-0.log", Laid::File),
            ],
            claims: &["/opt/node-red"],
            refused: &[LANDED],
            found: &[],
        },
        Run {
            product: "node-red, its own switches",
            laid: &[
                ("opt/node-red/red.js", Laid::File),
                ("var/lib/dpkg/status", Laid::File),
            ],
            claims: &["/opt/node-red"],
            refused: &[LANDED],
            found: &[],
        },
        Run {
            product: "an OCI runtime",
            laid: &[("opt/oci/bin/runc", Laid::File)],
            claims: &["/opt/oci"],
            refused: &[],
            found: &[],
        },
        Run {
            product: "ollama",
            laid: &[
                ("usr/local/bin/ollama", Laid::File),
                ("usr/share/ollama/lib/a.so", Laid::File),
                ("var/lib/dpkg/status", Laid::File),
            ],
            claims: &["/usr/local/bin/ollama", "/usr/share/ollama"],
            refused: &[LANDED],
            found: &[],
        },
        Run {
            product: "rustup",
            laid: &[
                ("root/.cargo/bin/rustup", Laid::File),
                ("root/.profile", Laid::File),
            ],
            claims: &[],
            refused: &[LANDED],
            found: &[],
        },
        Run {
            product: "tailscale",
            laid: &[
                ("usr/sbin/tailscaled", Laid::File),
                (
                    "usr/lib/systemd/system/tailscaled.service",
                    Laid::Unit("/usr/sbin/tailscaled"),
                ),
                (
                    "etc/systemd/system/multi-user.target.wants/tailscaled.service",
                    Laid::Link("/usr/lib/systemd/system/tailscaled.service"),
                ),
                ("etc/apt/sources.list.d/tailscale.list", Laid::File),
                (
                    "usr/share/keyrings/tailscale-archive-keyring.gpg",
                    Laid::File,
                ),
                ("etc/pam.d/common-auth", Laid::File),
            ],
            claims: &["/usr/sbin/tailscaled"],
            refused: &[LANDED],
            found: &[HELD, TAKEN_BACK],
        },
        Run {
            product: "terraform",
            laid: &[("opt/terraform/terraform", Laid::File)],
            claims: &["/opt/terraform"],
            refused: &[],
            found: &[],
        },
        Run {
            product: "virtualbox",
            laid: &[
                ("opt/VirtualBox/VirtualBoxVM", Laid::File),
                (
                    "usr/lib/modules/6.12.122+deb13-cloud-amd64/misc/vboxdrv.ko",
                    Laid::File,
                ),
                (
                    "usr/lib/udev/rules.d/60-vboxdrv.rules",
                    Laid::Text(
                        "KERNEL==\"vboxdrv\", OWNER=\"root\", MODE=\"0600\"\nSUBSYSTEM==\"usb_device\", ACTION==\"add\", RUN+=\"/usr/lib/virtualbox/VBoxCreateUSBNode.sh $major $minor $attr{bDeviceClass}\"\n",
                    ),
                ),
                ("usr/lib/pam.d/systemd-user", Laid::File),
            ],
            claims: &["/opt/VirtualBox"],
            refused: &["build-host-leaked", LANDED],
            found: &[HELD],
        },
        Run {
            product: "wazuh",
            laid: &[
                ("var/ossec/bin/wazuh-control", Laid::File),
                (
                    "usr/lib/systemd/system/wazuh-agent.service",
                    Laid::Unit("/var/ossec/bin/wazuh-control"),
                ),
                ("etc/init.d/wazuh-agent", Laid::File),
            ],
            claims: &["/var/ossec"],
            refused: &[LANDED],
            found: &[SCHEDULED],
        },
    ];

    /// Verifies: REQ-BUILD-759, REQ-BUILD-760, REQ-BUILD-761, REQ-BUILD-762,
    /// REQ-BUILD-763. Technique: scenario (each run of the lab, data only).
    /// Oracle: decision 0326 points 13 and 14 applied by hand to each
    /// footprint's paths: each run refused and held by exactly the
    /// identifiers its paths call for -- Elasticsearch's keystores,
    /// VirtualBox's modules for the build host's kernel, the apt sources,
    /// the files outside a product's prefix, Wazuh's program in `/var`, and
    /// what each laid of the closed list, cron and init.
    #[test]
    fn the_lab_s_footprints_are_lifted_as_the_table_says() {
        let below = tree([
            ("etc", Entry::directory(0o755)),
            ("etc/passwd", Entry::file(ROOT_ONLY, 0o644)),
            ("etc/group", Entry::file("root:x:0:\n", 0o644)),
            ("usr/lib/modules/7.3.10", Entry::directory(0o755)),
        ]);
        let provenance = provenance();
        let build_host = BTreeSet::from(["6.12.122+deb13-cloud-amd64".to_owned()]);
        for run in RUNS {
            let changes = Changes {
                gone: Vec::new(),
                kept: tree_of(run.laid),
            };
            let outputs: BTreeSet<Output> = run
                .claims
                .iter()
                .map(|claim| Output::Subtree(path(claim)))
                .collect();
            let lifted = lift(
                &changes,
                &below,
                &Action {
                    provenance: &provenance,
                    program: &path("/opt/install"),
                    outputs: &outputs,
                    writes_tree: false,
                    secrets: &[],
                },
                &Surroundings {
                    build_host: &build_host,
                    pools: &[],
                },
            );
            let (refused, found): (BTreeSet<&str>, BTreeSet<&str>) = match &lifted {
                Ok(lifted) => (
                    BTreeSet::new(),
                    lifted.findings.iter().map(Warning::id).collect(),
                ),
                Err(Refused { reasons, findings }) => (
                    reasons.iter().map(Warning::id).collect(),
                    findings.iter().map(Warning::id).collect(),
                ),
            };
            assert_eq!(
                refused,
                run.refused.iter().copied().collect(),
                "{}",
                run.product
            );
            assert_eq!(
                found,
                run.found.iter().copied().collect(),
                "{}",
                run.product
            );
        }
    }

    /// A layer of what a run laid.
    fn tree_of(laid: &[(&str, Laid)]) -> Rootfs {
        tree(laid.iter().map(|(key, laid)| (*key, laid.entry())))
    }
}
