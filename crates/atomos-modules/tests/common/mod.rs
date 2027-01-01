// SPDX-License-Identifier: Apache-2.0

//! What the module tests share.
//!
//! First a small stand-in for the root. Modules read what is already
//! there -- the accounts a distribution ships, the zones it compiled, the mode
//! it gave `/etc/shadow` -- so a test against an empty tree tests a situation
//! that never happens. This is the smallest tree that is still recognisably a
//! Debian root filesystem: the parts modules actually look at, with the values
//! the real one has.
//!
//! The real thing is pulled and packed by the network test in `atomos-engine`.
//! What this is for is the hundred tests that should not need a registry.
//!
//! Then the ways a test builds a configuration on it, the accounts its
//! modules declare composed onto it ([`accounts`]), the sandboxes it builds
//! with ([`sandboxes`]), reading the files back ([`files`]), and the units
//! the unit module renders ([`units`]), an administrator admitted to
//! a fixture of atomos-cli's as its tests admit one ([`administrators`]),
//! Debian's package index an oracle asks ([`index`]), and the reflector's
//! cases ([`reflected`]).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod accounts;
pub(crate) mod administrators;
pub(crate) mod debian;
pub(crate) mod files;
pub(crate) mod index;
pub(crate) mod oracle;
pub(crate) mod projects;
pub(crate) mod reflected;
pub(crate) mod sandboxes;
pub(crate) mod units;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use atomos_cryptography::tls::revocation::Checked;
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs, UnitGrant};
use atomos_modulekit::sandbox::Sandbox;
use atomos_modulekit::sources::Sources;

use sandboxes::{Nothing, Recording};

/// The machine's revocation source, made once in a test process as a
/// program makes it in its `main`: the tests that reach Debian's network
/// judge its hosts' chains as every client of atomos judges them.
pub(crate) fn checked() -> Checked {
    static SOURCE: OnceLock<Arc<atomos_revocation::machine::Machine>> = OnceLock::new();
    let source = SOURCE.get_or_init(|| {
        atomos_revocation::machine::Machine::open()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    });
    Checked::By(Arc::<atomos_revocation::machine::Machine>::clone(source))
}

/// The accounts a Debian image ships, shortened to the interesting ones: the
/// first id, an id in the middle of the system range, and the last.
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      _apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n\
                      nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";

/// The groups an account is likely to be asked to join. `kvm` is udev's, which every image installs: Debian's udev makes it a
/// system group when it is installed, so an example's account may join it.
const GROUP: &str = "root:x:0:\nadm:x:4:\nsudo:x:27:\naudio:x:29:\nshadow:x:42:\nvideo:x:44:\n\
                     kvm:x:993:\nnogroup:x:65534:\n";

/// `*` rather than `!`: a distribution's own accounts are not locked, they
/// have no password at all, and the two are written differently. A line for
/// every account, as Debian's has: shadow's own checker reads the two files
/// together.
const SHADOW: &str = "root:*:20714:0:99999:7:::\ndaemon:*:20714:0:99999:7:::\n\
                      _apt:*:20714:0:99999:7:::\nnobody:*:20714:0:99999:7:::\n";

/// The group half of the same, a line for every group.
const GSHADOW: &str =
    "root:*::\nadm:*::\nsudo:*::\naudio:*::\nshadow:*::\nvideo:*::\nkvm:*::\nnogroup:*::\n";

/// The zones a test is likely to ask for. The real image has a few hundred.
const ZONES: &[&str] = &[
    "UTC",
    "Etc/UTC",
    "Europe/Berlin",
    "Europe/Paris",
    "Europe/Vienna",
    "Europe/Zurich",
    "America/Sao_Paulo",
];

/// The unit builder's grant, held by a test that places a unit of ours as
/// the unit builder places it, or applies presets as it does.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "a test places a unit of ours or applies presets as the unit builder does, holding its grant (ci/owners.tsv)"
)]
pub(crate) const fn granted() -> UnitGrant {
    UnitGrant::issue()
}

/// A tree with the parts of a root that modules read.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
pub(crate) fn image() -> Rootfs {
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();

    // The password files, with the modes and owners a Debian image gives
    // them. /etc/shadow being 0640 root:shadow is the one a module must not
    // change, so a test tree that got it wrong would prove nothing.
    for (path, contents, mode, owner) in [
        ("etc/passwd", PASSWD, 0o644, Owner::ROOT),
        ("etc/group", GROUP, 0o644, Owner::ROOT),
        ("etc/shadow", SHADOW, 0o640, Owner::user(0, 42)),
        ("etc/gshadow", GSHADOW, 0o640, Owner::user(0, 42)),
    ] {
        entries.insert(path.to_owned(), Entry::file(contents, mode).owned_by(owner));
    }

    for zone in ZONES {
        entries.insert(
            format!("usr/share/zoneinfo/{zone}"),
            Entry::file("TZif2", 0o644),
        );
    }
    // The link the image ships, which a module has to be able to replace.
    entries.insert(
        "etc/localtime".to_owned(),
        Entry {
            content: Content::Symlink("/usr/share/zoneinfo/Etc/UTC".to_owned()),
            mode: 0o777,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        },
    );

    // What Debian's base-files leaves the root saying it is, which the
    // identity module replaces with atomos's statement (M24.56): a tree as
    // the packages lay it, before any module of atomos's has run.
    entries.insert(
        "usr/lib/os-release".to_owned(),
        Entry::file(
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n\
             NAME=\"Debian GNU/Linux\"\n\
             VERSION_ID=\"13\"\n\
             VERSION_CODENAME=trixie\n\
             ID=debian\n",
            0o644,
        ),
    );

    for directory in [
        "etc",
        "etc/default",
        "usr",
        "usr/lib",
        "usr/share",
        "usr/share/zoneinfo",
        // The regions, which a real image carries as entries of their own.
        "usr/share/zoneinfo/Etc",
        "usr/share/zoneinfo/Europe",
        "usr/share/zoneinfo/America",
        // The kernel's tree, as `linux-image-amd64` leaves it by the time a
        // step builds for that kernel: what such a step reads its release
        // from, which a sandbox that installs nothing never leaves.
        "usr/lib/modules",
        "usr/lib/modules/6.12.121+deb13-amd64",
    ] {
        entries
            .entry(directory.to_owned())
            .or_insert_with(|| Entry::directory(0o755));
    }
    // Root's home, closed, as Debian's root has it.
    entries.insert("root".to_owned(), Entry::directory(0o700));

    // The units of Debian's packages a module runs, as their packages ship
    // them to be enabled: a module decides one in the image's preset, and
    // it is linked as its own `[Install]` section says.
    for directory in ["usr/lib/systemd", "usr/lib/systemd/system"] {
        entries.insert(directory.to_owned(), Entry::directory(0o755));
    }
    for (unit, service, install) in PACKAGED_UNITS {
        entries.insert(
            format!("{UNITS}{unit}"),
            Entry::file(shipped(unit, service, install), 0o644),
        );
    }

    Rootfs::seeded(entries).expect("a tree the image can hold")
}

/// Where Debian's packages lay their units.
const UNITS: &str = "usr/lib/systemd/system/";

/// The unit file `unit` as its package ships it, of its `[Service]` lines
/// `service` and its `[Install]` section `install`.
fn shipped(unit: &str, service: &str, install: &str) -> String {
    format!(
        "[Unit]\nDescription={unit}, as its package ships it\n\n[Service]\n\
         ExecStart=/usr/bin/true\n{service}\n[Install]\n{install}\n"
    )
}

/// Each unit of a Debian package that keeps a place of the state model
/// (`atomos_config::state::PLACES`), by its package: laid as dpkg is handed
/// the package ([`installed_into`]), never in the tree before, since the
/// image's audit judges every such unit it finds as the place's keeper --
/// as a real image has it only where the package is. Its `[Service]` lines
/// and its `[Install]` section as Debian 13's package has them.
const INSTALLED_UNITS: &[(&str, &str, &str, &str)] = &[(
    "bluez",
    "bluetooth.service",
    "StateDirectory=bluetooth\nStateDirectoryMode=0700\n",
    "WantedBy=bluetooth.target\nAlias=dbus-org.bluez.service",
)];

/// `entries`, each at its path, laid into `image` as dpkg unpacks a
/// package's files and its presets link its units: systemd's directories
/// open to it, as to the package manager.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
pub(crate) fn unpacked(image: &mut Rootfs, entries: Vec<(&str, Entry)>) {
    image
        .undergo(
            &[],
            entries
                .into_iter()
                .map(|(path, entry)| (path.trim_start_matches('/').to_owned(), entry))
                .collect(),
        )
        .expect("laid as a package lays it");
}

/// The units of [`INSTALLED_UNITS`] of each package in `packages`, laid into
/// `image` as dpkg would unpack them.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
pub(crate) fn installed_into(image: &mut Rootfs, packages: &[String]) {
    for (package, unit, service, install) in INSTALLED_UNITS {
        if packages.iter().any(|name| name == package) {
            image
                .undergo(
                    &[],
                    vec![(
                        format!("{UNITS}{unit}"),
                        atomos_modulekit::rootfs::Entry::file(
                            shipped(unit, service, install),
                            0o644,
                        ),
                    )],
                )
                .expect("a unit's file the tree can hold");
        }
    }
}

/// Debian's units of the fixtures, `tests/fixtures/units` -- each as its
/// package ships it, whole -- laid into `image` where a package lays its
/// units, as dpkg would unpack them: each unit's name and text, in name
/// order, for a tree outside the image to hold the same.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
pub(crate) fn debian_units_into(image: &mut Rootfs) -> Vec<(String, String)> {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/units");
    let mut units: Vec<(String, String)> = std::fs::read_dir(fixtures)
        .expect("the fixtures' units")
        .map(|unit| {
            let path = unit.expect("a unit").path();
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            (name, std::fs::read_to_string(&path).expect("a unit's text"))
        })
        .collect();
    units.sort();
    image
        .undergo(
            &[],
            units
                .iter()
                .map(|(name, text)| {
                    (
                        format!("{UNITS}{name}"),
                        Entry::file(text.as_bytes().to_vec(), 0o644),
                    )
                })
                .collect(),
        )
        .expect("units the tree can hold");
    units
}

/// Each unit of a Debian package a module runs: the account it runs as, and
/// its `[Install]` section, as Debian 13's package has them (read from a
/// built image's root, 2026-12-23).
const PACKAGED_UNITS: &[(&str, &str, &str)] = &[
    ("nftables.service", "", "WantedBy=sysinit.target"),
    (
        "smartmontools.service",
        "",
        "WantedBy=multi-user.target\nAlias=smartd.service",
    ),
    // NetworkManager's unit names its script runner in `Also=`, whose unit
    // dpkg leaves out (`atomos_config::expectations::DISPATCHER_NOT_UNPACKED`):
    // no file of it here either.
    (
        "NetworkManager.service",
        "",
        "WantedBy=multi-user.target\nAlso=NetworkManager-dispatcher.service\n\
         Also=NetworkManager-wait-online.service",
    ),
    (
        "NetworkManager-wait-online.service",
        "",
        "WantedBy=network-online.target",
    ),
    ("unbound.service", "", "WantedBy=multi-user.target"),
    ("systemd-userdbd.socket", "", "WantedBy=sockets.target"),
    ("unbound-resolvconf.service", "", "WantedBy=unbound.service"),
    (
        "kea-dhcp4-server.service",
        "User=_kea\n",
        "WantedBy=multi-user.target",
    ),
    (
        "ssh.service",
        "",
        "WantedBy=multi-user.target\nAlias=sshd.service",
    ),
    (
        "sshd-keygen.service",
        "",
        "WantedBy=ssh.service sshd.service sshd@.service ssh.socket",
    ),
    ("keyboard-setup.service", "", "WantedBy=sysinit.target"),
    ("console-setup.service", "", "WantedBy=multi-user.target"),
    (
        "wpa_supplicant.service",
        "",
        "WantedBy=multi-user.target\nAlias=dbus-fi.w1.wpa_supplicant1.service",
    ),
    (
        "zfs-zed.service",
        "",
        "WantedBy=zfs.target\nAlias=zed.service",
    ),
    ("zfs.target", "", "WantedBy=multi-user.target"),
    (
        "systemd-boot-check-no-failures.service",
        "",
        "RequiredBy=boot-complete.target",
    ),
];

/// A directory of the test's own, gone when the test is: `atomos-<name>-`
/// and a few letters of its own, where the build keeps its tests' files.
pub(crate) fn directory(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// The directory a configuration would have come with.
///
/// Most modules read nothing from it, and the ones that do are given a real
/// one by the tests that are about reading.
#[must_use]
pub(crate) fn nothing_to_read() -> Sources {
    Sources::new("/nonexistent")
}

/// The test laptop's release page (Q-332), as a machine of its own: Debian's
/// nginx as a service, on port 80 of the home network behind somebody else's
/// router, reading the directory the releases are kept in.
pub(crate) const RELEASE_PAGE: Case<'static> = (
    "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
    "networks:\n  - network: home\nservices:\n  - name: releases\n    package: nginx\n    \
     command: [/usr/sbin/nginx, -e, stderr, -c, /etc/releases/nginx.conf, -g, \"daemon \
     off;\"]\n    speaks: [http]\n    reachable_from: [home]\n    reads: \
     [/srv/work/releases]\n",
);

/// A machine of one of the example projects -- `office/gw01.atomos.yaml`
/// -- assembled as `atomos validate` assembles it, and what it copies, read
/// from its project's directory.
pub(crate) fn assembled(example: &str) -> (atomos_config::schema::Config, Sources) {
    use atomos_config::project;
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(example);
    let directory = file.parent().expect("a project's directory");
    let read = |path: &std::path::Path| std::fs::read_to_string(path).expect("the example");
    let shown = format!("{}/{}", directory.display(), project::FILE);
    let read_project =
        project::read(&shown, &read(&directory.join(project::FILE))).expect("the project reads");
    let machines = read_project
        .machines
        .iter()
        .map(|entry| {
            let path = directory.join(entry.file());
            let machine = project::image(&path.display().to_string(), &read(&path))
                .expect("the machine reads");
            (entry, path.display().to_string(), machine)
        })
        .collect();
    let config = project::assemble_every(&read_project, &shown, machines)
        .unwrap_or_else(|error| panic!("{example} assembles: {}", atomos_error::said(&error)))
        .into_iter()
        .find_map(|(_, path, config)| (std::path::Path::new(&path) == file).then_some(config))
        .unwrap_or_else(|| panic!("{example} is none of its project's machines"));
    (config, Sources::new(directory))
}

/// Every machine of every example project, as [`assembled`] names one --
/// `<project>/<machine file>` -- the machines each project file lists,
/// projects and machines in their order.
pub(crate) fn every_example_machine() -> Vec<String> {
    use atomos_config::project;
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut projects: Vec<String> = std::fs::read_dir(&examples)
        .expect("the examples")
        .map(|entry| entry.expect("an example").file_name())
        .filter(|name| examples.join(name).join(project::FILE).is_file())
        .map(|name| name.into_string().expect("an example's name is UTF-8"))
        .collect();
    projects.sort_unstable();
    let mut machines = Vec::new();
    for name in projects {
        let path = examples.join(&name).join(project::FILE);
        let source = std::fs::read_to_string(&path).expect("the project");
        let read = project::read(&path.display().to_string(), &source).expect("the project reads");
        let mut files: Vec<String> = read.machines.iter().map(project::Entry::file).collect();
        files.sort_unstable();
        machines.extend(files.into_iter().map(|file| format!("{name}/{file}")));
    }
    machines
}

/// The first machine a project file lists, assembled from `project` and its
/// own file, `machine`, every other machine's file empty: a case whose
/// configuration reaches into the project -- a backup's target, say --
/// written as the two files it is.
pub(crate) fn of_a_project(project: &str, machine: &str) -> atomos_config::schema::Config {
    let read = atomos_config::project::read(atomos_config::project::FILE, project)
        .unwrap_or_else(|error| panic!("the project reads: {}", atomos_error::said(&error)));
    let name = &read
        .machines
        .first()
        .expect("a machine of the project")
        .name
        .value
        .host_name();
    projects::machine(project, name, machine)
        .unwrap_or_else(|error| panic!("the machine assembles: {}", atomos_error::said(&error)))
}

/// `gw`'s file `source`, read as the one machine of a project that
/// declares nothing else.
pub(crate) fn alone(source: &str) -> atomos_config::schema::Config {
    projects::alone(source)
        .unwrap_or_else(|error| panic!("the case reads: {}", atomos_error::said(&error)))
}

/// `gw`'s file `source` in the project whose blocks are `blocks`
/// ([`projects::on`]).
pub(crate) fn on(blocks: &str, source: &str) -> atomos_config::schema::Config {
    projects::on(blocks, source)
        .unwrap_or_else(|error| panic!("the case reads: {}", atomos_error::said(&error)))
}

/// Every machine of every example project, as `<project>/<file>`: each
/// machine its project file lists, by the file it is written in.
pub(crate) fn example_machines() -> Vec<String> {
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut machines = Vec::new();
    for project in std::fs::read_dir(&examples).expect("the examples") {
        let project = project.expect("a project").path();
        let name = project.file_name().and_then(|name| name.to_str());
        let name = name.expect("a project's name").to_owned();
        let file = project.join(atomos_config::project::FILE);
        let source = std::fs::read_to_string(&file).expect("its project file");
        let read = atomos_config::project::read(&file.display().to_string(), &source)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        machines.extend(
            read.machines
                .iter()
                .map(|machine| format!("{name}/{}", machine.file())),
        );
    }
    machines.sort();
    machines
}

/// An OpenSSH public key, as a build reads one from beside the project.
const BESIDE_THE_PROJECT: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// One of the examples, built in process: what the modules write, without
/// what packages bring.
pub(crate) fn example(example: &str) -> (atomos_config::schema::Config, Rootfs) {
    example_in(example, image())
}

/// [`assembled`], with the keys a build reads from beside the project, which
/// one in process has none of: a backup's refuses a key it was not given,
/// the hub's for the machines it pulls as each machine's for its hub.
pub(crate) fn assembled_as_built(example: &str) -> (atomos_config::schema::Config, Sources) {
    let (config, sources) = assembled(example);
    (as_built(config), sources)
}

/// `config` with the keys a build reads from beside the project, as
/// [`assembled_as_built`] gives them.
pub(crate) fn as_built(mut config: atomos_config::schema::Config) -> atomos_config::schema::Config {
    if let Some(backup) = config.backup.as_mut() {
        if let Some(hub) = backup.to.as_mut() {
            hub.key = Some(BESIDE_THE_PROJECT.to_owned());
            hub.host_key = Some(BESIDE_THE_PROJECT.to_owned());
            backup.signer = Some(BESIDE_THE_PROJECT.to_owned());
            backup.deposit = Some(BESIDE_THE_PROJECT.to_owned());
        }
        if let Some(holding) = backup.holding.as_mut() {
            for source in &mut holding.sources {
                source.key = Some(BESIDE_THE_PROJECT.to_owned());
                source.host_key = Some(BESIDE_THE_PROJECT.to_owned());
            }
        }
    }
    config
}

/// A configuration of [`projects::every_configuration`], found at `from`,
/// built as [`built`] builds a case: with the keys a build reads from beside
/// the project, and what it copies read from beside its file where it is
/// one -- a variant of the pairwise table copies nothing.
pub(crate) fn built_as_found(from: &str, config: atomos_config::schema::Config) -> Built {
    let sources = std::path::Path::new(from)
        .parent()
        .filter(|_| from.ends_with(".atomos.yaml"))
        .map_or_else(nothing_to_read, Sources::new);
    built_config(as_built(config), &sources)
}

/// The plan the build of one of the examples runs, as [`example`] derives
/// it before it builds: each step, in order, of the machine's file
/// `example` of its project.
pub(crate) fn plan_of(example: &str) -> atomos_engine::plan::Plan {
    let (config, sources) = assembled_as_built(example);
    planned(example, &config, &sources)
}

/// The plan of `config`, the machine `example`, whose build reads `sources`.
pub(crate) fn planned(
    example: &str,
    config: &atomos_config::schema::Config,
    sources: &Sources,
) -> atomos_engine::plan::Plan {
    let registry = atomos_modules::registry().expect("it registers");
    let asked = answers(
        config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .unwrap_or_else(|error| panic!("{example}: {}", atomos_error::said(&error)));
    let mut auxiliary = asked
        .gather(&registry, sources, None)
        .expect("what the steps read");
    faces_pinned_in(&mut auxiliary);
    asked
        .derive(&registry, &auxiliary)
        .unwrap_or_else(|error| panic!("{example}: {}", atomos_error::said(&error)))
}

/// The stand-in image with the groups Debian's packages make as they are
/// installed, which an example's accounts and a service's device words
/// join -- `kvm` and `render`, `udev`'s, and `dialout`, `base-passwd`'s,
/// among them: the stand-in carries no package, and a machine that joins
/// one of these would otherwise not build in process at all.
pub(crate) fn with_the_packages_groups() -> Rootfs {
    let mut image = image();
    for (path, line) in [("/etc/group", "x:{id}:"), ("/etc/gshadow", "*::")] {
        let mut entry = image.entry(path).expect("the stand-in's").clone();
        let Content::File(text) = &mut entry.content else {
            panic!("{path} is a file");
        };
        for (at, name) in PACKAGES_GROUPS.iter().enumerate() {
            if !String::from_utf8_lossy(text)
                .lines()
                .any(|known| known.starts_with(&format!("{name}:")))
            {
                let id = (900 + at).to_string();
                text.extend(format!("{name}:{}\n", line.replace("{id}", &id)).bytes());
            }
        }
        image.put(path, entry).expect("written");
    }
    image
}

/// The groups [`with_the_packages_groups`] adds: what `base-passwd`,
/// `udev`, `systemd` and the desktop's packages make in a Debian image.
const PACKAGES_GROUPS: &[&str] = &[
    "kvm",
    "render",
    "input",
    "netdev",
    "plugdev",
    "systemd-journal",
    "lpadmin",
    "scanner",
    "bluetooth",
    "sgx",
    "tss",
    "dialout",
];

/// [`example`], built on `image`: a stand-in a test made ready first.
pub(crate) fn example_in(
    example: &str,
    mut image: Rootfs,
) -> (atomos_config::schema::Config, Rootfs) {
    let (config, sources) = assembled_as_built(example);
    let plan = planned(example, &config, &sources);
    let registry = atomos_modules::registry().expect("it registers");
    atomos_engine::run::run(
        &plan,
        &registry,
        &mut image,
        &sources,
        &Nothing,
        &atomos_engine::store::Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{example}: {}", atomos_error::said(&error)));
    (config, image)
}

/// `source`, one machine's file read [`alone`], built against the stand-in
/// image with `sandbox`: the tree the modules wrote.
pub(crate) fn build(source: &str, sandbox: &dyn Sandbox) -> Rootfs {
    build_config(&alone(source), sandbox)
}

/// A machine as a test writes it: its project's blocks and its own file,
/// read as [`on`] reads the two.
pub(crate) type Case<'a> = (&'a str, &'a str);

/// `case`, assembled ([`on`]).
pub(crate) fn assembled_case((blocks, source): Case<'_>) -> atomos_config::schema::Config {
    on(blocks, source)
}

/// `case`, built with `sandbox` ([`build_on`]).
pub(crate) fn build_case((blocks, source): Case<'_>, sandbox: &dyn Sandbox) -> Rootfs {
    build_on(blocks, source, sandbox)
}

/// `case`, built as [`built`] builds one ([`built_on`]).
pub(crate) fn built_case((blocks, source): Case<'_>) -> Built {
    built_on(blocks, source)
}

/// `source`, `gw`'s file in the project whose blocks are `blocks` ([`on`]),
/// built as [`build`] builds one.
pub(crate) fn build_on(blocks: &str, source: &str, sandbox: &dyn Sandbox) -> Rootfs {
    build_config(&on(blocks, source), sandbox)
}

/// A configuration already read -- a machine of a project, say -- built as
/// [`build`] builds one.
pub(crate) fn build_config(
    config: &atomos_config::schema::Config,
    sandbox: &dyn Sandbox,
) -> Rootfs {
    let mut image = image();
    build_into(&mut image, config, sandbox);
    image
}

/// `config` built into `image`, which a test has made ready first: what
/// [`build`] does on the stand-in image as it is.
pub(crate) fn build_into(
    image: &mut Rootfs,
    config: &atomos_config::schema::Config,
    sandbox: &dyn Sandbox,
) {
    try_build_into(image, config, sandbox).unwrap_or_else(|why| panic!("{why}"));
}

/// `auxiliary` with every face's stand-in and the licence's pinned
/// ([`sandboxes::faces_pinned`]), as the engine would pin the releases the
/// fonts library holds them to: what a test's build of a machine with a
/// screen needs before it keys the step that lays the faces -- and etcd's
/// release ([`sandboxes::etcd_pinned`]).
pub(crate) fn faces_pinned_in(auxiliary: &mut atomos_engine::plan::Auxiliary) {
    for (name, pin) in sandboxes::faces_pinned() {
        auxiliary.pin(name, pin);
    }
    // And etcd's release, which a seat of the sites' agreement group lays
    // (`atomos_modules::sitesgroup`): only a seat's machine of a project
    // with a plane -- its site's member or learner -- lays it, once seats
    // are laid.
    auxiliary.pin(
        atomos_modules::sitesgroup::ARCHIVE.name,
        sandboxes::etcd_pinned(),
    );
}

/// [`build_into`], answering what the build refused with, said whole.
pub(crate) fn try_build_into(
    image: &mut Rootfs,
    config: &atomos_config::schema::Config,
    sandbox: &dyn Sandbox,
) -> Result<(), String> {
    let registry = atomos_modules::registry().expect("it registers");
    let mut auxiliary = atomos_engine::plan::Auxiliary::new();
    auxiliary.pin(atomos_feeds::floor::NAME, sandboxes::month_pinned());
    faces_pinned_in(&mut auxiliary);
    let plan = atomos_engine::plan::derive(config, &registry, &auxiliary).expect("a plan");
    atomos_engine::run::run(
        &plan,
        &registry,
        image,
        &nothing_to_read(),
        sandbox,
        &atomos_engine::store::Cache::none(),
    )
    .map(drop)
    .map_err(|error| atomos_error::said(&error))
}

/// A configuration built in process against the stand-in image: its plan, the
/// tree the modules wrote, what each step's module wrote itself, and what the
/// sandbox was asked to run.
pub(crate) struct Built {
    pub(crate) config: atomos_config::schema::Config,
    pub(crate) plan: atomos_engine::plan::Plan,
    pub(crate) report: atomos_engine::run::Report,
    pub(crate) image: Rootfs,
    pub(crate) asked: Vec<Vec<String>>,
}

/// Build `source` -- one machine's file read [`alone`] -- as a build would,
/// but for the sandbox, which runs nothing.
pub(crate) fn built(source: &str) -> Built {
    built_config(alone(source), &nothing_to_read())
}

/// Build `source`, `gw`'s file in the project whose blocks are `blocks`
/// ([`on`]), as [`built`] builds one.
pub(crate) fn built_on(blocks: &str, source: &str) -> Built {
    built_config(on(blocks, source), &nothing_to_read())
}

/// One of the examples, built as [`built`] builds a case, with what it
/// copies beside it.
pub(crate) fn built_example(example: &str) -> Built {
    let (config, sources) = assembled_as_built(example);
    built_config(config, &sources)
}

/// The router of a project of three, `lan`'s provider, told of the other
/// two: `files` at an address of its own, and `desk`, which takes its
/// address by DHCP on a card of `02:00:00:00:00:0a`.
pub(crate) fn neighbouring_router() -> atomos_config::schema::Config {
    router_of(true)
}

/// The router of [`neighbouring_router`]'s project -- or, not `named`, of
/// one whose network has no subdomain, under the domain alone.
pub(crate) fn router_of(named: bool) -> atomos_config::schema::Config {
    office(named).swap_remove(0)
}

/// `files` of [`neighbouring_router`]'s project: on `lan` at an address of
/// its own, which the router runs.
pub(crate) fn the_router_s_neighbour() -> atomos_config::schema::Config {
    office(true).swap_remove(1)
}

/// `desk` of [`neighbouring_router`]'s project, whose project file ends in
/// `tests`: those it asks of the others among them.
pub(crate) fn the_desk_testing(tests: &str) -> atomos_config::schema::Config {
    office_testing(true, tests, "").swap_remove(2)
}

/// [`neighbouring_router`], its own file ending in `tests`: the operator's
/// tests of it.
pub(crate) fn the_router_testing(tests: &str) -> atomos_config::schema::Config {
    office_testing(true, "", tests).swap_remove(0)
}

/// Berlin's router of a project of two sites linked by `WireGuard` (Q-274):
/// it runs `lan-ber`, goes out by `uplink-ber` with an address its provider
/// hands it, and dials Hamburg's router at its fixed address, `lan-ham`
/// behind it -- the link naming both networks to cross.
pub(crate) fn linked_router() -> atomos_config::schema::Config {
    linked_router_of("", "", "")
}

/// [`linked_router`], its project's file ending in `plane`: where it names
/// the machine of the project's management plane, each router holds its
/// site's seat of the sites' agreement group.
pub(crate) fn linked_router_planed(plane: &str) -> atomos_config::schema::Config {
    linked_router_of("", "", plane)
}

/// [`linked_router`], with `network` declared in the project after
/// `lan-ber` and `provided` -- a line of Berlin's `networks` -- run by
/// Berlin's router beside it, which the link does not name.
pub(crate) fn linked_router_beside(network: &str, provided: &str) -> atomos_config::schema::Config {
    linked_router_of(network, provided, "")
}

/// [`linked_router_beside`] and [`linked_router_planed`] at once.
fn linked_router_of(network: &str, provided: &str, plane: &str) -> atomos_config::schema::Config {
    let source = format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: exposed\n  - name: \
         uplink-ham\n    internet: exposed\n  - name: lan-ber\n    range: 192.168.10.0/24\n    \
         vlan: 10\n{network}  - name: lan-ham\n    range: 192.168.20.0/24\n    vlan: \
         20\nmachines:\n  - name: gw-berlin\n    instances: one\n  - name: gw-hamburg\n    \
         instances: one\nlinks:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n    \
         networks: [lan-ber, lan-ham]\n{plane}"
    );
    // A seat of the sites' agreement group keeps its state on its
    // machine's own pool: where the project has a plane, each router has
    // one.
    let pool = if plane.is_empty() {
        ""
    } else {
        "pools:\n  - name: data\n    disks: 1\n"
    };
    let router = |lan: &str, uplink: &str, address: &str, beside: &str| {
        format!(
            "networks:\n  - network: {lan}\n    role: provider\n{beside}  - network: {uplink}\n    \
             role: consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nvault:\n  unlock: passphrase\n{pool}"
        )
    };
    let files = [
        router("lan-ber", "uplink-ber", "dhcp", provided),
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
            "",
        ),
    ];
    let mut berlin = projects::every(&source, &[&files[0], &files[1]])
        .expect("assembled")
        .swap_remove(0);
    // As the build reads it, from where the build that made the key wrote it.
    berlin.links[0].peer.key = Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned());
    berlin
}

/// A router pair's project (Q-378, decision 0128): `gw`, a pair, provides
/// `lan`, handing addresses out under its subdomain, and `voice`, at the
/// address its file writes; `desk` leases on `lan`.
pub(crate) const PAIRED: &str = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
    dhcp: 192.168.10.100-192.168.10.200
  - name: voice
    range: 10.20.0.0/24
    vlan: 20
    dhcp: 10.20.0.100-10.20.0.200
machines:
  - name: gw
    instances: pair
  - name: desk
    instances: one
";

/// The pair's file, both members': `lan` and `voice` provided, and an
/// uplink by DHCP.
pub(crate) const PAIR: &str = "\
networks:
  - network: lan
    role: provider
  - network: voice
    role: provider
    address: 10.20.0.254
  - network: uplink
    role: consumer
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// [`PAIRED`]'s members, `gw-a` and `gw-b`, assembled.
pub(crate) fn pair() -> (atomos_config::schema::Config, atomos_config::schema::Config) {
    let mut machines = projects::every(
        PAIRED,
        &[
            PAIR,
            PAIR,
            "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n",
        ],
    )
    .expect("assembled");
    machines.truncate(2);
    let b = machines.pop().expect("gw-b");
    let a = machines.pop().expect("gw-a");
    (a, b)
}

/// A site's cluster of three servers (decision 0148): `node1`, `node2` and
/// `node3` on `lab`, nobody providing it, each a virtual machine with a
/// pool and a vault its hypervisor opens.
pub(crate) const CLUSTERED: &str = "\
name: clustered
sites:
  - name: lab
    timezone: UTC
    cluster:
      machines: [node1, node2, node3]
networks:
  - name: lab
    range: 10.9.1.0/24
    internet: none
machines:
  - name: node1
    instances: one
  - name: node2
    instances: one
  - name: node3
    instances: one
";

/// A member of [`CLUSTERED`] at `address` on `lab`.
pub(crate) fn member(address: &str) -> String {
    format!(
        "target: vm\nnetworks:\n  - network: lab\n    address: {address}\n\
         pools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
         encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
         pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the disk on redundant storage\n"
    )
}

/// [`CLUSTERED`]'s members, assembled, in the block's order.
pub(crate) fn cluster() -> Vec<atomos_config::schema::Config> {
    cluster_of(CLUSTERED)
}

/// The members of `project`, [`CLUSTERED`] or a version of it, assembled,
/// in the block's order.
pub(crate) fn cluster_of(project: &str) -> Vec<atomos_config::schema::Config> {
    let files = [
        member("10.9.1.11"),
        member("10.9.1.12"),
        member("10.9.1.13"),
    ];
    projects::every(
        project,
        &[files[0].as_str(), files[1].as_str(), files[2].as_str()],
    )
    .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)))
}

/// [`CLUSTERED`]'s members where `lab` is a network the internet is
/// behind, a router of somebody else's at `10.9.1.1`, each asking the
/// resolvers its `dns` block names over TLS through a resolver of its own,
/// which its pods ask too (roadmap M5.245): assembled, in the block's order.
pub(crate) fn cluster_asking() -> Vec<atomos_config::schema::Config> {
    let asking = |address: &str| {
        member(address).replace(
            &format!("    address: {address}\n"),
            &format!(
                "    address: {address}\n    gateway: 10.9.1.1\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\n"
            ),
        )
    };
    let files = [
        asking("10.9.1.11"),
        asking("10.9.1.12"),
        asking("10.9.1.13"),
    ];
    projects::every(
        &CLUSTERED.replace("    internet: none\n", "    internet: outbound\n"),
        &[files[0].as_str(), files[1].as_str(), files[2].as_str()],
    )
    .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)))
}

/// The router of a project whose `desk` leases an address on both networks
/// the router runs, `lan` and `guests` -- each under a subdomain of its own
/// where `named`, or both under the domain alone -- on a socket the router
/// does not know the card of.
pub(crate) fn router_of_two(named: bool) -> atomos_config::schema::Config {
    let subdomain = |name: &str| {
        if named {
            format!("    subdomain: {name}\n")
        } else {
            String::new()
        }
    };
    let source = format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n{}    \
         dhcp: 192.168.10.100-192.168.10.200\n  - name: guests\n    range: 192.168.20.0/24\n    \
         vlan: 20\n{}    dhcp: 192.168.20.100-192.168.20.200\nmachines:\n  - name: gw\n    \
         instances: one\n  - name: desk\n    instances: one\n",
        subdomain("lan"),
        subdomain("guests"),
    );
    let files = [
        "networks:\n  - network: lan\n    role: provider\n  - network: guests\n    role: \
         provider\nvault:\n  unlock: passphrase\n",
        "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n  - network: \
         guests\n    role: consumer\n    address: dhcp\n",
    ];
    projects::every(&source, &files)
        .expect("assembled")
        .swap_remove(0)
}

/// The machines of [`router_of`]'s project, assembled: the router, `files`
/// and `desk`.
fn office(named: bool) -> Vec<atomos_config::schema::Config> {
    office_testing(named, "", "")
}

/// [`office`], its project file ending in `tests`, and the router's own
/// file in `router_s`.
fn office_testing(named: bool, tests: &str, router_s: &str) -> Vec<atomos_config::schema::Config> {
    let source = format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n{}    \
         dhcp: 192.168.10.100-192.168.10.200\nmachines:\n  - name: gw\n    instances: one\n  - \
         name: files\n    instances: one\n  - name: desk\n    instances: one\n{tests}",
        if named { "    subdomain: lan\n" } else { "" },
    );
    let on = |address: &str| {
        format!("networks:\n  - network: lan\n    role: consumer\n    address: {address}\n")
    };
    let files = [
        // No way out: the router answers its own names and the project's
        // (Q-268) -- and, under the domain, serves its clock over NTS, from
        // the vault (Q-263).
        format!(
            "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n{router_s}"
        ),
        on("192.168.10.5"),
        // Its socket named by its card, which the router binds its name to
        // (decision 0076).
        on("dhcp\n    socket: \"02:00:00:00:00:0a\"\n    tagged: false"),
    ];
    projects::every(&source, &[&files[0], &files[1], &files[2]]).expect("assembled")
}

/// A configuration already read -- a machine of a project, assembled --
/// built as [`built`] builds a case.
pub(crate) fn built_assembled(config: atomos_config::schema::Config) -> Built {
    built_config(config, &nothing_to_read())
}

/// A configuration already read, built as [`built`] builds a case, with
/// what it copies read from `sources`.
pub(crate) fn built_config(config: atomos_config::schema::Config, sources: &Sources) -> Built {
    let registry = atomos_modules::registry().expect("it registers");
    let asked = answers(
        &config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .expect("its steps");
    let mut auxiliary = asked
        .gather(&registry, sources, None)
        .expect("what the steps read");
    // k3s's and the faces' stand-ins, pinned as the engine would pin the
    // releases.
    auxiliary.pin(atomos_modules::k3s::BINARY_NAME, sandboxes::k3s_pinned());
    faces_pinned_in(&mut auxiliary);
    let plan = asked.derive(&registry, &auxiliary).expect("a plan");
    let mut image = image();
    let sandbox = Recording::default();
    let report = atomos_engine::run::watched(
        &plan,
        &registry,
        &mut image,
        sources,
        (&sandbox, None),
        (
            &atomos_engine::store::Cache::none(),
            &atomos_engine::accounting::Accounting::of_the_clock_alone(
                "a test that reads no step's cost",
            ),
        ),
        &atomos_engine::progress::Silent,
    )
    .unwrap_or_else(|error| panic!("the case builds: {}", atomos_error::said(&error)));
    let asked = sandbox.commands();
    Built {
        config,
        plan,
        report,
        image,
        asked,
    }
}

/// What the build of `config`, already read, is refused with, said whole:
/// planned as [`built_config`] plans it, and its run refused.
pub(crate) fn refused_to_build(config: &atomos_config::schema::Config) -> String {
    let registry = atomos_modules::registry().expect("it registers");
    let sources = nothing_to_read();
    let asked = answers(
        config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .expect("its steps");
    let mut auxiliary = asked
        .gather(&registry, &sources, None)
        .expect("what the steps read");
    auxiliary.pin(atomos_modules::k3s::BINARY_NAME, sandboxes::k3s_pinned());
    faces_pinned_in(&mut auxiliary);
    let plan = asked.derive(&registry, &auxiliary).expect("a plan");
    let mut image = image();
    let sandbox = Recording::default();
    let refused = atomos_engine::run::watched(
        &plan,
        &registry,
        &mut image,
        &sources,
        (&sandbox, None),
        (
            &atomos_engine::store::Cache::none(),
            &atomos_engine::accounting::Accounting::of_the_clock_alone(
                "a test that reads no step's cost",
            ),
        ),
        &atomos_engine::progress::Silent,
    )
    .expect_err("the build is refused");
    atomos_error::said(&refused)
}

impl Built {
    /// The file the build wrote at `path`, as text.
    pub(crate) fn text(&self, path: &str) -> String {
        files::text(&self.image, path)
    }

    /// Whether dpkg was handed `package` to install.
    pub(crate) fn installs(&self, package: &str) -> bool {
        sandboxes::handed(&self.asked)
            .iter()
            .any(|name| name == package)
    }

    /// Every module that wrote anything itself, once each, in the plan's
    /// order.
    pub(crate) fn writers(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for (planned, wrote) in self.plan.steps.iter().zip(&self.report.wrote) {
            if !wrote.is_empty() && !out.contains(&planned.module.word()) {
                out.push(planned.module.word());
            }
        }
        out
    }

    /// Everything `module` wrote itself, as text: each path, with its kind,
    /// mode and owner, and a file's contents -- not what the programs its
    /// steps ran in the sandbox wrote, which are the packages'.
    pub(crate) fn written_by(&self, module: &str) -> String {
        let paths: std::collections::BTreeSet<&str> = self
            .plan
            .steps
            .iter()
            .zip(&self.report.wrote)
            .filter(|(planned, _)| planned.module.word() == module)
            .flat_map(|(_, wrote)| wrote.iter().map(String::as_str))
            .collect();
        let mut out = String::new();
        for path in paths {
            match self.image.entries().get(path) {
                Some(entry) => out.push_str(&golden_entry(path, entry)),
                None => {
                    let _ = writeln!(out, "== /{path}  taken away");
                }
            }
        }
        out
    }

    /// The modules whose steps wrote `path`, a path of the image without
    /// its leading `/`, once each, in the plan's order.
    pub(crate) fn writers_of(&self, path: &str) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for (planned, wrote) in self.plan.steps.iter().zip(&self.report.wrote) {
            if wrote.iter().any(|written| written == path) && !out.contains(&planned.module.word())
            {
                out.push(planned.module.word());
            }
        }
        out
    }

    /// The entries at `paths`, paths of the image without their leading
    /// `/`, as a golden copy holds them: what is there, in the order given.
    pub(crate) fn entries_at(&self, paths: &[&str]) -> String {
        paths
            .iter()
            .map(|path| match self.image.entries().get(*path) {
                Some(entry) => golden_entry(path, entry),
                None => format!("== /{path}  not there\n"),
            })
            .collect()
    }

    /// `module`'s files held to their golden copy, `tests/golden/<case>.txt`
    /// ([`golden_text`]), once the units in the image are the unit
    /// builder's.
    #[track_caller]
    pub(crate) fn golden(&self, module: &str, case: &str) {
        self.units_are_the_builders();
        let written = self.written_by(module);
        assert!(!written.is_empty(), "{module} wrote nothing for {case}");
        // atomos's directory on the ESP named as the kernel names it, which
        // systemd compares a unit's places with byte for byte.
        assert_eq!(
            atomos_init::esp::named_otherwise(&written),
            None,
            "{module} names atomos's directory on the ESP otherwise than {}/{} for {case}",
            atomos_init::esp::RUNNING_AT,
            atomos_init::esp::DIRECTORY
        );
        golden_text(case, &written);
    }

    /// The units the build put in the image, unit by unit, against the ones
    /// the unit builder placed (archreview-r3, archreview-r16 R16-5): every
    /// file and every link the build left in systemd's directories
    /// ([`atomos_objects::in_systemd_s_directories`]) that the
    /// stand-in image -- what Debian's packages lay -- did not hold is, with
    /// its bytes or target, its mode and its owner, an entry of the tree's
    /// record of units ([`atomos_modulekit::rootfs::Rootfs::placed_units`]),
    /// and the record holds nothing else: an equality of the two
    /// enumerations. A link there is loaded as the unit it points at, so a
    /// link counts as a file does. The record is added to by the unit
    /// builder alone, which no other code adds to: not the steps' record of
    /// what they wrote, nor a header, which any writer can put on a file.
    /// And every one a step wrote is in the image, each file with the
    /// builder's header.
    pub(crate) fn units_are_the_builders(&self) {
        let placed =
            |entry: &Entry| matches!(entry.content, Content::File(_) | Content::Symlink(_));
        let seeded = image();
        // What the stand-in for Debian's packages did not hold, the same for
        // the image and the record.
        let laid_since = |(path, entry): &(&String, &Entry)| {
            atomos_objects::in_systemd_s_directories(path)
                && placed(entry)
                && seeded.entries().get(*path) != Some(*entry)
        };
        let in_image: BTreeMap<&str, &Entry> = self
            .image
            .entries()
            .iter()
            .filter(laid_since)
            .map(|(path, entry)| (path.as_str(), entry))
            .collect();
        let recorded: BTreeMap<&str, &Entry> = self
            .image
            .placed_units()
            .iter()
            .filter(laid_since)
            .map(|(path, entry)| (path.as_str(), entry))
            .collect();
        let not_the_builder_s: Vec<&str> = in_image
            .iter()
            .filter(|(path, entry)| recorded.get(*path) != Some(*entry))
            .map(|(path, _)| *path)
            .collect();
        assert!(
            not_the_builder_s.is_empty(),
            "units in the image the unit builder did not place: {not_the_builder_s:?}"
        );
        assert_eq!(
            in_image, recorded,
            "the record of units is not the units in the image"
        );
        let in_image: std::collections::BTreeSet<&str> = in_image.into_keys().collect();
        let written: std::collections::BTreeSet<&str> = self
            .report
            .wrote
            .iter()
            .flatten()
            .map(String::as_str)
            .filter(|path| {
                atomos_objects::in_systemd_s_directories(path)
                    && self.image.entries().get(*path).is_some_and(placed)
            })
            .collect();
        assert_eq!(
            in_image, written,
            "the units in the image are not the ones the steps wrote"
        );
        for path in written {
            if !matches!(
                self.image.entries().get(path).map(|entry| &entry.content),
                Some(Content::File(_))
            ) {
                continue;
            }
            let text = files::text(&self.image, &format!("/{path}"));
            assert!(
                text.starts_with("# Written by atomos: "),
                "/{path} does not carry the unit builder's header:\n{text}"
            );
        }
    }
}

/// `written` held to the golden copy of `case`, `tests/golden/<case>.txt`
/// (`atomos_testkit::golden::held`): a difference is a failure, unless
/// `ATOMOS_BLESS=1` says the new is the right one -- and then it is
/// written, for a person to review as a diff.
#[track_caller]
pub(crate) fn golden_text(case: &str, written: &str) {
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(format!("{case}.txt")),
        written,
    );
}

/// A file a module lays whole from one function of another crate, below
/// atomos's header: that crate holds the function's output to its own
/// tests, so a golden copy here names the function in place of its text
/// and pins what the module adds, the entry and the header, alone.
pub(crate) struct TakenWhole {
    /// Its path in the image, without the leading `/`.
    pub(crate) path: &'static str,
    /// The module that lays it, on every image.
    pub(crate) module: &'static str,
    /// The function, as the golden copy names it: its path as written in
    /// [`taken_whole!`], so that the name and the function asserted are one.
    source: &'static str,
    /// The function: the file's text, or the entry whose text it cannot
    /// say.
    body: fn() -> Result<String, atomos_catalogue::journal::Unsayable>,
}

/// A [`TakenWhole`] of the file at `$path`, laid by `$module`, from the
/// function `$body`, written once: the golden copy's name of the function
/// is the path that gives the function, which only a macro can say.
macro_rules! taken_whole {
    ($path:literal, $module:literal, $body:path) => {
        TakenWhole {
            path: $path,
            module: $module,
            source: concat!(stringify!($body), "()"),
            body: $body,
        }
    };
}

/// Every file a module lays whole from another crate's function: the
/// journal module's catalogue of atomos's messages, which is
/// atomos-journal's (`crates/atomos-modules/src/journal.rs`).
pub(crate) const TAKEN_WHOLE: [TakenWhole; 1] = [taken_whole!(
    "usr/lib/systemd/catalog/atomos.catalog",
    "journal",
    atomos_journal::message::catalogue
)];

/// What a golden copy holds of `laid`, the file at `path` that `taken`
/// says a module lays whole: atomos's header as laid, then one line naming
/// the function -- once `laid` is asserted to be that header
/// ([`atomos_composition::header`], its reason the file's first line's) and
/// then the function's output, byte for byte.
fn taken_whole(path: &str, laid: &[u8], taken: &TakenWhole) -> String {
    let reason = laid
        .split(|byte| *byte == b'\n')
        .next()
        .and_then(|line| line.strip_prefix(b"# Written by atomos: "))
        .and_then(|line| line.strip_suffix(b"."))
        .and_then(|reason| std::str::from_utf8(reason).ok())
        .unwrap_or_else(|| panic!("/{path} does not begin with atomos's header"));
    let header = atomos_composition::header(reason);
    let body = (taken.body)()
        .unwrap_or_else(|unsayable| panic!("{} cannot say {unsayable:?}", taken.source));
    let whole = format!("{header}{body}");
    assert!(
        laid == whole.as_bytes(),
        "/{path} is not atomos's header and then {} whole:\n{}",
        taken.source,
        atomos_testkit::golden::difference(std::path::Path::new(path), whole.as_bytes(), laid)
    );
    format!("{header}   body: {}\n", taken.source)
}

/// One entry as a golden copy holds it: a line saying what it is, then a
/// file's text, or the size and digest of what is not text -- or, for a
/// file a module lays whole from another crate's function
/// ([`TAKEN_WHOLE`]), its header and that function's name.
fn golden_entry(path: &str, entry: &Entry) -> String {
    let what = match &entry.content {
        Content::Directory => "directory".to_owned(),
        Content::File(_) => "file".to_owned(),
        Content::Symlink(target) => format!("link to {target}"),
        Content::HardLink(other) => format!("another name for /{other}"),
    };
    let mut out = format!(
        "== /{path}  {what}, {:04o}, {}:{}\n",
        entry.mode, entry.owner.uid, entry.owner.gid
    );
    for (name, value) in &entry.xattrs {
        let _ = writeln!(out, "   {name} = {}", value.escape_ascii());
    }
    let Content::File(bytes) = &entry.content else {
        return out;
    };
    if let Some(taken) = TAKEN_WHOLE.iter().find(|taken| taken.path == path) {
        out.push_str(&taken_whole(path, bytes, taken));
    } else if let Ok(text) = std::str::from_utf8(bytes) {
        out.push_str(text);
        if !text.is_empty() && !text.ends_with('\n') {
            out.push_str("\n(no newline at the end)\n");
        }
    } else {
        let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
        let _ = writeln!(out, "({} bytes, not text, SHA-256 {digest})", bytes.len());
    }
    out
}

/// What `registry`'s modules answer `config`
/// ([`atomos_engine::plan::Answers`]), asked as a command of its own asks:
/// its claims derived of it once, no proof of its ruleset made before.
pub(crate) fn answers(
    config: &atomos_config::schema::Config,
    registry: &atomos_modulekit::registry::Registry,
    generated: &atomos_modulekit::material::Generated,
) -> Result<atomos_engine::plan::Answers, atomos_engine::plan::Error> {
    let claimed = atomos_config::expectations::Claimed::new(config.clone());
    let proofs = atomos_modulekit::proofs::Kept::new();
    atomos_engine::plan::Answers::of(
        &atomos_modulekit::module::Asking::new(&claimed, &proofs),
        registry,
        generated,
    )
}

/// Every golden case's text, by its path under `tests/golden/`.
pub(crate) fn goldens() -> Vec<(String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut out = Vec::new();
    for module in std::fs::read_dir(&root).expect("the golden cases") {
        let module = module.expect("an entry").path();
        for case in std::fs::read_dir(&module).expect("a module's cases") {
            let case = case.expect("an entry").path();
            let text = std::fs::read_to_string(&case).expect("a case's text");
            let name = case
                .strip_prefix(&root)
                .expect("under the root")
                .display()
                .to_string();
            out.push((name, text));
        }
    }
    out.sort();
    assert!(out.len() > 40, "{}", out.len());
    out
}
