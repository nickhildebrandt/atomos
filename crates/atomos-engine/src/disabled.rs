// SPDX-License-Identifier: Apache-2.0

//! What a plain package's script enabled and the build left disabled, said
//! as a notice (Q-398).
//!
//! A plain package brings programs, and a service runs only through a
//! module: after every install the package facility takes back every link a
//! package's script made to start a unit, and a module that runs one enables
//! it itself. Where that took something from the operator's own `packages`
//! list -- a package the list names, or one such a package depends on --
//! the build says so, once per unit, every build: a cached step is said as
//! one that ran. So it is read from the finished tree, where
//! deb-systemd-helper keeps what each script enabled
//! (`/var/lib/systemd/deb-systemd-helper-enabled`): a unit whose record
//! names a link the script made and none of whose links is there.
//!
//! Each notice names the plain package, the unit, and the module that runs
//! the unit where atomos has one -- the module whose `package_units` names
//! it -- or that no module runs it yet. Where a module of this build
//! decides the unit, the build says nothing: that module enabled it, or
//! keeps it from running, on purpose.

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::schema::Config;
use atomos_config::warnings::{self, Warning};
use atomos_debian::status;
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{Content, Rootfs};

use crate::plan::Plan;

/// Where deb-systemd-helper keeps what it enabled, as the image keys it:
/// `<unit>.dsh-also` for each unit, the links enabling it makes, a line
/// each; and beside them a file at each link's own place for each link it
/// made.
const RECORD: &str = "var/lib/systemd/deb-systemd-helper-enabled/";

/// What the links of a record are under, on the machine.
const LINKS: &str = "/etc/systemd/system/";

/// Where dpkg keeps the list of the files each package ships, as the image
/// keys it: `<package>.list`, or `<package>:<architecture>.list`.
const SHIPPED: &str = "var/lib/dpkg/info/";

/// Where a package's units are, as its list names them.
const UNITS: [&str; 2] = ["/usr/lib/systemd/system/", "/lib/systemd/system/"];

/// The notices of a finished tree: one for each unit a script of a plain
/// package's enabled and the image leaves disabled, but those a module of
/// `plan` decides, and those of a plain package a module's step installs by
/// name as well -- the module asked for it, and runs what it runs as its own
/// unit (a `services` entry's).
///
/// # Errors
///
/// [`status::Error`], for a dpkg database that does not read.
pub fn notices(
    config: &Config,
    plan: &Plan,
    registry: &Registry,
    image: &Rootfs,
) -> Result<Vec<Warning>, status::Error> {
    let disabled = left_disabled(image);
    if disabled.is_empty() {
        return Ok(Vec::new());
    }
    let listed: Vec<&str> = config
        .packages
        .iter()
        .map(|package| package.value.as_str())
        .collect();
    let brought = brought_by(image, &listed)?;
    let shipping = shipped_by(image);
    let building: BTreeSet<ModuleId> = plan.steps.iter().map(|planned| planned.module).collect();
    Ok(disabled
        .into_iter()
        .filter_map(|unit| {
            let package = shipping.get(&template_of(&unit))?;
            let root = brought.get(package)?;
            // The plain list's step installs it, and another step as well.
            let installing = plan
                .steps
                .iter()
                .filter(|planned| planned.step.installs.iter().any(|name| name == root))
                .count();
            if installing > 1 {
                return None;
            }
            let runs = registry
                .ordered()
                .filter(|module| module.package_units().contains(&unit.as_str()));
            let mut named = None;
            for module in runs {
                if building.contains(&module.id()) {
                    return None;
                }
                named = named.or(Some(module.id()));
            }
            Some(Warning::new(
                &warnings::PACKAGE_UNIT_DISABLED,
                said(root, &unit, package, named),
            ))
        })
        .collect())
}

/// What one notice says.
fn said(root: &str, unit: &str, package: &str, module: Option<ModuleId>) -> String {
    let from = if package == root {
        String::new()
    } else {
        format!(" (from {package})")
    };
    let runs = module.map_or_else(
        || "no module runs it yet".to_owned(),
        |module| format!("the `{module}` module runs it"),
    );
    format!("{root} brings {unit}{from}; it is left disabled -- {runs}")
}

/// Every unit a package's script enabled that the image leaves disabled:
/// whose record names a link the script made -- the file at the link's place
/// beside it says so -- and none of whose links is there. In the order of
/// their names.
fn left_disabled(image: &Rootfs) -> Vec<String> {
    image
        .entries()
        .range(RECORD.to_owned()..)
        .take_while(|(path, _)| path.starts_with(RECORD))
        .filter_map(|(path, entry)| {
            let unit = path[RECORD.len()..].strip_suffix(".dsh-also")?;
            let Content::File(record) = &entry.content else {
                return None;
            };
            let links: Vec<&str> = std::str::from_utf8(record)
                .ok()?
                .lines()
                .filter(|line| line.starts_with(LINKS))
                .collect();
            let made = links
                .iter()
                .any(|link| image.exists(&format!("/{RECORD}{}", &link[LINKS.len()..])));
            let there = links.iter().any(|link| image.exists(link));
            (!unit.contains('/') && made && !there).then(|| unit.to_owned())
        })
        .collect()
}

/// The template a unit is an instance of, or the unit: `getty@tty1.service`
/// is `getty@.service`'s, which is the file a package ships.
fn template_of(unit: &str) -> String {
    match unit.split_once('@') {
        Some((name, rest)) => match rest.rsplit_once('.') {
            Some((_, kind)) => format!("{name}@.{kind}"),
            None => unit.to_owned(),
        },
        None => unit.to_owned(),
    }
}

/// Which package ships each unit, by the lists dpkg keeps.
fn shipped_by(image: &Rootfs) -> BTreeMap<String, String> {
    let mut shipping = BTreeMap::new();
    for (path, entry) in image
        .entries()
        .range(SHIPPED.to_owned()..)
        .take_while(|(path, _)| path.starts_with(SHIPPED))
    {
        let Some(listed) = path[SHIPPED.len()..].strip_suffix(".list") else {
            continue;
        };
        let Content::File(list) = &entry.content else {
            continue;
        };
        let package = listed.split(':').next().unwrap_or(listed);
        for line in String::from_utf8_lossy(list).lines() {
            let unit = UNITS.iter().find_map(|units| line.strip_prefix(units));
            if let Some(unit) = unit.filter(|unit| !unit.contains('/')) {
                shipping
                    .entry(unit.to_owned())
                    .or_insert_with(|| package.to_owned());
            }
        }
    }
    shipping
}

/// Every package on the disk `roots` bring -- each root itself, and what
/// it depends on, transitively, by `Depends` and `Pre-Depends`, a virtual
/// name for every package that provides it -- with the first root, in the
/// order given, that brings it.
fn brought_by<'a>(
    image: &Rootfs,
    roots: &[&'a str],
) -> Result<BTreeMap<String, &'a str>, status::Error> {
    let text = String::from_utf8_lossy(image.read(status::PATH).unwrap_or_default()).into_owned();
    // Each package dpkg keeps the files of: its name, and the names what it
    // needs names; and a name, real or virtual, with the packages under it.
    let mut carried: Vec<(&str, Vec<String>)> = Vec::new();
    let mut known_as: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for package in status::read(&text)?
        .into_iter()
        .filter(|package| package.status.state.files_on_disk())
    {
        for name in package.names()? {
            known_as.entry(name).or_default().push(carried.len());
        }
        let needs = package
            .needs()?
            .into_iter()
            .flat_map(|relation| relation.alternatives)
            .map(|alternative| alternative.name)
            .collect();
        carried.push((package.name, needs));
    }
    let mut brought: BTreeMap<String, &'a str> = BTreeMap::new();
    for root in roots.iter().copied() {
        let mut left: Vec<usize> = known_as.get(root).cloned().unwrap_or_default();
        while let Some(at) = left.pop() {
            let (name, needs) = &carried[at];
            if brought.contains_key(*name) {
                continue;
            }
            brought.insert((*name).to_owned(), root);
            for needed in needs {
                left.extend(known_as.get(needed).into_iter().flatten());
            }
        }
    }
    Ok(brought)
}

#[cfg(test)]
mod tests {
    use atomos_config::schema::Config;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::{Error, Module, ModuleId};
    use atomos_modulekit::registry::Registry;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::step::Step;
    use proptest::prelude::{prop, prop_assert, prop_assert_eq, proptest};

    use super::{brought_by, left_disabled, notices, said, shipped_by, template_of};
    use crate::keys::Key;
    use crate::plan::{Plan, Planned};

    /// What the registry derives of every module of the cases: one epoch,
    /// and packages installed.
    fn derived(_: atomos_modulekit::module::ModuleId) -> atomos_modulekit::registry::Derived {
        atomos_modulekit::registry::Derived::new(1, true)
    }

    /// A status file, a paragraph for each `(name, depends, provides)`, each
    /// installed.
    fn status(packages: &[(&str, &str, &str)]) -> String {
        packages
            .iter()
            .map(|(name, depends, provides)| {
                format!(
                    "Package: {name}\nStatus: install ok installed\nDepends: {depends}\n\
                     Provides: {provides}\nVersion: 1\n"
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// An image whose dpkg status is `packages`.
    fn installed(packages: &[(&str, &str, &str)]) -> Rootfs {
        let mut image = Rootfs::new();
        image
            .write(
                atomos_debian::status::PATH,
                status(packages).as_bytes(),
                0o644,
            )
            .expect("written");
        image
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_unit_its_script_enabled_and_no_link_starts_is_left_disabled() {
        let mut image = Rootfs::new();
        let record = "/var/lib/systemd/deb-systemd-helper-enabled";
        for (path, contents) in [
            // Enabled by its script, and taken back.
            (
                "postgresql.service.dsh-also",
                "/etc/systemd/system/multi-user.target.wants/postgresql.service\n",
            ),
            ("multi-user.target.wants/postgresql.service", ""),
            // Enabled by its script, and enabled still: by one link of two.
            (
                "ssh.service.dsh-also",
                "/etc/systemd/system/multi-user.target.wants/ssh.service\n\
                 /etc/systemd/system/sshd.service\n",
            ),
            ("multi-user.target.wants/ssh.service", ""),
            ("sshd.service", ""),
            // Recorded and never enabled: its script only kept the record.
            (
                "nftables.service.dsh-also",
                "/etc/systemd/system/sysinit.target.wants/nftables.service\n",
            ),
            // A record that is not one.
            ("README", "not a record\n"),
        ] {
            image
                .write(&format!("{record}/{path}"), contents.as_bytes(), 0o644)
                .expect("written");
        }
        image
            .undergo(
                &[],
                vec![(
                    "etc/systemd/system/multi-user.target.wants/ssh.service".to_owned(),
                    atomos_modulekit::rootfs::Entry::symlink("/usr/lib/systemd/system/ssh.service"),
                )],
            )
            .expect("laid as a package lays it");
        // A record that is a link is none.
        image
            .link(
                &format!("{record}/odd.service.dsh-also"),
                "ssh.service.dsh-also",
            )
            .expect("linked");
        assert_eq!(left_disabled(&image), ["postgresql.service"]);
        assert_eq!(left_disabled(&Rootfs::new()), Vec::<String>::new());
    }

    #[test]
    fn a_unit_is_shipped_by_the_package_whose_list_names_it() {
        let mut image = Rootfs::new();
        for (list, contents) in [
            (
                "postgresql-common.list",
                "/usr/lib/systemd/system\n/usr/lib/systemd/system/postgresql.service\n\
                 /usr/lib/systemd/system/postgresql@.service\n\
                 /usr/lib/systemd/system/postgresql.service.d/x.conf\n",
            ),
            (
                "smartmontools:amd64.list",
                "/lib/systemd/system/smartmontools.service\n",
            ),
            // Another list names it again: the first stays.
            ("zzz.list", "/usr/lib/systemd/system/postgresql.service\n"),
            (
                "postgresql-common.md5sums",
                "/usr/lib/systemd/system/other.service\n",
            ),
        ] {
            image
                .write(
                    &format!("/var/lib/dpkg/info/{list}"),
                    contents.as_bytes(),
                    0o644,
                )
                .expect("written");
        }
        image
            .link("/var/lib/dpkg/info/linked.list", "zzz.list")
            .expect("linked");
        let shipping = shipped_by(&image);
        assert_eq!(
            shipping.into_iter().collect::<Vec<_>>(),
            [
                (
                    "postgresql.service".to_owned(),
                    "postgresql-common".to_owned()
                ),
                (
                    "postgresql@.service".to_owned(),
                    "postgresql-common".to_owned()
                ),
                (
                    "smartmontools.service".to_owned(),
                    "smartmontools".to_owned()
                ),
            ]
        );
        assert_eq!(
            template_of("postgresql@17-main.service"),
            "postgresql@.service"
        );
        assert_eq!(template_of("postgresql.service"), "postgresql.service");
        assert_eq!(template_of("odd@"), "odd@");
    }

    #[test]
    fn a_plain_package_brings_what_it_depends_on_and_what_provides_it() {
        let image = installed(&[
            (
                "postgresql-17",
                "postgresql-common (>= 252~), locales | locales-all",
                "",
            ),
            ("postgresql-common", "adduser, cron-daemon", ""),
            ("locales-all", "", ""),
            ("adduser", "", ""),
            ("systemd-cron", "", "cron-daemon"),
            ("iperf3", "libiperf0 (= 3.18)", ""),
            ("libiperf0", "adduser", ""),
            ("unrelated", "", ""),
        ]);
        let brought = brought_by(&image, &["iperf3", "postgresql-17", "absent"]).expect("it reads");
        assert_eq!(
            brought.into_iter().collect::<Vec<_>>(),
            [
                ("adduser".to_owned(), "iperf3"),
                ("iperf3".to_owned(), "iperf3"),
                ("libiperf0".to_owned(), "iperf3"),
                ("locales-all".to_owned(), "postgresql-17"),
                ("postgresql-17".to_owned(), "postgresql-17"),
                ("postgresql-common".to_owned(), "postgresql-17"),
                ("systemd-cron".to_owned(), "postgresql-17"),
            ]
        );
        assert_eq!(
            brought_by(&Rootfs::new(), &["iperf3"]).map(|brought| brought.len()),
            Ok(0)
        );
    }

    #[test]
    fn a_notice_names_the_package_the_unit_and_who_runs_it() {
        assert_eq!(
            said(
                "network-manager",
                "wpa_supplicant.service",
                "wpasupplicant",
                Some(ModuleId::new("drivers"))
            ),
            "network-manager brings wpa_supplicant.service (from wpasupplicant); it is left \
             disabled -- the `drivers` module runs it"
        );
        assert_eq!(
            said("iperf3", "iperf3.service", "iperf3", None),
            "iperf3 brings iperf3.service; it is left disabled -- no module runs it yet"
        );
    }

    /// A module that decides `units`, and does nothing.
    #[derive(Debug)]
    struct Deciding(&'static str, &'static [&'static str]);

    impl Module for Deciding {
        fn id(&self) -> ModuleId {
            ModuleId::new(self.0)
        }

        fn package_units(&self) -> &'static [&'static str] {
            self.1
        }

        fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
            Ok(Vec::new())
        }

        fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), Error> {
            Ok(())
        }
    }

    /// A plan of a step for each `(module, installs)`.
    fn plan(steps: &[(&'static str, &[&str])]) -> Plan {
        Plan {
            steps: steps
                .iter()
                .map(|&(module, names)| Planned {
                    step: Step::new(ModuleId::new(module), module, Limit::minutes(2))
                        .installs(names.to_vec()),
                    module: ModuleId::new(module),
                    key: Key::root(),
                    installs: true,
                })
                .collect(),
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_unit_is_said_unless_a_module_of_the_build_decides_it_or_asked_for_its_package() {
        // Two plain packages, each with a unit its script enabled and the
        // build took back: the supplicant's, which a module runs, and
        // iperf3's, which none does.
        let mut image = installed(&[
            ("network-manager", "wpasupplicant", ""),
            ("wpasupplicant", "", ""),
            ("iperf3", "", ""),
        ]);
        let record = "/var/lib/systemd/deb-systemd-helper-enabled";
        for (package, unit) in [
            ("wpasupplicant", "wpa_supplicant.service"),
            ("iperf3", "iperf3.service"),
        ] {
            let link = format!("/etc/systemd/system/multi-user.target.wants/{unit}");
            for (path, contents) in [
                (format!("{record}/{unit}.dsh-also"), format!("{link}\n")),
                (
                    format!("{record}/multi-user.target.wants/{unit}"),
                    String::new(),
                ),
                (
                    format!("/var/lib/dpkg/info/{package}.list"),
                    format!("/usr/lib/systemd/system/{unit}\n"),
                ),
            ] {
                image
                    .write(&path, contents.as_bytes(), 0o644)
                    .expect("written");
            }
        }
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "packages:\n  - network-manager\n  - iperf3\n",
        )
        .expect("the case reads");
        let modules: Vec<Box<dyn Module>> = vec![
            Box::new(Deciding("packages", &[])),
            Box::new(Deciding("drivers", &["wpa_supplicant.service"])),
            Box::new(Deciding("services", &[])),
        ];
        let registry = Registry::new(modules, derived).expect("registered");
        let plain = ("packages", &["iperf3", "network-manager"][..]);
        let said = |plan: &Plan, image: &Rootfs| -> Vec<String> {
            notices(&config, plan, &registry, image)
                .expect("a database that reads")
                .into_iter()
                .map(|notice| {
                    assert_eq!(notice.id(), "package-unit-disabled");
                    notice.text
                })
                .collect()
        };

        assert_eq!(
            said(&plan(&[plain]), &image),
            [
                "iperf3 brings iperf3.service; it is left disabled -- no module runs it yet",
                "network-manager brings wpa_supplicant.service (from wpasupplicant); it is left \
                 disabled -- the `drivers` module runs it",
            ]
        );
        // The module that decides the unit is in the build: it decided.
        assert_eq!(
            said(&plan(&[plain, ("drivers", &["wpasupplicant"])]), &image),
            ["iperf3 brings iperf3.service; it is left disabled -- no module runs it yet"]
        );
        // A module's step installs the plain package by name: it asked for it.
        assert_eq!(
            said(&plan(&[plain, ("services", &["iperf3"])]), &image),
            [
                "network-manager brings wpa_supplicant.service (from wpasupplicant); it is left \
                 disabled -- the `drivers` module runs it"
            ]
        );
        // Enabled after all, by a link that is there: nothing to say of it.
        let link = "etc/systemd/system/multi-user.target.wants/iperf3.service".to_owned();
        let unit =
            atomos_modulekit::rootfs::Entry::symlink("/usr/lib/systemd/system/iperf3.service");
        image
            .undergo(&[], vec![(link, unit)])
            .expect("laid as a package lays it");
        assert_eq!(said(&plan(&[plain]), &image).len(), 1);
        // Nothing left disabled at all: nothing, whatever the plan.
        assert_eq!(
            notices(&config, &plan(&[plain]), &registry, &Rootfs::new())
                .expect("nothing to read")
                .len(),
            0
        );
        // No plain package at all: nothing.
        let bare =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("the case reads");
        assert_eq!(
            notices(&bare, &plan(&[]), &registry, &image)
                .expect("the database reads")
                .len(),
            0
        );
        // A database that does not read, where a unit is left disabled:
        // refused, never read as nothing installed.
        image
            .write(
                atomos_debian::status::PATH,
                b"Package: iperf3\nnothing\n",
                0o644,
            )
            .expect("written");
        assert!(notices(&config, &plan(&[plain]), &registry, &image).is_err());
    }

    proptest! {
        #[test]
        fn every_package_reached_is_one_a_root_depends_on_and_the_first_root_s(
            depends in prop::collection::vec(prop::collection::vec(0..8_usize, 0..3), 8),
            roots in prop::collection::vec(0..10_usize, 0..4),
        ) {
            // Eight packages, each depending on some of the others; a root
            // past them is a name nothing provides.
            let names: Vec<String> = (0..10).map(|index| format!("p{index}")).collect();
            let packages: Vec<(String, String)> = depends
                .iter()
                .enumerate()
                .map(|(index, on)| {
                    let on: Vec<&str> = on.iter().map(|other| names[*other].as_str()).collect();
                    (names[index].clone(), on.join(", "))
                })
                .collect();
            let listed: Vec<(&str, &str, &str)> = packages
                .iter()
                .map(|(name, on)| (name.as_str(), on.as_str(), ""))
                .collect();
            let image = installed(&listed);
            let roots: Vec<&str> = roots.iter().map(|root| names[*root].as_str()).collect();
            let brought = brought_by(&image, &roots).expect("it reads");
            // What each root reaches alone, walked the plain way.
            let reached = |root: &str| {
                let mut seen = std::collections::BTreeSet::new();
                let mut left = vec![root.to_owned()];
                while let Some(name) = left.pop() {
                    let Some(index) = names.iter().position(|known| *known == name) else {
                        continue;
                    };
                    if index >= depends.len() || !seen.insert(name) {
                        continue;
                    }
                    left.extend(depends[index].iter().map(|other| names[*other].clone()));
                }
                seen
            };
            for (package, root) in &brought {
                prop_assert!(reached(root).contains(package), "{} from {}", package, root);
                let first = roots.iter().find(|root| reached(root).contains(package));
                prop_assert_eq!(first, Some(root));
            }
            for root in &roots {
                for package in reached(root) {
                    prop_assert!(brought.contains_key(&package), "{} from {}", package, root);
                }
            }
        }
    }
}
