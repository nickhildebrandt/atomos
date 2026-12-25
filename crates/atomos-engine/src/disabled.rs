// SPDX-License-Identifier: Apache-2.0

//! What a plain package ships to be enabled and the build left disabled,
//! said as a notice (Q-398).
//!
//! A plain package brings programs, and a service runs only through a
//! module: the image's preset enables what a module runs and disables every
//! other unit (`atomos_modules::systemd::presets`). Where that leaves a unit
//! of the operator's own `packages` list disabled -- of a package the list
//! names, or one such a package depends on -- the build says so, once per
//! unit, every build: a cached step is said as one that ran. So it is read
//! from the finished tree: each unit a package ships whose `[Install]`
//! section asks to be linked in -- what Debian's script enables, and
//! `systemctl preset` would -- and which the image's presets disable
//! (`atomos_modulekit::preset`).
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
use atomos_modulekit::preset::{self, Install, Presets, Verdict};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{Content, Rootfs};

use crate::plan::Plan;

/// Where dpkg keeps the list of the files each package ships, as the image
/// keys it: `<package>.list`, or `<package>:<architecture>.list`.
const SHIPPED: &str = "var/lib/dpkg/info/";

/// Where a package's units are, as its list names them.
const UNITS: [&str; 2] = ["/usr/lib/systemd/system/", "/lib/systemd/system/"];

/// The notices of a finished tree: one for each unit a plain package ships
/// to be enabled that the image's presets disable, but those a module of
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
    let shipping = shipped_by(image);
    let disabled = left_disabled(image, &shipping);
    if disabled.is_empty() {
        return Ok(Vec::new());
    }
    let listed: Vec<&str> = config
        .packages
        .iter()
        .map(|package| package.value.as_str())
        .collect();
    let brought = brought_by(image, &listed)?;
    let building: BTreeSet<ModuleId> = plan.steps.iter().map(|planned| planned.module).collect();
    Ok(disabled
        .into_iter()
        .filter_map(|unit| {
            let package = shipping.get(&unit)?;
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
                .filter(|module| module.package_units().iter().any(|own| names(own, &unit)));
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

/// Whether a module's unit `own` -- an instance of a template, or a plain
/// unit -- is the unit whose file is `unit`.
fn names(own: &str, unit: &str) -> bool {
    own == unit || preset::split_instance(own).is_some_and(|(template, _)| template == unit)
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

/// Every unit of `shipping` that asks to be linked in and the image's
/// presets disable: its file's `[Install]` section names a unit or an alias
/// to link it into -- a template's with an instance to enable it by -- and
/// it is not masked. In the order of their names; none where the presets
/// cannot be read, which no build that applied them reaches.
fn left_disabled(image: &Rootfs, shipping: &BTreeMap<String, String>) -> Vec<String> {
    let Ok(presets) = Presets::of_image(image) else {
        return Vec::new();
    };
    shipping
        .keys()
        .filter(|unit| {
            let Some((_, text)) = preset::unit_file(image, unit) else {
                return false;
            };
            let install = Install::read(&text);
            let instanced =
                preset::split_instance(unit).is_none_or(|_| install.default_instance.is_some());
            install.links()
                && instanced
                && !preset::masked(image, unit)
                && presets.verdict(unit) == Verdict::Disable
        })
        .cloned()
        .collect()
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
    use atomos_modulekit::rootfs::{Entry, Rootfs};
    use atomos_modulekit::step::Step;
    use proptest::prelude::{prop, prop_assert, prop_assert_eq, proptest};

    use super::{brought_by, left_disabled, names, notices, said, shipped_by};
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

    /// The preset atomos writes, its lines `enabled` and `disable *` last.
    const PRESET: &str = "/usr/lib/systemd/system-preset/00-atomos.preset";

    /// Lay `entry` at `path` into `image` as a package's file, as dpkg lays
    /// one in systemd's directories.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn packaged(image: &mut Rootfs, path: &str, entry: Entry) {
        image
            .undergo(&[], vec![(path.trim_start_matches('/').to_owned(), entry)])
            .expect("laid as a package lays it");
    }

    /// Write each `(unit, [Install] lines)` as a package's unit into `image`.
    fn units(image: &mut Rootfs, units: &[(&str, &str)]) {
        for (unit, install) in units {
            packaged(
                image,
                &format!("/usr/lib/systemd/system/{unit}"),
                Entry::file(
                    format!("[Service]\nExecStart=/bin/true\n\n[Install]\n{install}\n"),
                    0o644,
                ),
            );
        }
    }

    /// Lay the preset atomos writes, [`PRESET`], saying `text`.
    fn preset(image: &mut Rootfs, text: &str) {
        packaged(image, PRESET, Entry::file(text, 0o644));
    }

    /// Who ships what: each unit by the package of the same name before its
    /// dot.
    fn shipping(units: &[&str]) -> std::collections::BTreeMap<String, String> {
        units
            .iter()
            .map(|unit| {
                (
                    (*unit).to_owned(),
                    unit.split(['.', '@']).next().unwrap_or(unit).to_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn a_unit_shipped_to_be_enabled_that_the_preset_disables_is_left_disabled() {
        let mut image = Rootfs::new();
        units(
            &mut image,
            &[
                ("postgresql.service", "WantedBy=multi-user.target"),
                (
                    "ssh.service",
                    "WantedBy=multi-user.target\nAlias=sshd.service",
                ),
                ("bus.service", "Alias=dbus-org.example.service"),
                // Static: nothing enables it, so nothing leaves it disabled.
                ("static.service", ""),
                // A template enabled by its default instance, and one that
                // nothing enables without an instance named.
                (
                    "getty@.service",
                    "WantedBy=getty.target\nDefaultInstance=tty1",
                ),
                ("postgresql@.service", "WantedBy=multi-user.target"),
                ("masked.service", "WantedBy=multi-user.target"),
            ],
        );
        packaged(
            &mut image,
            "/etc/systemd/system/masked.service",
            Entry::symlink("/dev/null"),
        );
        preset(&mut image, "enable ssh.service\ndisable *\n");
        let all = [
            "bus.service",
            "getty@.service",
            "masked.service",
            "missing.service",
            "postgresql.service",
            "postgresql@.service",
            "ssh.service",
            "static.service",
        ];
        assert_eq!(
            left_disabled(&image, &shipping(&all)),
            ["bus.service", "getty@.service", "postgresql.service"]
        );
        // No preset at all: systemd enables what none names.
        let mut bare = Rootfs::new();
        units(
            &mut bare,
            &[("postgresql.service", "WantedBy=multi-user.target")],
        );
        assert_eq!(left_disabled(&bare, &shipping(&all)), Vec::<String>::new());
        // One it cannot read, which no build that applied it reaches.
        preset(&mut image, "start everything\n");
        assert_eq!(left_disabled(&image, &shipping(&all)), Vec::<String>::new());
        assert!(names("getty@tty1.service", "getty@.service"));
        assert!(names("ssh.service", "ssh.service"));
        assert!(!names("ssh.service", "sshd.service"));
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
    fn a_unit_is_said_unless_a_module_of_the_build_decides_it_or_asked_for_its_package() {
        // Two plain packages, each with a unit to be enabled that the preset
        // disables: the supplicant's, which a module runs, and iperf3's,
        // which none does.
        let mut image = installed(&[
            ("network-manager", "wpasupplicant", ""),
            ("wpasupplicant", "", ""),
            ("iperf3", "", ""),
        ]);
        for (package, unit) in [
            ("wpasupplicant", "wpa_supplicant.service"),
            ("iperf3", "iperf3.service"),
        ] {
            image
                .write(
                    &format!("/var/lib/dpkg/info/{package}.list"),
                    format!("/usr/lib/systemd/system/{unit}\n").as_bytes(),
                    0o644,
                )
                .expect("written");
            units(&mut image, &[(unit, "WantedBy=multi-user.target")]);
        }
        preset(&mut image, "disable *\n");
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
        // Enabled after all, by a line of the preset: nothing to say of it.
        preset(&mut image, "enable iperf3.service\ndisable *\n");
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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
