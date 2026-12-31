// SPDX-License-Identifier: Apache-2.0

//! What the boot waits for, unit by unit, as systemd orders a finished
//! image's start: the targets the boot's assessment waits for, every unit
//! each is ordered after -- by its own `After=`, by another's `Before=`,
//! and, for a target, by every unit it pulls in that keeps systemd's
//! default dependencies (systemd.target(5)) -- and on, transitively.
//!
//! A chain of such waits that ends at `network-online.target` holds the
//! boot until a network answers, and fails a version's trial where none
//! does (decision 0061; the brief trialnetwork, item 4): the unit module
//! refuses the direct form as it writes a unit, and the audit of the
//! finished image ([`crate::audit::no_boot_target_waits_for_the_network`])
//! the chain, of every writer's units -- a module's, a package's, a
//! drop-in's.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use atomos_modulekit::boot_targets::{NETWORK_ONLINE, THE_BOOT_S};
use atomos_modulekit::rootfs::{Content, Rootfs};

use super::reader::file_name;
use super::{Loaded, Manager, services, targets, yes};

/// Units whose wait for the network is known and carried by a block of its
/// own, and so not followed here: each with the block that carries it. The
/// cluster's renewal is ordered after k3s, which starts once its cluster
/// answers and after `network-online.target`: a server of a site's cluster
/// whose uplink never answers still holds its boot -- the brief k3sordered
/// gives k3s and the renewal their place, and takes this row away with it
/// (the coordinator, 2026-12-28, on the review of trialnetwork).
pub(crate) const CARRIED: [(&str, &str); 1] = [(
    atomos_config::schema::update::RENEWAL,
    "the brief k3sordered",
)];

/// The name the boot starts by, an alias of the target it names.
const DEFAULT: &str = "default.target";

/// The units of the image a unit is pulled in by, ordered against, or
/// read as, keyed by name.
struct Units<'a> {
    /// Every service and target, by name; a template by its own name.
    loaded: BTreeMap<String, &'a Loaded>,
    /// For each name, the names ordered before it by their own `Before=`.
    before: BTreeMap<String, Vec<String>>,
    /// The image, for the links of a target's `.wants` and `.requires`.
    image: &'a Rootfs,
}

impl Units<'_> {
    /// The unit loaded under `name`: its own, or its template's for an
    /// instance (`a@b.service` read as `a@.service`).
    fn of(&self, name: &str) -> Option<&Loaded> {
        self.loaded
            .get(name)
            .copied()
            .or_else(|| self.loaded.get(&template_of(name)?).copied())
    }

    /// Whether `name` keeps systemd's default dependencies: what it says
    /// last, yes where it says nothing or is not in the image.
    fn default_dependencies(&self, name: &str) -> bool {
        self.of(name)
            .and_then(|unit| unit.unit.last("DefaultDependencies"))
            .is_none_or(yes)
    }

    /// The names `name` pulls in: its `Wants=`, `Requires=`, `Requisite=`,
    /// `BindsTo=` and `Upholds=`, and the links of its `.wants` and
    /// `.requires` directories in every directory the machine's manager
    /// reads units from ([`Manager::directories`]), and of
    /// `default.target`'s where that is its alias.
    fn pulled(&self, name: &str) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self
            .of(name)
            .into_iter()
            .flat_map(|unit| {
                ["Wants", "Requires", "Requisite", "BindsTo", "Upholds"]
                    .into_iter()
                    .flat_map(|key| unit.unit.dependencies(key))
            })
            .collect();
        // The links of an alias's directories are the unit's it names:
        // `default.target.wants` is the default target's.
        let mut names = vec![name.to_owned()];
        if name != DEFAULT && aliased(self.image, DEFAULT) == name {
            names.push(DEFAULT.to_owned());
        }
        for (directory, name) in Manager::System
            .directories()
            .iter()
            .flat_map(|directory| names.iter().map(move |name| (directory, name)))
        {
            for kind in ["wants", "requires"] {
                let prefix = format!("{directory}{name}.{kind}/");
                out.extend(
                    self.image
                        .entries()
                        .range(prefix.clone()..)
                        .map_while(|(path, _)| path.strip_prefix(&prefix))
                        .filter(|linked| !linked.contains('/'))
                        .map(str::to_owned),
                );
            }
        }
        out
    }

    /// The names the boot waits for before `name` is done: what it is
    /// ordered after, what is ordered before it, and -- for a target with
    /// default dependencies -- what it pulls in that keeps them too.
    fn waited_by(&self, name: &str) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self
            .of(name)
            .into_iter()
            .flat_map(|unit| unit.unit.dependencies("After"))
            .collect();
        out.extend(self.before.get(name).into_iter().flatten().cloned());
        if name.ends_with(".target") && self.default_dependencies(name) {
            out.extend(
                self.pulled(name)
                    .into_iter()
                    .filter(|pulled| self.default_dependencies(pulled)),
            );
        }
        out
    }
}

/// The name `name` is known by in `image`: the one an alias links to --
/// `default.target` to `graphical.target` --, the link of the directory
/// that takes precedence first ([`Manager::directories`]), or its own.
fn aliased(image: &Rootfs, name: &str) -> String {
    for directory in Manager::System.directories() {
        if let Some(entry) = image.entries().get(&format!("{directory}{name}"))
            && let Content::Symlink(target) = &entry.content
        {
            return file_name(target).to_owned();
        }
    }
    name.to_owned()
}

/// The template an instance's name is read by: `a@.service` for
/// `a@b.service`; none for a name of no instance.
fn template_of(name: &str) -> Option<String> {
    let (prefix, rest) = name.split_once('@')?;
    let (instance, suffix) = rest.rsplit_once('.')?;
    (!instance.is_empty()).then(|| format!("{prefix}@.{suffix}"))
}

/// Every name the boot starts in `image`: the targets of the boot and, on,
/// whatever a name started pulls in ([`pulled_from`]).
fn started(units: &Units<'_>) -> BTreeSet<String> {
    pulled_from(units, &THE_BOOT_S)
}

/// Every name `image`'s manager starts with `names`: each of them and, on,
/// whatever a name started pulls in ([`Units::pulled`]), as PID 1 follows
/// them -- the names the way to sleep starts with its own units, for the
/// files the machine holds in memory (decision 0400).
pub(crate) fn pulled_in(image: &Rootfs, names: &[&str]) -> BTreeSet<String> {
    let services = services(image);
    let targets = targets(image);
    let units = Units {
        loaded: services
            .iter()
            .chain(&targets)
            .map(|unit| (file_name(&unit.path).to_owned(), unit))
            .collect(),
        before: BTreeMap::new(),
        image,
    };
    pulled_from(&units, names)
}

/// `names` and, on, whatever a name started pulls in ([`Units::pulled`]),
/// as the aliases it is known by, an instance's template beside it.
fn pulled_from(units: &Units<'_>, names: &[&str]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut queue: VecDeque<String> = names
        .iter()
        .map(|name| aliased(units.image, name))
        .collect();
    while let Some(name) = queue.pop_front() {
        if !out.insert(name.clone()) {
            continue;
        }
        if let Some(template) = template_of(&name) {
            out.insert(template);
        }
        queue.extend(
            units
                .pulled(&name)
                .into_iter()
                .map(|pulled| aliased(units.image, &pulled)),
        );
    }
    out
}

/// The first chain of waits in `image` from a target of the boot to
/// [`NETWORK_ONLINE`], each name the one before waits for, the shortest
/// first; none where the boot waits for no network. A wait counts between
/// units the boot starts ([`started`]): an ordering against a unit nothing
/// starts orders nothing (systemd.unit(5), `After=`). `network-online.target`
/// counts whether anything starts it or not, as the next unit that wants it
/// would start it. A unit of [`CARRIED`] is not followed.
pub(crate) fn the_boot_waits_for_the_network(image: &Rootfs) -> Option<Vec<String>> {
    let services = services(image);
    let targets = targets(image);
    let mut units = Units {
        loaded: BTreeMap::new(),
        before: BTreeMap::new(),
        image,
    };
    for unit in services.iter().chain(&targets) {
        units.loaded.insert(file_name(&unit.path).to_owned(), unit);
    }
    let started = started(&units);
    for unit in services.iter().chain(&targets) {
        let name = file_name(&unit.path).to_owned();
        if !started.contains(&name) {
            continue;
        }
        for later in unit.unit.dependencies("Before") {
            units
                .before
                .entry(aliased(image, &later))
                .or_default()
                .push(name.clone());
        }
    }
    let mut came_from: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut queue = VecDeque::new();
    for target in THE_BOOT_S {
        let target = aliased(image, target);
        if !came_from.contains_key(&target) {
            came_from.insert(target.clone(), None);
            queue.push_back(target);
        }
    }
    while let Some(name) = queue.pop_front() {
        if name == NETWORK_ONLINE {
            let mut chain = vec![name];
            while let Some(Some(before)) = chain.last().and_then(|last| came_from.get(last)) {
                chain.push(before.clone());
            }
            chain.reverse();
            return Some(chain);
        }
        if CARRIED.iter().any(|(carried, _)| *carried == name) {
            continue;
        }
        for waited in units.waited_by(&name) {
            let waited = aliased(image, &waited);
            let counts = waited == NETWORK_ONLINE || started.contains(&waited);
            if counts && !came_from.contains_key(&waited) {
                came_from.insert(waited.clone(), Some(name.clone()));
                queue.push_back(waited);
            }
        }
    }
    None
}
