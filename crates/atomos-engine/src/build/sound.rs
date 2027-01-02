// SPDX-License-Identifier: Apache-2.0

//! The one sound stack, held to what an image installs (R18.7, Q-593;
//! roadmap M22.147).
//!
//! No image carries a sound server other than PipeWire
//! ([`atomos_config::media::OTHER_SERVERS`]), whatever asks for it. The
//! machine's `packages` and a service's `package` that name one are refused
//! at their line when the configuration is read; what only the index knows
//! is refused here -- a server a package needs (`qjackctl` needs JACK's,
//! each of PulseAudio's modules its daemon), or one a module's step
//! installs:
//!
//! - `ahead`, on what the plan's steps would install, as the resolver
//!   chooses it, before the first of them runs, so that a refusal costs no
//!   build;
//! - `held`, on what the finished tree holds, which is what ships, whatever
//!   a step installed beyond what it declared.
//!
//! Each server is named with what it is, what asks for it -- the packages
//! that depend on it and the step that installs it -- and what serves its
//! programs instead. A package that asks for it in a choice beside
//! PipeWire's layer -- Debian's `pulseaudio | pipewire-pulse` -- takes the
//! layer where the project names it too, and the refusal says so: a
//! project's `packages` are resolved before the media stack's step, so
//! the resolver meets the server first.

use std::collections::BTreeMap;
use std::fmt;

use atomos_config::media::{ONE_SOUND_STACK, OtherServer, other_server};
use atomos_modulekit::packages::Chosen;

use super::udisks::asked;
use crate::index::{Catalogue, Entry, Unread};
use crate::manifest::Package;
use crate::plan::Plan;

/// One sound server other than PipeWire an image was to hold, with what
/// asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The server, by its package.
    pub server: OtherServer,
    /// What asks for it: the packages that depend on it, the step that
    /// installs it -- or nothing but its own name.
    pub asked: String,
    /// The packages among what asks for it that take PipeWire's layer for
    /// it in its stead ([`OtherServer::layer`]), in the order of their
    /// names.
    pub choosing: Vec<String>,
    /// Whether nothing else asks for it: no step by its own name, and no
    /// package that takes only the server.
    pub chosen_only: bool,
}

atomos_error::error! {
    /// Every sound server other than PipeWire an image was to hold.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusal {
        /// Each server, in the order of their packages' names.
        pub refused: Vec<Refused>,
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let servers = if self.refused.len() == 1 {
            "a sound server"
        } else {
            "sound servers"
        };
        let each: Vec<String> = self.refused.iter().map(Refused::said).collect();
        // What no choice of PipeWire's layer serves goes from the
        // configuration.
        let unchosen = self.refused.iter().filter(|one| !one.chosen_only).count();
        let taken_out = match unchosen {
            0 => None,
            1 if self.refused.len() == 1 => Some(("it", "it")),
            1 => Some(("the other", "it")),
            _ if unchosen == self.refused.len() => Some(("them", "them")),
            _ => Some(("the others", "them")),
        };
        let closing = taken_out.map_or_else(String::new, |(what, them)| {
            format!(
                ". Take out of the configuration what asks for {what}: a package its \
                 `packages` names, or the block whose step installs {them}"
            )
        });
        write!(
            f,
            "the image is to hold {servers} other than PipeWire, and may hold \
             {ONE_SOUND_STACK}: {}{closing}",
            each.join("; ")
        )
    }
}

impl Refused {
    /// The server, what it is, what asks for it, and the way: PipeWire's
    /// layer written beside what takes it in its stead, or what serves its
    /// programs instead.
    fn said(&self) -> String {
        let server = &self.server;
        let named = format!("{}, {} ({})", server.package, server.is, self.asked);
        match (server.layer, self.choosing.as_slice()) {
            (Some(layer), [_, ..]) => {
                let (takes, them) = if self.choosing.len() == 1 {
                    ("takes", "it")
                } else {
                    ("take", "them")
                };
                format!(
                    "{named} -- {} {takes} {layer}, PipeWire's, in its stead: write {layer} in \
                     `packages` beside {them}",
                    self.choosing.join(", ")
                )
            }
            _ => format!("{named} -- instead, {}", server.instead),
        }
    }
}

/// The packages among `among` that ask for `server` in a choice that names
/// its PipeWire layer too -- with that layer installed beside them, the
/// choice is met without the server -- and whether they are all that need
/// it: none takes the server alone.
///
/// # Errors
///
/// [`Unread`], for relationships of one of `among` that do not read.
fn choosing<'a>(
    server: &OtherServer,
    among: impl Iterator<Item = (&'a str, &'a Entry)>,
) -> Result<(Vec<String>, bool), Unread> {
    let mut choosing = std::collections::BTreeSet::new();
    let mut alone = false;
    for (name, entry) in among {
        let read = entry.relationships()?;
        for relation in read.pre_depends.iter().chain(&read.depends) {
            let named = |wanted: &str| {
                relation
                    .alternatives
                    .iter()
                    .any(|alternative| alternative.name == wanted)
            };
            if !named(server.package) {
                continue;
            }
            if server.layer.is_some_and(named) {
                choosing.insert(name.to_owned());
            } else {
                alone = true;
            }
        }
    }
    let only = !choosing.is_empty() && !alone;
    Ok((choosing.into_iter().collect(), only))
}

/// Refused where a step of `plan` would install a sound server other than
/// PipeWire: before any step runs, of what the resolver chooses for each,
/// `planned`.
///
/// # Errors
///
/// [`super::Error::SoundServer`] naming every such server;
/// [`super::Error::Unread`] for relationships of what it reads that do not
/// read.
pub(super) fn ahead(
    plan: &Plan,
    (catalogue, planned): (&Catalogue, &[(Chosen, usize)]),
) -> Result<(), super::Error> {
    let among: Vec<(&str, &Entry)> = planned
        .iter()
        .filter_map(|(one, _)| {
            catalogue
                .entry(&one.name, &one.version, &one.architecture)
                .map(|entry| (one.name.as_str(), entry))
        })
        .collect();
    let mut refused = BTreeMap::new();
    for (one, index) in planned {
        let Some(server) = other_server(&one.name) else {
            continue;
        };
        if refused.contains_key(&one.name) {
            continue;
        }
        let step = plan.steps.get(*index).map(|planned| planned.module);
        let named = plan
            .steps
            .get(*index)
            .is_some_and(|planned| planned.step.installs.contains(&one.name));
        let (choosing, only) = choosing(server, among.iter().copied())?;
        let asked = asked(&one.name, among.iter().copied(), step)?;
        refused.insert(
            one.name.clone(),
            Refused {
                server: *server,
                asked,
                choosing,
                chosen_only: only && !named,
            },
        );
    }
    Ok(refusal(refused)?)
}

/// Refused where the finished tree holds a sound server other than
/// PipeWire: of `packages`, what dpkg says is installed, whoever built it.
///
/// # Errors
///
/// [`super::Error::SoundServer`] naming every such server;
/// [`super::Error::Unread`] for relationships of what it reads that do not
/// read.
pub(super) fn held(catalogue: &Catalogue, packages: &[Package]) -> Result<(), super::Error> {
    // A package atomos built is its own, and has none of an archive's
    // relationships, even where an index names its name and version.
    let among: Vec<(&str, &Entry)> = packages
        .iter()
        .filter(|package| package.built_from.is_none())
        .filter_map(|package| {
            catalogue
                .entry(&package.name, &package.version, &package.architecture)
                .map(|entry| (package.name.as_str(), entry))
        })
        .collect();
    let mut refused = BTreeMap::new();
    for package in packages {
        let Some(server) = other_server(&package.name) else {
            continue;
        };
        let (choosing, chosen_only) = choosing(server, among.iter().copied())?;
        let asked = asked(&package.name, among.iter().copied(), None)?;
        refused.insert(
            package.name.clone(),
            Refused {
                server: *server,
                asked,
                choosing,
                chosen_only,
            },
        );
    }
    Ok(refusal(refused)?)
}

/// Nothing where nothing is refused; else every refused server.
fn refusal(refused: BTreeMap<String, Refused>) -> Result<(), Refusal> {
    if refused.is_empty() {
        return Ok(());
    }
    Err(Refusal {
        refused: refused.into_values().collect(),
    })
}

#[cfg(test)]
mod tests {
    use atomos_config::media::OTHER_SERVERS;
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::step::Step;

    use super::Refusal;
    use crate::build::tests::fixtures::{self, package, plan, row};
    use crate::index::{Catalogue, Component};
    use crate::keys::Key;
    use crate::manifest::Package;
    use crate::plan::{Plan, Planned};

    /// The sound servers' refusal `judged` is, if it is one.
    fn refusal(judged: Result<(), crate::build::Error>) -> Result<(), Refusal> {
        judged.map_err(|error| match error {
            crate::build::Error::SoundServer(refusal) => refusal,
            other => panic!("{}", atomos_error::said(&other)),
        })
    }

    /// [`super::ahead`], its refusal alone.
    fn ahead(
        plan: &Plan,
        planned: (&Catalogue, &[(atomos_modulekit::packages::Chosen, usize)]),
    ) -> Result<(), Refusal> {
        refusal(super::ahead(plan, planned))
    }

    /// [`super::held`], its refusal alone.
    fn held(catalogue: &Catalogue, packages: &[Package]) -> Result<(), Refusal> {
        refusal(super::held(catalogue, packages))
    }

    /// `main`'s index, as Debian's has them: PipeWire and its layers, every
    /// other sound server, the clients' library and tools, and what needs
    /// a server -- PulseAudio's module, JACK's control panel through JACK's
    /// default server.
    fn catalogue() -> Catalogue {
        let mut rows = vec![
            row("pipewire", "", ""),
            row("pipewire-pulse", "", "pipewire"),
            row("pipewire-alsa", "", "pipewire"),
            row("pipewire-jack", "", "pipewire"),
            // As Debian's trixie writes it: the metapackage that lays
            // PipeWire's Bluetooth plugin without naming it.
            row(
                "pipewire-audio",
                "",
                "pipewire-pulse, pipewire-alsa, libspa-0.2-bluetooth",
            ),
            row("libpulse0", "", ""),
            row("pulseaudio-utils", "", "libpulse0"),
            row(
                "pulseaudio-module-bluetooth",
                "",
                "pulseaudio (= 1), libpulse0",
            ),
            row("qjackctl", "", "jackd, libjack-jackd2-0 (>= 1)"),
            row("libjack-jackd2-0", "", ""),
            // As Debian's trixie writes it: PulseAudio's daemon first.
            row(
                "pavucontrol-qt",
                "",
                "pulseaudio | pipewire-pulse, libpulse0",
            ),
            row("pulse-meter", "", "libpulse0, pulseaudio | pipewire-pulse"),
        ];
        rows.extend(
            OTHER_SERVERS
                .iter()
                .filter(|server| server.package != "jackd")
                .map(|server| row(server.package, "", "")),
        );
        rows.push(row("jackd", "", "jackd2 | jackd1"));
        Catalogue::of(&rows.concat(), "http://archive", Some(Component::Main)).expect("a table")
    }

    /// A step for each of `steps`, in their order: of a module, installing
    /// its names.
    fn steps(steps: &[(&'static str, &[&str])]) -> Plan {
        Plan {
            steps: steps
                .iter()
                .map(|(module, names)| {
                    let mut step = Step::new(
                        ModuleId::new(module),
                        "a step",
                        atomos_modulekit::limit::Limit::minutes(1),
                    );
                    step.installs = names.iter().map(|name| (*name).to_owned()).collect();
                    Planned {
                        step,
                        module: ModuleId::new(module),
                        key: Key::root(),
                        own: Key::root(),
                        installs: true,
                    }
                })
                .collect(),
        }
    }

    /// What `refusal` says of each server: its package and what asks for
    /// it.
    fn said(refusal: &Refusal) -> Vec<(&str, &str)> {
        refusal
            .refused
            .iter()
            .map(|one| (one.server.package, one.asked.as_str()))
            .collect()
    }

    /// Verifies: R18.7. Technique: partition. Oracle: specification.
    ///
    /// Each server a tree holds is refused by its own name, one by one, and
    /// a tree of PipeWire's layers with the clients' library and tools --
    /// which serve nobody -- is built.
    #[test]
    fn every_other_sound_server_a_tree_holds_is_refused_by_its_own_name() {
        let catalogue = catalogue();
        for server in OTHER_SERVERS {
            let Err(refusal) = held(&catalogue, &[package("pipewire"), package(server.package)])
            else {
                panic!("{} went in", server.package);
            };
            assert_eq!(
                said(&refusal),
                [(server.package, "asked for by its own name")]
            );
            assert_eq!(refusal.refused[0].server, *server);
        }
        let pipewire: Vec<Package> = [
            "pipewire",
            "pipewire-pulse",
            "pipewire-alsa",
            "pipewire-jack",
            "libpulse0",
            "pulseaudio-utils",
            "libjack-jackd2-0",
        ]
        .into_iter()
        .map(package)
        .collect();
        assert_eq!(held(&catalogue, &pipewire), Ok(()));
    }

    /// Verifies: R18.7. Technique: partition. Oracle: specification.
    ///
    /// A server only another package needs is refused with that package
    /// named -- and so is one atomos built rather than took from an
    /// archive. A package atomos built has none of the archive's
    /// relationships, though the index names its name and version: it is
    /// said to need nothing.
    #[test]
    fn a_server_a_tree_holds_for_another_package_is_refused_with_what_needs_it() {
        let built = |name: &str| Package {
            built_from: Some(format!("https://example.org/{name}.tar.gz")),
            ..package(name)
        };
        let tree = [
            package("pulseaudio-module-bluetooth"),
            package("pulseaudio"),
            package("libpulse0"),
            built("sndiod"),
        ];
        let Err(refusal) = held(&catalogue(), &tree) else {
            panic!("PulseAudio's daemon went in");
        };
        assert_eq!(
            said(&refusal),
            [
                ("pulseaudio", "needed by pulseaudio-module-bluetooth"),
                ("sndiod", "asked for by its own name"),
            ]
        );
        let tree = [built("pulseaudio-module-bluetooth"), package("pulseaudio")];
        let refusal = held(&catalogue(), &tree).expect_err("refused");
        assert_eq!(
            said(&refusal),
            [("pulseaudio", "asked for by its own name")]
        );
        // PipeWire's Bluetooth plugin, which Debian's `pipewire-audio`
        // brings without naming it, is refused with what needs it and
        // decision 0406's reason.
        let tree = [
            package("pipewire"),
            package("pipewire-pulse"),
            package("pipewire-alsa"),
            package("pipewire-audio"),
            package("libspa-0.2-bluetooth"),
        ];
        let refusal = held(&catalogue(), &tree).expect_err("the plugin refused");
        assert_eq!(
            said(&refusal),
            [("libspa-0.2-bluetooth", "needed by pipewire-audio")]
        );
        assert!(
            refusal.refused[0].server.instead.contains("decision 0406"),
            "{:?}",
            refusal.refused[0].server
        );
    }

    /// Verifies: R18.7. Technique: decision-table. Oracle: specification.
    ///
    /// A package that needs PulseAudio's daemon or PipeWire's server, as
    /// Debian writes it, the daemon first: refused where nothing before
    /// it, nor its own step, holds PipeWire's, the refusal saying to write
    /// PipeWire's beside it and nothing to take out -- and built where an
    /// earlier step installs PipeWire's, or its own step names it beside
    /// it, as the refusal says.
    #[test]
    fn a_choice_between_pulseaudio_and_pipewire_s_server_takes_pipewire_s_where_it_is_asked_for() {
        let catalogue = catalogue();
        let verdict = |plan: &Plan| {
            let planned = fixtures::planned(plan, &catalogue);
            ahead(plan, (&catalogue, &planned))
        };
        let alone = verdict(&plan("packages", &["pavucontrol-qt"])).expect_err("refused");
        assert_eq!(
            said(&alone),
            [(
                "pulseaudio",
                "needed by pavucontrol-qt, installed by the packages step"
            )]
        );
        assert_eq!(alone.refused[0].choosing, ["pavucontrol-qt"]);
        assert!(alone.refused[0].chosen_only);
        assert!(
            alone.to_string().ends_with(
                "pulseaudio, PulseAudio's daemon (needed by pavucontrol-qt, installed by the \
                 packages step) -- pavucontrol-qt takes pipewire-pulse, PipeWire's, in its \
                 stead: write pipewire-pulse in `packages` beside it"
            ),
            "{}",
            atomos_error::said(&alone)
        );
        // Named by its own name beside the package that would take
        // PipeWire's: the step asks for the daemon itself, which goes.
        let named =
            verdict(&plan("packages", &["pavucontrol-qt", "pulseaudio"])).expect_err("refused");
        assert_eq!(named.refused[0].choosing, ["pavucontrol-qt"]);
        assert!(!named.refused[0].chosen_only);
        assert!(
            named.to_string().ends_with(
                "Take out of the configuration what asks for it: a package its \
                            `packages` names, or the block whose step installs it"
            ),
            "{}",
            atomos_error::said(&named)
        );
        let stack_first = steps(&[
            ("media", &["pipewire", "pipewire-pulse"]),
            ("packages", &["pavucontrol-qt"]),
        ]);
        assert_eq!(verdict(&stack_first), Ok(()));
        let named_beside = plan("packages", &["pipewire-pulse", "pavucontrol-qt"]);
        assert_eq!(verdict(&named_beside), Ok(()));
    }

    /// Verifies: R18.7. Technique: partition. Oracle: specification.
    ///
    /// What a step would install is refused before it runs, with the step
    /// and the packages that need it: JACK's control panel brings JACK's
    /// default server, and that the first of its choices, jackd2.
    #[test]
    fn what_a_step_would_install_is_refused_before_it_runs_with_what_asks() {
        let catalogue = catalogue();
        let plan = plan("packages", &["qjackctl"]);
        let planned = fixtures::planned(&plan, &catalogue);
        let Err(refusal) = ahead(&plan, (&catalogue, &planned)) else {
            panic!("JACK's server would have gone in");
        };
        assert_eq!(
            said(&refusal),
            [
                (
                    "jackd",
                    "needed by qjackctl, installed by the packages step"
                ),
                ("jackd2", "needed by jackd, installed by the packages step"),
            ]
        );
        let layers = plan_of_layers();
        let planned = fixtures::planned(&layers, &catalogue);
        assert_eq!(ahead(&layers, (&catalogue, &planned)), Ok(()));
    }

    /// The media module's step, PipeWire and every layer of it.
    fn plan_of_layers() -> Plan {
        plan(
            "media",
            &[
                "pipewire",
                "pipewire-pulse",
                "pipewire-alsa",
                "pipewire-jack",
                "pulseaudio-utils",
            ],
        )
    }

    /// Verifies: R18.7. Technique: partition. Oracle: specification.
    ///
    /// The refusal's words: one server, and two, each with what it is,
    /// what asks for it and what serves its programs instead.
    #[test]
    fn the_refusal_names_each_server_with_what_asks_and_what_serves_instead() {
        let catalogue = catalogue();
        let one = held(&catalogue, &[package("pulseaudio")]).expect_err("refused");
        assert_eq!(
            one.to_string(),
            "the image is to hold a sound server other than PipeWire, and may hold no sound \
             server but PipeWire, the one sound stack an image carries (Q-593, rulebook R18.7): \
             pulseaudio, PulseAudio's daemon (asked for by its own name) -- instead, \
             pipewire-pulse, PipeWire's PulseAudio server, serves the programs written for \
             PulseAudio, and every image with sound carries it. Take out of the configuration \
             what asks for it: a package its `packages` names, or the block whose step \
             installs it"
        );
        // Two that take PipeWire's layer in the daemon's stead, beside a
        // server nothing takes a layer for: the daemon's way is the layer,
        // the other's to be taken out.
        let chosen = held(
            &catalogue,
            &[
                package("pavucontrol-qt"),
                package("pulse-meter"),
                package("pulseaudio"),
                package("libpulse0"),
                package("sndiod"),
            ],
        )
        .expect_err("refused");
        assert_eq!(
            chosen.to_string(),
            "the image is to hold sound servers other than PipeWire, and may hold no sound \
             server but PipeWire, the one sound stack an image carries (Q-593, rulebook R18.7): \
             pulseaudio, PulseAudio's daemon (needed by pavucontrol-qt, pulse-meter) -- \
             pavucontrol-qt, pulse-meter take pipewire-pulse, PipeWire's, in its stead: write \
             pipewire-pulse in `packages` beside them; sndiod, sndio's server (asked for by its \
             own name) -- instead, PipeWire has no layer for sndio's protocol, and a program \
             that speaks only it is not served. Take out of the configuration what asks for the \
             other: a package its `packages` names, or the block whose step installs it"
        );
        let others = held(
            &catalogue,
            &[
                package("pavucontrol-qt"),
                package("pulseaudio"),
                package("sndiod"),
                package("nas"),
            ],
        )
        .expect_err("refused");
        assert!(
            others.to_string().ends_with(
                "Take out of the configuration what asks for the others: a package its \
                 `packages` names, or the block whose step installs them"
            ),
            "{}",
            atomos_error::said(&others)
        );
        // A PulseAudio module needs the daemon alone: no layer serves it.
        let module = held(
            &catalogue,
            &[
                package("pavucontrol-qt"),
                package("pulseaudio-module-bluetooth"),
                package("pulseaudio"),
            ],
        )
        .expect_err("refused");
        assert_eq!(module.refused[0].choosing, ["pavucontrol-qt"]);
        assert!(!module.refused[0].chosen_only);
        assert!(
            module.to_string().ends_with(
                "what asks for it: a package its `packages` names, \
                                          or the block whose step installs it"
            ),
            "{}",
            atomos_error::said(&module)
        );
        let two = held(&catalogue, &[package("nas"), package("jackd2")]).expect_err("refused");
        assert_eq!(
            two.to_string(),
            "the image is to hold sound servers other than PipeWire, and may hold no sound \
             server but PipeWire, the one sound stack an image carries (Q-593, rulebook R18.7): \
             jackd2, JACK's server (asked for by its own name) -- instead, pipewire-jack, \
             PipeWire's JACK interface, serves the programs written for JACK; nas, the Network \
             Audio System's server (asked for by its own name) -- instead, PipeWire has no \
             layer for the Network Audio System's protocol, and a program that speaks only it \
             is not served. Take out of the configuration what asks for them: a package its \
             `packages` names, or the block whose step installs them"
        );
    }
}
