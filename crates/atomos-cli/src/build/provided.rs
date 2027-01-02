// SPDX-License-Identifier: Apache-2.0

//! What a build of a machine reads that this computer provides, and is
//! refused without: the project's Secure Boot db key (Q-405, decision
//! 0063), the machine's two PCR policy keys (decision 0065), the programs of
//! atomos's own its image carries -- its init, those its modules run or pack
//! (M3.41), the commands its apps bring (decision 0409 point 7), the daemon
//! a test lays over it -- and the atomos Manual and the atomos Desktop a
//! machine with a desktop session carries (M12.16, M12.1) -- and, of
//! `atomos build`, the path `--output` names, whose directory the files go
//! in is there before anything is built (QA, 2026-12-13).
//!
//! One list ([`Provided::of`]): the build reads each of these by it, and
//! `atomos validate`'s step "Check build inputs on this machine" says by it
//! what a build here would lack. `atomos build` says every machine's
//! lacking inputs at once, each with what provides it, before it brings a
//! vault up to date, collects its cache or builds anything
//! ([`every_machine`]); a command that builds a machine at a time says it
//! of the machine before its build binds it ([`this_machine`]) -- as every
//! refusal a reading can tell apart is said (CONTRIBUTING.md §6), and never
//! one by one, a build at a time. `atomos validate` says them as what a
//! build on this computer still needs, never as a refusal of the
//! configuration, which is valid whichever computer holds its keys.
//!
//! Only what the person alone provides is listed: what a build makes itself
//! -- the keys the project derives, the machine's material, a certificate it
//! issues -- is the build's, and never lacking before it. An input is judged
//! by its presence where the build reads it; whether what is there is
//! usable -- a key of its owner's alone, a program for the machine's
//! processor -- its reader says where it reads it.

use std::path::{Path, PathBuf};

use atomos_error::{Context as _, Error};
use atomos_programs::Program;

use crate::material;
use crate::program::{Wanted, Where};
use crate::reading::{Place, Resolution};
use crate::shipped::Directory;

/// What a build of one machine reads that this computer provides.
pub(crate) struct Provided<'a> {
    /// The machine: its project, its name, where its keys are kept.
    pub(super) place: &'a Place,
    /// Where atomos's programs are.
    pub(super) programs: Directory<'a>,
    /// Where the machine's own keys are kept: the directory `--keys`
    /// names, or its own of its project's keys ([`Place::keys`]).
    pub(super) keys: PathBuf,
    /// The directory `--keys` named, where it named one.
    pub(super) named: Option<&'a Path>,
    /// The programs of atomos's own its modules run or pack, in the
    /// modules' order, and the commands its apps bring with the helpers
    /// they start ([`atomos_config::commands::laid`]), each once.
    pub(super) modules: Vec<&'static Program>,
    /// Whether the daemon a test lays over the image is read: for a build
    /// for a test.
    pub(super) daemon: bool,
    /// Whether it carries the atomos Manual: a machine with a desktop
    /// session, where every app's Help opens its page (M12.16).
    pub(super) manual: bool,
    /// Whether it carries the atomos Desktop: a machine whose screen shows
    /// it -- a desktop session (M12.1), or a kiosk in its compositor.
    pub(super) desktop: bool,
    /// What is said of the path `--output` names where its files cannot
    /// go there ([`crate::placing::Named::can_go`]): none where it names
    /// none, or one they can go to.
    pub(super) output: Option<String>,
}

/// One input a build lacks, and what is said of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lacking {
    /// What it is.
    pub(crate) input: Input,
    /// What is not there, where it was looked for, and what provides it.
    pub(crate) said: String,
}

/// The kinds of input a build reads from this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Input {
    /// The project's Secure Boot db key and its certificate.
    DbKey,
    /// The machine's two PCR policy keys.
    PcrPolicyKeys,
    /// Programs of atomos's own the image carries.
    Programs,
    /// The atomos Manual.
    Manual,
    /// The atomos Desktop.
    Desktop,
    /// The path `--output` names.
    Output,
}

impl Input {
    /// What the input is called where its lack is said: a row's name.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::DbKey => "Secure Boot db key",
            Self::PcrPolicyKeys => "PCR policy keys",
            Self::Programs => "Programs",
            Self::Manual => "atomos Manual",
            Self::Desktop => "atomos Desktop",
            Self::Output => "Output path",
        }
    }
}

impl<'a> Provided<'a> {
    /// What a build of `config`, the machine at `place`, reads that this
    /// computer provides, as `asked` says where -- its programs, its keys --
    /// and as `wanted` asks for it, by `registry`'s modules.
    pub(crate) fn of(
        place: &'a Place,
        config: &atomos_config::schema::Config,
        registry: &atomos_modulekit::registry::Registry,
        (asked, wanted): (&Where<'a>, Wanted),
    ) -> Self {
        let mut modules: Vec<&'static Program> = registry
            .runs(config)
            .iter()
            .map(|run| run.program)
            .collect();
        modules.extend(registry.images(config).iter().map(|image| image.program));
        modules.extend(atomos_config::commands::laid(config));
        // Each once, where two modules run one, in the modules' order.
        let mut listed = std::collections::BTreeSet::new();
        modules.retain(|program| listed.insert(program.name));
        Self {
            place,
            programs: asked.programs,
            keys: asked.keys.cloned().unwrap_or_else(|| place.keys()),
            named: asked.keys.map(PathBuf::as_path),
            modules,
            daemon: matches!(wanted, Wanted::ATest(_)),
            manual: config.desktop.is_some(),
            desktop: atomos_config::schema::desktop::carried(config).is_some(),
            output: asked.output.and_then(|output| {
                crate::placing::Named::new(Some(output.as_path()), config)
                    .can_go(config)
                    .err()
                    .map(|refused| atomos_error::said(refused.as_ref()))
            }),
        }
    }

    /// Every input it reads that is not there, in the order of [`Input`],
    /// each said with what provides it: nothing where everything is.
    ///
    /// # Errors
    ///
    /// Where this program cannot be found to look for its programs beside
    /// it, or another command holds the db key's lock past its wait.
    pub(crate) fn lacking(&self) -> Result<Vec<Lacking>, Error> {
        let mut lacking = Vec::new();
        let mut lacks = |input: Input, said: String| lacking.push(Lacking { input, said });
        if let Some(said) = material::secure_boot_lacking(&self.place.shared_keys(), || {
            crate::key::secure_boot_db_made_by(self.place)
        })? {
            lacks(Input::DbKey, said);
        }
        if let Some(said) = self.policy_lacking() {
            lacks(Input::PcrPolicyKeys, said);
        }
        let mut carried = vec![&atomos_programs::INIT];
        carried.extend(self.modules.iter().copied());
        if self.daemon {
            carried.push(&atomos_programs::TESTD);
        }
        let mut absent = Vec::new();
        for program in carried {
            match self.programs.holds(program.name) {
                Ok(true) => {}
                Ok(false) => absent.push(program),
                Err(unread) => lacks(Input::Programs, atomos_error::said(unread.as_ref())),
            }
        }
        if !absent.is_empty() {
            lacks(Input::Programs, self.programs.lacking(&absent)?);
        }
        for (carries, input, tree, called) in [
            (
                self.manual,
                Input::Manual,
                atomos_programs::MANUAL,
                "the atomos Manual",
            ),
            (
                self.desktop,
                Input::Desktop,
                atomos_programs::DESKTOP,
                "the atomos Desktop",
            ),
        ] {
            if !carries {
                continue;
            }
            match self.programs.holds(tree) {
                Ok(true) => {}
                Ok(false) => lacks(input, self.programs.lacking_tree(tree, called)?),
                Err(unread) => lacks(input, atomos_error::said(unread.as_ref())),
            }
        }
        if let Some(said) = &self.output {
            lacks(Input::Output, said.clone());
        }
        Ok(lacking)
    }

    /// What is said of the machine's PCR policy keys where either is not
    /// there, or where their directory keeps them from being looked for:
    /// none where both are there.
    fn policy_lacking(&self) -> Option<String> {
        let absent = match material::pcr_policy_keys_absent(&self.keys) {
            Ok(absent) if absent.is_empty() => return None,
            Ok(absent) => absent,
            Err(refused) => return Some(atomos_error::said(refused.as_ref())),
        };
        let one = absent.len() == 1;
        let files: Vec<String> = absent.iter().map(|file| format!("`{file}`")).collect();
        Some(format!(
            "{} {} not in {}: every image of the machine signs its PCR policy with {}, and an \
             installed machine opens what it sealed only under the key it sealed it to (decision \
             0065). {}",
            files.join(" and "),
            if one { "is" } else { "are" },
            self.keys.display(),
            if one { "it" } else { "them" },
            self.policy_provided(&absent)
        ))
    }

    /// What provides the machine's PCR policy keys `absent`: the keys
    /// `atomos init` made for the project's first machine, where the
    /// project lists it no longer and this is the machine they go to
    /// ([`Stranded`]); or the command that makes them for a machine never
    /// installed, an installed one's put back.
    fn policy_provided(&self, absent: &[&str]) -> String {
        let one = absent.len() == 1;
        let Place::Machine { project, name, .. } = self.place else {
            return format!(
                "Put the machine's {} back",
                if one { "key" } else { "keys" }
            );
        };
        if let Some(stranded) = self.stranded(project)
            && stranded.to == *name
        {
            return stranded.said();
        }
        format!(
            "For a machine never installed, `{}` makes {}; an installed machine's {} put back \
             from where {} kept",
            crate::key::pcr_policy_command(project.file(), name, self.named),
            if one { "it" } else { "them" },
            if one { "is" } else { "are" },
            if one { "it is" } else { "they are" }
        )
    }

    /// The PCR policy keys `atomos init` made for the first machine of
    /// `project`, named after the project, where the project lists no machine
    /// of that name any more: the person replaced it, and the first machine of
    /// the project, in its order, that holds neither of its keys is the one
    /// they go to. None where the machine's keys are kept where `--keys` says,
    /// which init never made.
    fn stranded(&self, project: &Resolution) -> Option<Stranded> {
        if self.named.is_some() {
            return None;
        }
        let read = project.project();
        let first = read.name.value.as_str();
        if read.machines.iter().any(|entry| entry.name.value == first) {
            return None;
        }
        let shared = self.place.shared_keys();
        let from = shared.join(first);
        let held: Vec<&'static str> = material::PCR_POLICY_KEYS
            .into_iter()
            .filter(|file| std::fs::symlink_metadata(from.join(file)).is_ok())
            .collect();
        if held.is_empty() {
            return None;
        }
        let to = read.machines.iter().find_map(|entry| {
            let name = entry.name.value.to_string();
            let keys = shared.join(&name);
            material::pcr_policy_keys_absent(&keys)
                .is_ok_and(|absent| absent.len() == material::PCR_POLICY_KEYS.len())
                .then_some((name, keys))
        })?;
        Some(Stranded {
            first: first.to_owned(),
            from,
            held,
            to: to.0,
            into: to.1,
        })
    }
}

/// The PCR policy keys `atomos init` made for a project's first machine,
/// which the project lists no longer, and the machine they go to.
struct Stranded {
    /// The machine init made them for: the project's name.
    first: String,
    /// Their directory.
    from: PathBuf,
    /// The keys there, in their order.
    held: Vec<&'static str>,
    /// The machine they go to.
    to: String,
    /// Its directory of keys.
    into: PathBuf,
}

impl Stranded {
    /// What is said of them, with the move that gives them to the machine
    /// they go to: the directory itself where that machine has none yet --
    /// whatever else a build of the machine init made kept there is then
    /// its own, as a machine renamed -- and the keys alone into the one it
    /// has.
    fn said(&self) -> String {
        let moved = if self.into.exists() {
            let keys: Vec<String> = self
                .held
                .iter()
                .map(|file| self.from.join(file).display().to_string())
                .collect();
            format!("mv {} {}/", keys.join(" "), self.into.display())
        } else {
            format!("mv {} {}", self.from.display(), self.into.display())
        };
        format!(
            "`atomos init` made the PCR policy keys of the project's first machine, {}, in {}, \
             and the project lists no machine of that name: `{moved}` gives them to {}",
            self.first,
            self.from.display(),
            self.to
        )
    }
}

/// What a machine is called where its lacking inputs are said: its name,
/// or the file of a configuration that is no project's machine.
fn called(place: &Place) -> String {
    place
        .name()
        .map_or_else(|| place.file().display().to_string(), str::to_owned)
}

/// What a refusal of [`every_machine`] begins with: before anything of the
/// build's begins.
const NOTHING_BEGUN: &str = "what the build needs is not all there, and nothing is built, brought \
                             up to date or collected until it is";

/// What a refusal of [`this_machine`] begins with: what its command did
/// before is its own to say.
const NOT_ALL_THERE: &str = "what the build needs is not all there";

/// Refused where any of `machines` -- each by what it is called, with what
/// it lacks -- lacks an input: `lead`, then every one at once, one line for
/// each thing said, with every machine it is said of.
///
/// # Errors
///
/// As said.
pub(crate) fn refused(machines: Vec<(String, Vec<Lacking>)>, lead: &str) -> Result<(), Error> {
    let mut said: Vec<(Lacking, Vec<String>)> = Vec::new();
    for (machine, lacking) in machines {
        for lacking in lacking {
            match said.iter_mut().find(|(listed, _)| *listed == lacking) {
                Some((_, of)) => of.push(machine.clone()),
                None => said.push((lacking, vec![machine.clone()])),
            }
        }
    }
    if said.is_empty() {
        return Ok(());
    }
    said.sort_by_key(|(lacking, _)| lacking.input);
    let lines: Vec<String> = said
        .iter()
        .map(|(lacking, of)| format!("  {}: {}", of.join(", "), lacking.said))
        .collect();
    Err(Error::message(format!("{lead}:\n{}", lines.join("\n"))))
}

/// Refused, before a build of any of them begins, where a machine of
/// `places` lacks an input this computer provides, as `asked` says where
/// and as `wanted` asks for it ([`refused`]): each machine as its project
/// assembles it, before anything binds it -- binding adds no program and
/// no tree of atomos's to a machine. A machine its project's files do not
/// assemble is for its own reading to say, and a file that is no project's
/// machine for its build, which reads it.
///
/// # Errors
///
/// As [`refused`] and [`Provided::lacking`]; and a module registry that
/// cannot be built.
pub(crate) fn every_machine(
    places: &[Place],
    (asked, wanted): (&Where<'_>, Wanted),
) -> Result<(), Error> {
    let registry = atomos_modules::registry().context("building the module registry")?;
    let mut machines = Vec::with_capacity(places.len());
    for place in places {
        let Some(mut config) = place.assembled() else {
            continue;
        };
        config.subsystem = wanted.subsystem();
        let provided = Provided::of(place, &config, &registry, (asked, wanted));
        machines.push((called(place), provided.lacking()?));
    }
    refused(machines, NOTHING_BEGUN)
}

/// [`refused`] for one machine, `provided` of the one at `place`: for a
/// command that builds a machine at a time -- `atomos test`, `atomos lock
/// update` -- and a file that is no project's machine, which
/// [`every_machine`] leaves to its build.
///
/// # Errors
///
/// As [`refused`] and [`Provided::lacking`].
pub(crate) fn this_machine(place: &Place, provided: &Provided<'_>) -> Result<(), Error> {
    refused(vec![(called(place), provided.lacking()?)], NOT_ALL_THERE)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{Input, Lacking, Provided, every_machine, refused, this_machine};
    use crate::program::{Wanted, Where};
    use crate::reading::Place;
    use crate::shipped::Directory;

    /// A machine of no desktop: a person's account and nothing else.
    const BARE: &str = "users:\n  - name: nick\n    service: false\n";

    /// A machine with a desktop session for ada.
    const DESK: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                        users: [ada]\n";

    /// The project `office` in `at` of `machines`, each by its name and
    /// what its file says, its choices written: every machine of it, as a
    /// command about all of them has them.
    fn project(at: &Path, machines: &[(&str, &str)]) -> Vec<Place> {
        let entries = machines
            .iter()
            .map(|(name, _)| format!("  - name: {name}\n    instances: one\n"))
            .collect::<Vec<_>>()
            .concat();
        std::fs::write(
            at.join("atomos.project.yaml"),
            format!(
                "name: office\nsites:\n  - name: here\n    timezone: UTC\nlocation:\n  lookup: \
                 beacondb\nmachines:\n{entries}"
            ),
        )
        .expect("a project");
        for (name, text) in machines {
            std::fs::write(at.join(format!("{name}.atomos.yaml")), text).expect("a machine");
        }
        atomos_config::recommended::write(at).expect("its choices written");
        crate::reading::resolution(&at.join("atomos.project.yaml"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
            .places()
    }

    /// Each of `files` laid in `directory`, a file of the builder's alone
    /// that stands for the key it is named for: what is looked for is
    /// there, and nothing of it is read.
    fn keys_laid(directory: &Path, files: &[&str]) {
        for file in files {
            crate::material::keep_file(directory, file, "a stand-in", 0o600).expect("laid");
        }
    }

    /// The project's db key pair and a machine's two PCR policy keys, as
    /// the files a build signs with are called.
    const DB: [&str; 2] = [
        crate::material::SECURE_BOOT_KEY,
        crate::material::SECURE_BOOT_CERTIFICATE,
    ];

    /// Every program of atomos's own a release lays, in `at`'s `programs`,
    /// each a link to `/bin/true`, beside the atomos Manual and Desktop,
    /// each a directory: every input a build reads of the directory.
    fn programs_laid(at: &Path) -> PathBuf {
        let directory = atomos_testkit::programs::laid(
            &at.join("programs"),
            atomos_programs::beside()
                .into_iter()
                .map(|program| (program.name, Path::new("/bin/true"))),
        );
        for tree in [atomos_programs::MANUAL, atomos_programs::DESKTOP] {
            std::fs::create_dir(directory.join(tree)).expect("a tree");
        }
        directory
    }

    /// What each of `places` lacks, as `asked` says where and `wanted`
    /// asks: the machine's name, and each input with what is said of it.
    fn lacking_of(places: &[Place], asked: &Where<'_>, wanted: Wanted) -> Vec<(String, Lacking)> {
        let registry = atomos_modules::registry().expect("the modules");
        places
            .iter()
            .flat_map(|place| {
                let config = place.assembled().expect("it assembles");
                let name = place.name().expect("a machine of the project").to_owned();
                Provided::of(place, &config, &registry, (asked, wanted))
                    .lacking()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
                    .into_iter()
                    .map(move |lacking| (name.clone(), lacking))
            })
            .collect()
    }

    /// The name `from` moved to `to`, the one way a name is moved (§5d rule
    /// 52).
    fn moved(from: &Path, to: &Path) {
        use atomos_syscall_process::replacement::{Existing, Name, moved};
        moved(Name::path(from), Name::path(to), Existing::Refused).expect("moved");
    }

    /// An input taken away: the paths that make it, what each machine is
    /// then said to lack, and words each thing said holds.
    struct Away<'a> {
        paths: Vec<PathBuf>,
        lacking: &'a [(&'a str, Input)],
        said: String,
    }

    /// Which input each machine lacks, by its name, in order.
    fn kinds(lacking: &[(String, Lacking)]) -> Vec<(&str, Input)> {
        lacking
            .iter()
            .map(|(machine, lacking)| (machine.as_str(), lacking.input))
            .collect()
    }

    /// Verifies: REQ-BUILD-801. Technique: partition -- every input there,
    /// then each taken away in turn and put back (the breakers): the db
    /// key's two halves, one and both; a PCR policy key; the init, of
    /// every machine; the Manual and the Desktop, of a machine with a
    /// desktop session alone; the daemon, of a build for a test alone.
    /// Oracle: what the build reads and is refused without -- the readers
    /// of `build` (`material::secure_boot`, `material::pcr_policy_keys`,
    /// `shipped::Directory`) -- each by the input it names and the machine.
    #[test]
    fn every_input_not_there_is_said_of_each_machine_that_reads_it_and_nothing_else() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let (places, keys, programs) = everything_laid(at.path());
        let asked = Where {
            programs: Directory::named(&programs),
            ..Where::default()
        };
        let lacking = |wanted| lacking_of(&places, &asked, wanted);
        assert_eq!(lacking(Wanted::WhatShips), []);

        // Each taken away, and what is said of it; then put back, and
        // nothing is.
        let away = |path: &Path| {
            let mut kept = path.as_os_str().to_owned();
            kept.push(".away");
            let kept = PathBuf::from(kept);
            moved(path, &kept);
            kept
        };
        let both = [("gw", Input::DbKey), ("desk", Input::DbKey)];
        let programs_of_both = [("gw", Input::Programs), ("desk", Input::Programs)];
        let cases = [
            Away {
                paths: vec![keys.join(DB[0])],
                lacking: &both,
                said: "is there and".to_owned(),
            },
            Away {
                paths: vec![keys.join(DB[1])],
                lacking: &both,
                said: "is there and".to_owned(),
            },
            Away {
                paths: vec![keys.join(DB[0]), keys.join(DB[1])],
                lacking: &both,
                said: format!(
                    "`atomos key create secure-boot-db -p {}` makes it",
                    at.path().display()
                ),
            },
            Away {
                paths: vec![keys.join("gw").join(crate::material::PCR_POLICY_READY_KEY)],
                lacking: &[("gw", Input::PcrPolicyKeys)],
                said: format!(
                    "`pcr-policy-ready.key` is not in {}: every image of the machine signs its \
                     PCR policy with it",
                    keys.join("gw").display()
                ),
            },
            Away {
                paths: vec![programs.join(atomos_programs::INIT.name)],
                lacking: &programs_of_both,
                said: format!("atomos-init is not in {}, ", programs.display()),
            },
            Away {
                paths: vec![programs.join(atomos_programs::MANUAL)],
                lacking: &[("desk", Input::Manual)],
                said: format!("the atomos Manual is not in {}, ", programs.display()),
            },
            Away {
                paths: vec![programs.join(atomos_programs::DESKTOP)],
                lacking: &[("desk", Input::Desktop)],
                said: format!("the atomos Desktop is not in {}, ", programs.display()),
            },
        ];
        for case in cases {
            let kept: Vec<PathBuf> = case.paths.iter().map(|path| away(path)).collect();
            let found = lacking(Wanted::WhatShips);
            assert_eq!(kinds(&found), case.lacking, "{:?}", case.paths);
            assert!(
                found
                    .iter()
                    .all(|(_, lacking)| lacking.said.contains(&case.said)),
                "{}: {found:?}",
                case.said
            );
            for (kept, path) in kept.iter().zip(&case.paths) {
                moved(kept, path);
            }
            assert_eq!(lacking(Wanted::WhatShips), [], "{:?} put back", case.paths);
        }
        // A machine for a test reads the daemon the test lays, which a
        // machine that ships never does.
        let daemon = programs.join(atomos_programs::TESTD.name);
        let kept = away(&daemon);
        assert_eq!(lacking(Wanted::WhatShips), []);
        let found = lacking(Wanted::ATest(None));
        assert_eq!(
            kinds(&found),
            [("gw", Input::Programs), ("desk", Input::Programs)]
        );
        assert!(
            found[0]
                .1
                .said
                .starts_with(&format!("atomos-testd is not in {}, ", programs.display())),
            "{found:?}"
        );
        moved(&kept, &daemon);
    }

    /// The project `office` in `at` of gw and desk, a machine with a
    /// desktop session, and every input their builds read there: the
    /// machines, their keys' directory and the directory of programs.
    fn everything_laid(at: &Path) -> (Vec<Place>, PathBuf, PathBuf) {
        let places = project(at, &[("gw", BARE), ("desk", DESK)]);
        let keys = at.join("atomos.project.keys");
        keys_laid(&keys, &DB);
        for machine in ["gw", "desk"] {
            keys_laid(&keys.join(machine), &crate::material::PCR_POLICY_KEYS);
        }
        (places, keys, programs_laid(at))
    }

    /// Verifies: REQ-BUILD-801. Technique: partition -- a key that is a
    /// link, and a directory of programs that is a file. Oracle: each
    /// said as its reader refuses it (`material::unlinked`,
    /// `shipped::Directory::program`), of the input it is.
    #[test]
    fn what_keeps_an_input_from_being_looked_for_is_said_as_its_reader_says_it() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let (places, keys, programs) = everything_laid(at.path());
        let asked = Where {
            programs: Directory::named(&programs),
            ..Where::default()
        };
        let key = keys.join("gw").join(crate::material::PCR_POLICY_KEY);
        let kept = key.with_extension("away");
        moved(&key, &kept);
        std::os::unix::fs::symlink(&kept, &key).expect("a link");
        let found = lacking_of(&places, &asked, Wanted::WhatShips);
        assert_eq!(kinds(&found), [("gw", Input::PcrPolicyKeys)]);
        assert!(
            found[0]
                .1
                .said
                .starts_with(&format!("{} is a link: ", key.display())),
            "{found:?}"
        );
        std::fs::remove_file(&key).expect("the link gone");
        moved(&kept, &key);
        assert_eq!(lacking_of(&places, &asked, Wanted::WhatShips), []);
        // A directory of programs that is a file cannot be looked in: each
        // program and tree its machine carries is said as not read.
        let file = at.path().join("a-file");
        std::fs::write(&file, "").expect("a file");
        let asked = Where {
            programs: Directory::named(&file),
            ..Where::default()
        };
        let found = lacking_of(&places, &asked, Wanted::WhatShips);
        assert!(
            found.iter().all(|(_, lacking)| lacking
                .said
                .starts_with(&format!("cannot read {}/", file.display()))),
            "{found:?}"
        );
        assert_eq!(
            kinds(&found)
                .into_iter()
                .filter(|(machine, input)| *machine == "desk" && *input != Input::Programs)
                .collect::<Vec<_>>(),
            [("desk", Input::Manual), ("desk", Input::Desktop)]
        );
    }

    /// Verifies: REQ-BUILD-801. Technique: partition -- a file that is no
    /// project's machine, of a command that builds one machine at a time:
    /// its keys not there, then there; an output path whose directory is
    /// not there, then one that is. Oracle: the refusal of the machine by
    /// its file, the PCR policy keys to be put back where no project makes
    /// them, and what `placing::Named::can_go` says of the path.
    #[test]
    fn a_file_of_no_project_s_is_refused_by_its_file_with_its_output_path() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let file = at.path().join("gw.atomos.yaml");
        let place = Place::File(file.clone());
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", BARE).expect("parses");
        let registry = atomos_modules::registry().expect("the modules");
        let programs = programs_laid(at.path());
        let output = at.path().join("not-there").join("gw");
        let asked = Where {
            programs: Directory::named(&programs),
            output: Some(&output),
            ..Where::default()
        };
        let provided = Provided::of(&place, &config, &registry, (&asked, Wanted::WhatShips));
        let found: Vec<Input> = provided
            .lacking()
            .expect("looked for")
            .iter()
            .map(|lacking| lacking.input)
            .collect();
        assert_eq!(found, [Input::DbKey, Input::PcrPolicyKeys, Input::Output]);
        let said = this_machine(&place, &provided).expect_err("refused");
        let said = atomos_error::said(said.as_ref());
        assert!(
            said.starts_with(&format!(
                "what the build needs is not all there:\n  {}: ",
                file.display()
            )),
            "{said}"
        );
        assert!(said.contains("Put the machine's keys back\n"), "{said}");
        let directory = output.parent().expect("in a directory");
        assert!(
            said.contains(&format!(
                "\n  {}: the directory {} the files of `--output {}` go in is not there (",
                file.display(),
                directory.display(),
                output.display()
            )) && said.ends_with("make it first"),
            "{said}"
        );
        // Everything there, nothing lacks.
        let keys = place.keys();
        keys_laid(&keys, &DB);
        keys_laid(&keys, &crate::material::PCR_POLICY_KEYS);
        std::fs::create_dir(at.path().join("not-there")).expect("the output's directory");
        let provided = Provided::of(&place, &config, &registry, (&asked, Wanted::WhatShips));
        assert!(this_machine(&place, &provided).is_ok());
    }

    /// Verifies: REQ-BUILD-803. Technique: partition -- the PCR policy keys
    /// `atomos init` made for the project's first machine, which the
    /// person replaced: the machine they go to with no directory of keys
    /// yet, with one, another machine that lacks them, a project that
    /// lists init's machine still, and keys kept where `--keys` says.
    /// Oracle: what `atomos init` lays (`init::policy_keys`, in the
    /// project's directory of keys under the project's name), and the move
    /// a person makes.
    #[test]
    fn the_keys_init_made_for_a_machine_the_project_lists_no_longer_are_given_to_the_first_without()
    {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let places = project(at.path(), &[("gw", BARE), ("desk", DESK)]);
        let keys = at.path().join("atomos.project.keys");
        keys_laid(&keys, &DB);
        let first = keys.join("office");
        keys_laid(&first, &crate::material::PCR_POLICY_KEYS);
        let programs = programs_laid(at.path());
        let asked = Where {
            programs: Directory::named(&programs),
            ..Where::default()
        };
        let found = lacking_of(&places, &asked, Wanted::WhatShips);
        assert_eq!(
            kinds(&found),
            [("gw", Input::PcrPolicyKeys), ("desk", Input::PcrPolicyKeys)]
        );
        let gw = keys.join("gw");
        assert!(
            found[0].1.said.ends_with(&format!(
                "`atomos init` made the PCR policy keys of the project's first machine, office, \
                 in {}, and the project lists no machine of that name: `mv {} {}` gives them to \
                 gw",
                first.display(),
                first.display(),
                gw.display()
            )),
            "{found:?}"
        );
        assert!(
            found[1].1.said.ends_with(&format!(
                "For a machine never installed, `atomos key create pcr-policy --machine desk -p \
                 {}` makes them; an installed machine's are put back from where they are kept",
                at.path().display()
            )),
            "{found:?}"
        );
        // The machine they go to has a directory of keys already: the keys
        // alone go into it.
        keys_laid(&gw, &["ssh_host_ed25519_key"]);
        let found = lacking_of(&places, &asked, Wanted::WhatShips);
        assert!(
            found[0].1.said.contains(&format!(
                "`mv {0}/pcr-policy.key {0}/pcr-policy-ready.key {1}/` gives them to gw",
                first.display(),
                gw.display()
            )),
            "{found:?}"
        );
        // Moved as said, nothing lacks but the other machine's.
        for file in crate::material::PCR_POLICY_KEYS {
            moved(&first.join(file), &gw.join(file));
        }
        assert_eq!(
            kinds(&lacking_of(&places, &asked, Wanted::WhatShips)),
            [("desk", Input::PcrPolicyKeys)]
        );
        // Keys kept where `--keys` says are none init made: the command
        // names the directory, and no move is said.
        for file in crate::material::PCR_POLICY_KEYS {
            moved(&gw.join(file), &first.join(file));
        }
        let elsewhere = at.path().join("elsewhere");
        let told = Where {
            keys: Some(&elsewhere),
            ..asked
        };
        let found = lacking_of(&places[..1], &told, Wanted::WhatShips);
        assert!(
            found[0].1.said.ends_with(&format!(
                "`atomos key create pcr-policy --machine gw --keys {} -p {}` makes them; an \
                 installed machine's are put back from where they are kept",
                elsewhere.display(),
                at.path().display()
            )),
            "{found:?}"
        );
        // A project that still lists a machine named as init's: its keys
        // are that machine's.
        let places = project(at.path(), &[("office", BARE), ("gw", BARE), ("desk", DESK)]);
        let found = lacking_of(&places, &asked, Wanted::WhatShips);
        assert_eq!(
            kinds(&found),
            [("gw", Input::PcrPolicyKeys), ("desk", Input::PcrPolicyKeys)]
        );
        assert!(
            found
                .iter()
                .all(|(_, lacking)| !lacking.said.contains("`mv ")),
            "{found:?}"
        );
    }

    /// Verifies: REQ-BUILD-801. Technique: partition -- nothing lacking, one
    /// input of one machine, one input every machine lacks alike, inputs
    /// of several kinds. Oracle: the refusal's words, one line for each
    /// thing said with every machine it is said of, in the order of the
    /// inputs.
    #[test]
    fn a_refusal_says_each_thing_once_with_every_machine_it_is_said_of() {
        assert!(refused(Vec::new(), "lead").is_ok());
        assert!(refused(vec![("gw".to_owned(), Vec::new())], "lead").is_ok());
        let lacking = |input, said: &str| Lacking {
            input,
            said: said.to_owned(),
        };
        let said = refused(
            vec![
                (
                    "gw".to_owned(),
                    vec![
                        lacking(Input::DbKey, "no db key"),
                        lacking(Input::Programs, "no init"),
                    ],
                ),
                (
                    "desk".to_owned(),
                    vec![
                        lacking(Input::DbKey, "no db key"),
                        lacking(Input::PcrPolicyKeys, "no keys of desk"),
                        lacking(Input::Manual, "no manual"),
                    ],
                ),
            ],
            "lead",
        )
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(said.as_ref()),
            "lead:\n  gw, desk: no db key\n  desk: no keys of desk\n  gw: no init\n  desk: no \
             manual"
        );
    }

    /// Verifies: REQ-BUILD-801. Technique: partition -- every machine of a
    /// project lacking an input, a file that is no project's machine, and
    /// a project whose machines do not assemble. Oracle: a build's own
    /// reading, which says a file that does not read, and the inputs'
    /// refusal naming each machine.
    #[test]
    fn every_machine_that_assembles_is_judged_and_one_that_does_not_is_left_to_its_reading() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let places = project(at.path(), &[("gw", BARE), ("desk", DESK)]);
        let nowhere = Path::new("/nonexistent");
        let asked = Where {
            programs: Directory::named(nowhere),
            ..Where::default()
        };
        let said = every_machine(&places, (&asked, Wanted::WhatShips)).expect_err("refused");
        let said = atomos_error::said(said.as_ref());
        assert!(
            said.starts_with(
                "what the build needs is not all there, and nothing is built, brought up to \
                 date or collected until it is:\n"
            ),
            "{said}"
        );
        for machine in ["gw", "desk"] {
            assert!(
                said.contains(&format!(
                    "\n  {machine}: `pcr-policy.key` and `pcr-policy-ready.key` are not in "
                )),
                "{said}"
            );
        }
        assert!(
            said.contains("\n  gw, desk: no Secure Boot db key in "),
            "{said}"
        );
        assert!(
            said.contains("\n  desk: the atomos Manual is not in "),
            "{said}"
        );
        // A file of no project's is its build's to read and judge.
        let alone = [Place::File(at.path().join("gw.atomos.yaml"))];
        assert!(every_machine(&alone, (&asked, Wanted::WhatShips)).is_ok());
        // A project whose machine's file does not read: its reading says
        // it, nothing before it.
        std::fs::write(at.path().join("desk.atomos.yaml"), "users: [\n").expect("broken");
        let places = crate::reading::resolution(&at.path().join("atomos.project.yaml"))
            .expect("the project reads")
            .places();
        assert!(every_machine(&places, (&asked, Wanted::WhatShips)).is_ok());
    }

    /// Verifies: REQ-BUILD-801. Technique: exhaustive over the inputs.
    /// Oracle: the names a summary's rows give them, each its own.
    #[test]
    fn each_input_has_a_name_of_its_own() {
        let inputs = [
            Input::DbKey,
            Input::PcrPolicyKeys,
            Input::Programs,
            Input::Manual,
            Input::Desktop,
            Input::Output,
        ];
        let words: std::collections::BTreeSet<&str> =
            inputs.iter().map(|input| input.word()).collect();
        assert_eq!(words.len(), inputs.len());
        assert_eq!(
            inputs.map(Input::word),
            [
                "Secure Boot db key",
                "PCR policy keys",
                "Programs",
                "atomos Manual",
                "atomos Desktop",
                "Output path"
            ]
        );
    }
}
