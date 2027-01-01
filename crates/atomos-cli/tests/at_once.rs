// SPDX-License-Identifier: Apache-2.0

//! Two commands at once on one project (assurance-r1's exploration "two
//! administrators at once"): two terminals, or a person beside a timer,
//! never lose a write. Every command of the command tree says what it
//! writes ([`WRITES`]); every pair of the commands a test can run whose
//! states meet is run on a fresh copy of the project of its [`Scene`],
//! round after round, and each round is judged against the serial orders
//! of the two: each made or refused as one order makes or refuses it, and
//! the project left as that order leaves it; or one refused -- saying
//! nothing was written -- and the other as it is alone. Never both said
//! done with one of them lost, never a key's public half beside another's
//! private one, and nothing of a write left beside a file.
//!
//! A round's seed draws which of the two starts first, and at which line of
//! what the first says on standard error -- each a step of its route that
//! ended -- the second starts: at once, or once the first has come that
//! far, an event the test hears, never a pause (CONTRIBUTING §5d rule 44).
//! A failing round names its seed, and `ATOMOS_SIMULATION_SEED` runs it
//! alone again ([`atomos_testkit::simulation::simulate`]).

#[expect(
    dead_code,
    reason = "a frame's text read whole: no summary of this target's is asked for a path"
)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::mpsc::{self, RecvTimeoutError};

use atomos_testkit::run::ceiling;
use atomos_testkit::simulation::{Draws, Seed};
use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::{PrivateKey, PublicKey};

use Shared::{
    AdministratorKey, Brake, Cache, Images, Keys, LockList, MachineFile, ProjectFile, Register,
    Repository, SshClient, Store, Vault,
};
use common::{PHRASE, Workspace, run};

/// What a command writes, of what more than one command writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Shared {
    /// The project's vault.
    Vault,
    /// The project's file.
    ProjectFile,
    /// A machine's file.
    MachineFile,
    /// The keys directory beside the project: public halves, machines'
    /// keys and vaults, a restore order, and the copies of the vault last
    /// written that every write of the vault keeps.
    Keys,
    /// The project's lock list.
    LockList,
    /// The project's register.
    Register,
    /// A machine's store of published updates.
    Store,
    /// A machine's brake record.
    Brake,
    /// The person's SSH client: `known_hosts`, its settings.
    SshClient,
    /// The person's administrator key.
    AdministratorKey,
    /// The project's Git repository: its `.gitignore`.
    Repository,
    /// The person's build cache.
    Cache,
    /// An image, a medium or a machine's disks.
    Images,
}

/// Every command of the command tree for people, and what it writes: none
/// for one that reads alone.
const WRITES: &[(&str, &[Shared])] = &[
    ("atomos", &[]),
    ("atomos admin", &[]),
    ("atomos admin add", &[ProjectFile, Vault, Keys, Register]),
    ("atomos admin confirm", &[ProjectFile, Register, Brake]),
    (
        "atomos admin init",
        &[ProjectFile, Vault, Keys, AdministratorKey],
    ),
    ("atomos admin list", &[]),
    ("atomos admin remove", &[ProjectFile, Vault, Keys, Register]),
    ("atomos admin set", &[ProjectFile, Vault, Keys, Register]),
    ("atomos approve", &[Store, Brake]),
    ("atomos brake", &[]),
    ("atomos brake show", &[]),
    ("atomos build", &[Vault, Keys, LockList, Cache, Images]),
    ("atomos cache", &[]),
    ("atomos cache clean", &[Cache]),
    ("atomos cache keep", &[Cache]),
    ("atomos cache prune", &[Cache]),
    ("atomos cache show", &[]),
    ("atomos completion", &[]),
    ("atomos coverage", &[]),
    ("atomos coverage show", &[]),
    ("atomos device", &[]),
    ("atomos device admit", &[Register, Vault, Keys]),
    ("atomos device lift", &[Register, Vault, Keys]),
    ("atomos device lock", &[Register, Vault, Keys]),
    ("atomos device revoke", &[Register, Vault, Keys]),
    ("atomos device unlock", &[Register, Vault, Keys]),
    ("atomos device wipe", &[Register, Vault, Keys]),
    ("atomos diff", &[]),
    ("atomos dns", &[]),
    ("atomos dns why", &[]),
    ("atomos doc", &[]),
    ("atomos doc show", &[]),
    ("atomos doctor", &[]),
    (
        "atomos init",
        &[
            ProjectFile,
            MachineFile,
            Vault,
            Keys,
            AdministratorKey,
            Repository,
        ],
    ),
    ("atomos install", &[Vault, Keys, LockList, Cache, Images]),
    ("atomos installer", &[]),
    ("atomos installer write", &[Images]),
    ("atomos journal", &[]),
    ("atomos journal verify", &[]),
    ("atomos key", &[]),
    ("atomos key create", &[ProjectFile, Vault, Keys, Register]),
    ("atomos key retire", &[Keys, AdministratorKey]),
    (
        "atomos key rotate",
        &[ProjectFile, Vault, Keys, Register, AdministratorKey],
    ),
    ("atomos ledger", &[]),
    ("atomos ledger list", &[]),
    ("atomos lock", &[]),
    ("atomos lock update", &[LockList, Vault, Keys, Cache]),
    ("atomos module", &[]),
    ("atomos module list", &[]),
    ("atomos module show", &[]),
    ("atomos protection", &[]),
    ("atomos protection show", &[]),
    ("atomos publish", &[Store, Brake]),
    ("atomos restore", &[Keys]),
    ("atomos scan", &[]),
    ("atomos ssh", &[]),
    ("atomos ssh add", &[]),
    ("atomos ssh admit", &[ProjectFile]),
    ("atomos ssh revoke", &[ProjectFile]),
    ("atomos ssh trust", &[SshClient]),
    ("atomos test", &[Vault, Keys, LockList, Cache, Images]),
    ("atomos validate", &[]),
    ("atomos vault", &[]),
    ("atomos vault accept", &[Keys]),
    ("atomos vault delete", &[Vault, Keys]),
    ("atomos vault init", &[Vault, Keys]),
    ("atomos vault list", &[]),
    ("atomos vault rename", &[Vault, Keys]),
    ("atomos vault restore", &[Vault, Keys]),
    ("atomos vault set", &[Vault, Keys]),
    ("atomos vault show", &[]),
    ("atomos vault verify", &[]),
    ("atomos vpn", &[]),
    ("atomos vpn add", &[ProjectFile, Vault, Keys]),
    ("atomos vpn remove", &[ProjectFile, Vault, Keys]),
];

/// The project of three machines SSH answers on, `gw` its network's
/// provider, and its plane on `nas`, off the perimeter: it has two
/// administrators, whom only a project with a plane admits
/// (D-20261229-2152-16).
const PROJECT: &str = "name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
machines:
  - name: gw
    instances: one
  - name: nas
    instances: one
  - name: fw
    instances: one
plane: nas
";

/// A machine of [`PROJECT`]'s, its network's provider where `provides`:
/// SSH answering on it, its vault unlocked by a passphrase.
fn machine(provides: bool) -> String {
    format!(
        "networks:\n  - network: lan\n{}users:\n  - name: nick\n    service: false\nssh:\n  \
         reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {} \
         nick@laptop\nvault:\n  unlock: passphrase\n",
        if provides { "    role: provider\n" } else { "" },
        FW_KEY
    )
}

/// The host keys of `gw`, `nas` and `fw`.
const GW_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp";
const NAS_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILE4dtw96ltaO7nn+jhuuqRrzOYjYN6Ubyt7acsDA+l0";
const FW_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF2UfL2IffZcbVWK7xZA38MLGBPs+MlG9L7kB8Hsu/So";

/// The directory a scene's project is in, within its workspace: its name
/// the project's, as `atomos init` names a project and its machine by its
/// directory.
const OFFICE: &str = "office";

/// The people of the rounds, and the name of each one's administrator key
/// in the project's `.administrator`: ada's where every test's is
/// ([`common::administrator_key`]).
const PEOPLE: [(&str, &str); 3] = [("ada", "id_atomos"), ("bert", "bert"), ("carl", "carl")];

/// Where `person`'s administrator key is, in the project at `at`.
fn key_file_of(at: &Path, person: &str) -> PathBuf {
    let (_, file) = PEOPLE
        .iter()
        .find(|(name, _)| *name == person)
        .expect("one of the people");
    at.join(".administrator").join(file)
}

/// The public half of a key of bert's, whom the scenes with a vault list
/// beside ada, and of carl's, whom a round admits: each with its
/// fingerprint.
fn public_named(person: &str) -> &'static (PublicKey, String) {
    static BERT: OnceLock<(PublicKey, String)> = OnceLock::new();
    static CARL: OnceLock<(PublicKey, String)> = OnceLock::new();
    let made = || {
        let public = PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("its public half");
        let fingerprint = public.fingerprint();
        (public, fingerprint)
    };
    match person {
        "bert" => BERT.get_or_init(made),
        _ => CARL.get_or_init(made),
    }
}

/// The SSH host authority's public half, beside the project, and the one
/// its rotation's transition trusts beside it.
const AUTHORITY: &str = "atomos.project.keys/ssh-host-authority.pub";
const PREVIOUS: &str = "atomos.project.keys/ssh-host-authority.previous.pub";

/// The file `name` of the project at `at`, its line as written: none
/// where it is not there.
fn file_line(at: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(at.join(name))
        .ok()
        .map(|text| text.trim_end().to_owned())
}

/// The fingerprint of the host key `key`.
fn host_fingerprint(key: &str) -> String {
    atomos_vault::ssh::host_key(key)
        .expect("a key")
        .fingerprint()
}

/// What a round starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scene {
    /// [`PROJECT`], ada its first administrator and bert an owner beside
    /// her; its SSH host authority rotated twice, so that a transition is
    /// begun; `gamma` and `delta` in its vault, and `fw`'s host key
    /// admitted.
    Kept,
    /// [`PROJECT`], ada and bert, and no vault.
    Vaultless,
    /// An empty directory: a project to begin.
    Empty,
}

/// The project a scene's rounds copy, and what is known of it.
struct Template {
    /// Its workspace, the project in [`OFFICE`].
    at: Workspace,
    /// The keys it holds, opened, and every key a round names.
    people: People,
    /// Its SSH host authority's public half.
    authority: Option<String>,
    /// What it holds.
    held: Holdings,
    /// What `atomos init` makes of it as ada's: only in [`Scene::Empty`].
    begun: Option<Holdings>,
}

impl Template {
    /// Its project.
    fn office(&self) -> PathBuf {
        self.at.join(OFFICE)
    }

    /// What it holds once `recipes` ran on it one after another: whether
    /// each was made -- what it needs there -- and what is held then.
    fn serially(&self, recipes: &[&Recipe]) -> (Vec<bool>, Holdings) {
        let mut held = self.held.clone();
        let made = recipes
            .iter()
            .map(|recipe| (recipe.made)(self, &mut held))
            .collect();
        (made, held)
    }
}

/// The keys a round knows: those opened, which open a vault, and the name
/// of each one by its fingerprint.
#[derive(Default)]
struct People {
    /// Those opened.
    opened: Vec<PrivateKey>,
    /// The name of each, by its fingerprint.
    named: BTreeMap<String, &'static str>,
}

impl People {
    /// Each of [`PEOPLE`]'s keys in the project at `at`, opened, and bert's
    /// and carl's public halves.
    fn in_project(at: &Path) -> Self {
        let mut people = People::default();
        for person in ["bert", "carl"] {
            people
                .named
                .insert(public_named(person).1.clone(), person_named(person));
        }
        for (person, _) in PEOPLE {
            let file = key_file_of(at, person);
            if file.exists() {
                let key = common::opened(&file);
                let public = key.public().expect("its public half");
                people.named.insert(public.fingerprint(), person);
                people.opened.push(key);
            }
        }
        people
    }
}

/// `person`, of [`PEOPLE`], for as long as the test runs.
fn person_named(person: &str) -> &'static str {
    PEOPLE
        .iter()
        .map(|(name, _)| *name)
        .find(|name| *name == person)
        .expect("one of the people")
}

/// The template of `scene`.
fn template(scene: Scene) -> &'static Template {
    static KEPT: OnceLock<Template> = OnceLock::new();
    static VAULTLESS: OnceLock<Template> = OnceLock::new();
    static EMPTY: OnceLock<Template> = OnceLock::new();
    match scene {
        Scene::Kept => KEPT.get_or_init(kept_scene),
        Scene::Vaultless => VAULTLESS.get_or_init(vaultless_scene),
        Scene::Empty => EMPTY.get_or_init(empty_scene),
    }
}

/// [`PROJECT`] and its machines written in `at`, ada its first
/// administrator, every choice written that a project with one makes, and
/// bert an owner beside her.
fn office_founded(at: &Path) {
    std::fs::create_dir(at).expect("the project's directory");
    std::fs::write(at.join("atomos.project.yaml"), PROJECT).expect("a project");
    for (name, provides) in [("gw", true), ("nas", false), ("fw", false)] {
        std::fs::write(at.join(format!("{name}.atomos.yaml")), machine(provides))
            .expect("a machine");
        common::fixtures::settings_binding_slots(at, name, &["lan"]);
    }
    let (ok, said) = run(
        at,
        &[
            "admin",
            "init",
            "gw.atomos.yaml",
            "ada",
            "--mail=ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(at).expect("its choices written");
    let (bert, fingerprint) = public_named("bert");
    let (ok, said) = run(
        at,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--mail=bert@example.org",
            "--key",
            &bert.to_string(),
            "--fingerprint",
            fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
}

/// The template of [`Scene::Kept`].
fn kept_scene() -> Template {
    let at = Workspace::new("at-once-kept");
    let office = at.join(OFFICE);
    office_founded(&office);
    let made: [(&[&str], &[&str]); 5] = [
        (&["key", "rotate", "ssh-host-authority"], &[PHRASE]),
        (&["key", "rotate", "ssh-host-authority"], &[PHRASE]),
        (
            &["vault", "set", "gw.atomos.yaml", "gamma"],
            &[PHRASE, "gamma's secret"],
        ),
        (
            &["vault", "set", "gw.atomos.yaml", "delta"],
            &[PHRASE, "delta's secret"],
        ),
        (
            &[
                "ssh",
                "admit",
                "fw",
                "--key",
                FW_KEY,
                "--fingerprint",
                &host_fingerprint(FW_KEY),
            ],
            &[],
        ),
    ];
    for (arguments, typed) in made {
        let (ok, said) = run(&office, arguments, typed);
        assert!(ok, "{arguments:?}: {said}");
    }
    assert!(file_line(&office, PREVIOUS).is_some(), "a transition begun");
    Template::of(at, None)
}

/// The template of [`Scene::Vaultless`].
fn vaultless_scene() -> Template {
    let at = Workspace::new("at-once-vaultless");
    let office = at.join(OFFICE);
    office_founded(&office);
    std::fs::remove_file(office.join("atomos.project.vault")).expect("its vault taken away");
    // Taken away to start anew, which the project keeps (decision 0013):
    // without it, a vault made here would be refused as one put back.
    let (ok, said) = run(
        &office,
        &["vault", "accept", "-p", "atomos.project.yaml"],
        &[],
    );
    assert!(ok, "{said}");
    Template::of(at, None)
}

/// The words of `atomos init` as `person`, of [`PEOPLE`].
fn init_by(person: &str) -> Vec<String> {
    [
        "--yes",
        "init",
        "--people=4",
        "--administrator",
        person,
        "--mail",
        &format!("{person}@example.org"),
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The template of [`Scene::Empty`], and what `atomos init` makes of it as
/// ada's, alone, in a directory of the same name.
fn empty_scene() -> Template {
    let at = Workspace::new("at-once-empty");
    std::fs::create_dir(at.join(OFFICE)).expect("the project's directory");
    let begun = Workspace::new("at-once-begun");
    let office = begun.join(OFFICE);
    std::fs::create_dir(&office).expect("the project's directory");
    let (ok, said) = common::run_as(
        &office,
        &key_file_of(&office, "ada"),
        &init_by("ada"),
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let held = Holdings::of(&office, &People::in_project(&office), None);
    Template::of(at, Some(held))
}

impl Template {
    /// The template in `at`, what `atomos init` makes of it `begun`.
    fn of(at: Workspace, begun: Option<Holdings>) -> Self {
        let office = at.join(OFFICE);
        let people = People::in_project(&office);
        let authority = file_line(&office, AUTHORITY);
        let held = Holdings::of(&office, &people, authority.as_deref());
        Template {
            at,
            people,
            authority,
            held,
            begun,
        }
    }
}

/// A vault, read as data.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultRead {
    /// Each entry but the SSH host authority's, by name, its value in the
    /// clear -- every value a round writes is text, a line typed.
    entries: BTreeMap<String, String>,
    /// Whom it is encrypted to, by name: `recovery` for a key no person of
    /// the rounds holds, the project's recovery key.
    recipients: BTreeSet<String>,
}

/// What a project holds of what a round's commands write, read as data:
/// a round's end is held to what the serial orders of its two commands
/// make of the template's ([`Template::serially`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Holdings {
    /// Its vault, where it has one.
    vault: Option<VaultRead>,
    /// Whether the SSH host authority's two halves are one pair: the
    /// public half beside the project that of the private half in the
    /// vault, or neither there.
    paired: bool,
    /// Whether the SSH host authority is another than the template's.
    rotated: bool,
    /// The public half of the authority a rotation's transition trusts
    /// beside it, where one is begun.
    previous: Option<String>,
    /// Whether the project's file records a recovery key.
    recovery: bool,
    /// The administrators the project's file lists, by name.
    administrators: BTreeSet<String>,
    /// Each of `gw`'s, `nas`'s and `fw`'s host keys the project's file
    /// admits.
    admitted: BTreeSet<&'static str>,
    /// Each of them it has revoked.
    revoked: BTreeSet<&'static str>,
    /// The project's file but its administrators, its recovery key and its
    /// host keys: what no round's command changes but `atomos init`, which
    /// writes it.
    rest: String,
}

/// The blocks of the project's file a round's commands write.
const WRITTEN_BLOCKS: [&str; 4] = [
    "administrators",
    "recovery",
    "host_keys",
    "revoked_host_keys",
];

impl Holdings {
    /// What the project at `at` holds, its vault opened by one of
    /// `people`'s keys; rotated where its SSH host authority's public half
    /// is another than `before`.
    fn of(at: &Path, people: &People, before: Option<&str>) -> Self {
        let text = std::fs::read_to_string(at.join("atomos.project.yaml")).unwrap_or_default();
        let authority = file_line(at, AUTHORITY);
        let (vault, paired) = match std::fs::read_to_string(at.join("atomos.project.vault")) {
            Ok(written) => {
                let (sealed, private) = VaultRead::of(&written, people);
                let paired = match (private, &authority) {
                    (None, None) => true,
                    (Some(private), Some(public)) => *public == private,
                    _ => false,
                };
                (Some(sealed), paired)
            }
            Err(_) => (None, authority.is_none()),
        };
        let (host_keys, revoked_host_keys) =
            (block(&text, "host_keys"), block(&text, "revoked_host_keys"));
        let keys = |block: &str| {
            [GW_KEY, NAS_KEY, FW_KEY]
                .into_iter()
                .filter(|key| block.contains(key))
                .collect()
        };
        // Line by line, without the blocks the commands write and without
        // blank lines: where a write puts a block, and the blank lines
        // beside it, are no change of what the file says.
        let mut rest = String::new();
        let mut within = false;
        for line in text.lines() {
            if !line.starts_with(' ') && !line.is_empty() {
                within = WRITTEN_BLOCKS
                    .iter()
                    .any(|key| line.split(':').next() == Some(key));
            }
            if !within && !line.trim().is_empty() {
                rest.push_str(line);
                rest.push('\n');
            }
        }
        Self {
            vault,
            paired,
            rotated: authority.as_deref() != before,
            previous: file_line(at, PREVIOUS),
            recovery: !block(&text, "recovery").is_empty(),
            administrators: block(&text, "administrators")
                .lines()
                .filter_map(|line| line.trim_start().strip_prefix("- name: "))
                .map(str::to_owned)
                .collect(),
            admitted: keys(&host_keys),
            revoked: keys(&revoked_host_keys),
            rest,
        }
    }

    /// The vault's entries, where there is a vault.
    fn entries(&mut self) -> Option<&mut BTreeMap<String, String>> {
        self.vault.as_mut().map(|vault| &mut vault.entries)
    }

    /// The vault's recipients, where there is a vault.
    fn recipients(&mut self) -> Option<&mut BTreeSet<String>> {
        self.vault.as_mut().map(|vault| &mut vault.recipients)
    }
}

impl VaultRead {
    /// The vault `written`, opened by the first of `people`'s keys it is
    /// encrypted to; and the public half of the SSH host authority it
    /// holds, where it holds one.
    fn of(written: &str, people: &People) -> (Self, Option<String>) {
        let sealed = atomos_vault::project::read(written).expect("a vault");
        let recipients = sealed
            .recipients()
            .map(|fingerprint| {
                people
                    .named
                    .get(fingerprint)
                    .copied()
                    .unwrap_or("recovery")
                    .to_owned()
            })
            .collect();
        let vault = people
            .opened
            .iter()
            .find_map(|key| atomos_vault::project::Vault::open(written, key).ok())
            .expect("a key of the round's opens it");
        let mut entries = BTreeMap::new();
        let mut authority = None;
        for name in vault.names() {
            let value = vault.get(name).expect("an entry");
            if name == atomos_vault::ssh::ENTRY {
                let private = atomos_vault::ssh::HostAuthority::read(value.expose_secret())
                    .expect("an authority");
                authority = Some(private.public().expect("its public half").to_string());
            } else {
                let text = String::from_utf8_lossy(value.expose_secret()).into_owned();
                entries.insert(name.to_owned(), text);
            }
        }
        (
            Self {
                entries,
                recipients,
            },
            authority,
        )
    }
}

/// The block of the project's file `text` under its top-level key `key`:
/// its lines, to the next top-level key; empty where it has none.
fn block(text: &str, key: &str) -> String {
    let mut lines = text
        .lines()
        .skip_while(|line| line.split(':').next() != Some(key) || line.starts_with(' '));
    let Some(first) = lines.next() else {
        return String::new();
    };
    let mut block = first.to_owned();
    for line in lines.take_while(|line| line.starts_with(' ') || line.is_empty()) {
        block.push('\n');
        block.push_str(line);
    }
    block
}

/// What a command makes of what a project holds, run alone on a scene's
/// template: whether it is made -- what it needs is there -- and if so,
/// the change.
type Made = Box<dyn Fn(&Template, &mut Holdings) -> bool + Send + Sync>;

/// One command a round runs: its arguments, what is typed for it, what it
/// writes, and what it makes of what a project holds.
struct Recipe {
    /// Its name in a round's account.
    name: &'static str,
    /// The command it is, as [`WRITES`] names it.
    command: &'static str,
    /// The scene it runs in.
    scene: Scene,
    /// Whose key it runs with, of [`PEOPLE`].
    by: &'static str,
    /// Its arguments.
    arguments: Vec<String>,
    /// Whether it is given the fingerprint of each administrator its
    /// scene's project lists, as their holders read them out where nobody
    /// is asked on a terminal: what `atomos vault init` encrypts to.
    vouched: bool,
    /// The lines typed on its standard input.
    typed: &'static [&'static str],
    /// What it writes.
    writes: &'static [Shared],
    /// What it makes of what a project holds.
    made: Made,
}

impl Recipe {
    /// A recipe of [`Scene::Kept`]'s, run by ada.
    fn kept(
        (name, command): (&'static str, &'static str),
        arguments: &[impl AsRef<str>],
        (typed, writes): (&'static [&'static str], &'static [Shared]),
        made: impl Fn(&Template, &mut Holdings) -> bool + Send + Sync + 'static,
    ) -> Self {
        Recipe {
            name,
            command,
            scene: Scene::Kept,
            by: "ada",
            arguments: arguments
                .iter()
                .map(|word| word.as_ref().to_owned())
                .collect(),
            vouched: false,
            typed,
            writes,
            made: Box::new(made),
        }
    }
}

/// Every command a round runs.
fn recipes() -> Vec<Recipe> {
    let mut recipes = recipes_of_the_vault();
    recipes.extend(recipes_of_the_keys());
    recipes.extend(recipes_of_the_project_s_file());
    recipes.extend(recipes_without_a_vault());
    recipes.extend(recipes_of_a_beginning());
    recipes
}

/// `name` set to the line a round types for it on the terminal, its end of
/// line not kept, where there is a vault.
fn entry_typed(name: &'static str) -> impl Fn(&Template, &mut Holdings) -> bool + Send + Sync {
    move |_, held| {
        held.entries()
            .map(|entries| entries.insert(name.to_owned(), format!("{name}'s secret")))
            .is_some()
    }
}

/// The commands of [`Scene::Kept`]'s rounds that write its vault alone.
fn recipes_of_the_vault() -> Vec<Recipe> {
    vec![
        Recipe::kept(
            ("vault set alpha", "atomos vault set"),
            &["vault", "set", "gw.atomos.yaml", "alpha"],
            (&[PHRASE, "alpha's secret"], &[Vault]),
            entry_typed("alpha"),
        ),
        Recipe::kept(
            ("vault set beta", "atomos vault set"),
            &["vault", "set", "gw.atomos.yaml", "beta"],
            (&[PHRASE, "beta's secret"], &[Vault]),
            entry_typed("beta"),
        ),
        Recipe::kept(
            ("vault delete gamma", "atomos vault delete"),
            &["vault", "delete", "gw.atomos.yaml", "gamma"],
            (&[PHRASE], &[Vault]),
            |_, held| {
                held.entries()
                    .and_then(|entries| entries.remove("gamma"))
                    .is_some()
            },
        ),
        Recipe::kept(
            ("vault rename delta", "atomos vault rename"),
            &["vault", "rename", "gw.atomos.yaml", "delta", "epsilon"],
            (&[PHRASE], &[Vault]),
            |_, held| {
                let Some(entries) = held.entries() else {
                    return false;
                };
                if entries.contains_key("epsilon") {
                    return false;
                }
                entries
                    .remove("delta")
                    .map(|value| entries.insert("epsilon".to_owned(), value))
                    .is_some()
            },
        ),
    ]
}

/// The commands of [`Scene::Kept`]'s rounds that make or retire a key.
fn recipes_of_the_keys() -> Vec<Recipe> {
    vec![
        Recipe::kept(
            ("key rotate ssh-host-authority", "atomos key rotate"),
            &["key", "rotate", "ssh-host-authority"],
            (&[PHRASE], &[Vault, Keys]),
            |template, held| {
                held.rotated = true;
                held.previous.clone_from(&template.authority);
                true
            },
        ),
        Recipe::kept(
            ("key retire ssh-host-authority", "atomos key retire"),
            &["key", "retire", "ssh-host-authority"],
            (&[], &[Keys]),
            |_, held| held.previous.take().is_some(),
        ),
        Recipe::kept(
            ("key create recovery", "atomos key create"),
            &[
                "key",
                "create",
                "recovery",
                "--recovery-key-output",
                "paper",
            ],
            (&[PHRASE], &[ProjectFile, Vault, Register]),
            |_, held| {
                if held.recovery {
                    return false;
                }
                held.recovery = true;
                held.recipients()
                    .map(|recipients| recipients.insert("recovery".to_owned()))
                    .is_some()
            },
        ),
    ]
}

/// The commands of [`Scene::Kept`]'s rounds that write the project's file.
fn recipes_of_the_project_s_file() -> Vec<Recipe> {
    let admit = |machine: &str, key: &str| {
        [
            "ssh",
            "admit",
            machine,
            "--key",
            key,
            "--fingerprint",
            &host_fingerprint(key),
        ]
        .map(str::to_owned)
    };
    let (carl, carl_s) = public_named("carl");
    let carl = carl.to_string();
    let administrator = |name: &str, held: &mut Holdings| {
        held.administrators.contains(name)
            && held
                .recipients()
                .map(|recipients| recipients.remove(name))
                .is_some()
    };
    vec![
        Recipe::kept(
            ("admin add carl", "atomos admin add"),
            &[
                "admin",
                "add",
                "carl",
                "--right=full",
                "--mail=carl@example.org",
                "--key",
                carl.as_str(),
                "--fingerprint",
                carl_s,
            ],
            (&[PHRASE], &[ProjectFile, Vault]),
            |_, held| {
                held.administrators.insert("carl".to_owned())
                    && held
                        .recipients()
                        .map(|recipients| recipients.insert("carl".to_owned()))
                        .is_some()
            },
        ),
        Recipe::kept(
            ("admin set bert", "atomos admin set"),
            &["admin", "set", "bert", "--right=diagnostics"],
            (&[PHRASE], &[ProjectFile, Vault]),
            move |_, held| administrator("bert", held),
        ),
        Recipe::kept(
            ("admin remove bert", "atomos admin remove"),
            &["admin", "remove", "bert"],
            (&[PHRASE], &[ProjectFile, Vault]),
            move |_, held| administrator("bert", held) && held.administrators.remove("bert"),
        ),
        Recipe::kept(
            ("ssh admit gw", "atomos ssh admit"),
            &admit("gw", GW_KEY),
            (&[], &[ProjectFile]),
            |_, held| held.admitted.insert(GW_KEY),
        ),
        Recipe::kept(
            ("ssh admit nas", "atomos ssh admit"),
            &admit("nas", NAS_KEY),
            (&[], &[ProjectFile]),
            |_, held| held.admitted.insert(NAS_KEY),
        ),
        Recipe::kept(
            ("ssh revoke fw", "atomos ssh revoke"),
            &["ssh", "revoke", "fw"],
            (&[], &[ProjectFile]),
            |_, held| held.admitted.remove(FW_KEY) && held.revoked.insert(FW_KEY),
        ),
    ]
}

/// The commands of [`Scene::Vaultless`]'s rounds: its vault made, twice
/// at once, and an entry set in it.
fn recipes_without_a_vault() -> Vec<Recipe> {
    let init = |name: &'static str| Recipe {
        name,
        command: "atomos vault init",
        scene: Scene::Vaultless,
        by: "ada",
        arguments: ["vault", "init", "gw.atomos.yaml"]
            .map(str::to_owned)
            .to_vec(),
        vouched: true,
        typed: &[],
        writes: &[Vault],
        made: Box::new(|_: &Template, held: &mut Holdings| {
            if held.vault.is_some() {
                return false;
            }
            held.vault = Some(VaultRead {
                entries: BTreeMap::new(),
                recipients: ["ada", "bert"].map(str::to_owned).into(),
            });
            true
        }),
    };
    vec![
        init("vault init"),
        init("vault init again"),
        Recipe {
            name: "vault set alpha in a new vault",
            command: "atomos vault set",
            scene: Scene::Vaultless,
            by: "ada",
            arguments: ["vault", "set", "gw.atomos.yaml", "alpha"]
                .map(str::to_owned)
                .to_vec(),
            vouched: false,
            typed: &[PHRASE, "alpha's secret"],
            writes: &[Vault],
            made: Box::new(entry_typed("alpha")),
        },
    ]
}

/// The commands of [`Scene::Empty`]'s rounds: a project begun by two people
/// at once, and a third person's entry asking to be admitted.
fn recipes_of_a_beginning() -> Vec<Recipe> {
    let init = |name: &'static str, person: &'static str| Recipe {
        name,
        command: "atomos init",
        scene: Scene::Empty,
        by: person,
        arguments: init_by(person),
        vouched: false,
        typed: &[PHRASE, PHRASE],
        writes: &[ProjectFile, MachineFile, Vault, AdministratorKey],
        made: Box::new(move |template: &Template, held: &mut Holdings| {
            if *held != template.held {
                return false;
            }
            let renamed = |names: &mut BTreeSet<String>| {
                if names.remove("ada") {
                    names.insert(person.to_owned());
                }
            };
            *held = template.begun.clone().expect("what init makes");
            renamed(&mut held.administrators);
            if let Some(recipients) = held.recipients() {
                renamed(recipients);
            }
            true
        }),
    };
    vec![
        init("init by ada", "ada"),
        init("init by bert", "bert"),
        Recipe {
            name: "admin init carl",
            command: "atomos admin init",
            scene: Scene::Empty,
            by: "carl",
            arguments: [
                "admin",
                "init",
                "office.atomos.yaml",
                "carl",
                "--mail=carl@example.org",
            ]
            .map(str::to_owned)
            .to_vec(),
            vouched: false,
            typed: &[PHRASE, PHRASE],
            writes: &[ProjectFile, Vault, AdministratorKey],
            made: Box::new(|template: &Template, held: &mut Holdings| {
                *held != template.held && held.administrators.insert("carl".to_owned())
            }),
        },
    ]
}

/// What of `held` is another than `serial` holds, both said.
fn differences(held: &Holdings, serial: &Holdings) -> String {
    let said: Vec<String> = [
        (
            "vault",
            format!("{:?}", held.vault),
            format!("{:?}", serial.vault),
        ),
        ("paired", held.paired.to_string(), serial.paired.to_string()),
        (
            "rotated",
            held.rotated.to_string(),
            serial.rotated.to_string(),
        ),
        (
            "previous",
            format!("{:?}", held.previous),
            format!("{:?}", serial.previous),
        ),
        (
            "recovery",
            held.recovery.to_string(),
            serial.recovery.to_string(),
        ),
        (
            "administrators",
            format!("{:?}", held.administrators),
            format!("{:?}", serial.administrators),
        ),
        (
            "admitted",
            format!("{:?}", held.admitted),
            format!("{:?}", serial.admitted),
        ),
        (
            "revoked",
            format!("{:?}", held.revoked),
            format!("{:?}", serial.revoked),
        ),
        ("rest", held.rest.clone(), serial.rest.clone()),
    ]
    .into_iter()
    .filter(|(_, one, two)| one != two)
    .map(|(what, one, two)| format!("{what}: {one} against {two}"))
    .collect();
    if said.is_empty() {
        "the same".to_owned()
    } else {
        said.join("; ")
    }
}

/// Every name in the directory `at` and its keys directory that the editor
/// writes beside a file: none, once every write has ended.
fn left_beside(at: &Path) -> Vec<String> {
    [at.to_owned(), at.join("atomos.project.keys")]
        .iter()
        .filter_map(|directory| std::fs::read_dir(directory).ok())
        .flatten()
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with(".atomos-edit."))
        .collect()
}

/// `recipe` run in the project at `at`, a copy of `template`'s, `hearer`
/// told what it said on standard error so far each time it says more:
/// whether it succeeded, and what it said.
fn recipe_run(
    (at, template): (&Path, &Template),
    recipe: &Recipe,
    hearer: impl FnMut(&str) + Send + 'static,
) -> (bool, String) {
    let mut arguments = recipe.arguments.clone();
    if recipe.vouched {
        for (fingerprint, name) in &template.people.named {
            if template.held.administrators.contains(*name) {
                arguments.extend(["--fingerprint".to_owned(), fingerprint.clone()]);
            }
        }
    }
    common::run_hearing(
        at,
        (&key_file_of(at, recipe.by), &arguments),
        recipe.typed,
        hearer,
    )
}

/// The lines of what the first command of a round says on standard error
/// that a round may start the second at: none -- both at once -- or once
/// it ended one step of its route, or two.
const STAGGERS: usize = 3;

/// The round `seed` of `one` and `two`, on a fresh copy of their scene's
/// template, judged against their serial orders.
fn staggered_round(one: &Recipe, two: &Recipe, seed: u64) {
    let template = template(one.scene);
    let mut draws = Draws::of(Seed(seed));
    let (first, second) = if draws.below(2) == 0 {
        (one, two)
    } else {
        (two, one)
    };
    let line = draws.below(STAGGERS);
    let round = Workspace::new("at-once-round");
    let at = round.join(OFFICE);
    common::copied(&template.office(), &at);
    // The first tells the second where it has come to, and its end: once
    // it ended, its hearer is dropped, and the second starts then.
    let (reached, heard) = mpsc::channel();
    let ((first_ok, first_said), (second_ok, second_said)) = std::thread::scope(|scope| {
        let at = &at;
        let started = scope.spawn(move || {
            if line == 0 {
                let _ = reached.send(());
            }
            recipe_run((at, template), first, move |said| {
                if said.matches('\n').count() >= line {
                    let _ = reached.send(());
                }
            })
        });
        let after = scope.spawn(move || {
            match heard.recv_timeout(ceiling(Timeout::Start.duration())) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => {}
                Err(RecvTimeoutError::Timeout) => {
                    panic!("{} neither said its line {line} nor ended", first.name)
                }
            }
            recipe_run((at, template), second, |_| ())
        });
        (
            started.join().expect("the first"),
            after.join().expect("the second"),
        )
    });
    let opened;
    let people = if one.scene == Scene::Empty {
        opened = People::in_project(&at);
        &opened
    } else {
        &template.people
    };
    let held = Holdings::of(&at, people, template.authority.as_deref());
    let (in_order, as_in_order) = template.serially(&[first, second]);
    let (reversed, as_reversed) = template.serially(&[second, first]);
    let as_alone = |recipe: &Recipe| differences(&held, &template.serially(&[recipe]).1);
    let account = format!(
        "seed {seed}: {} first, {} started at its line {line}:\n{}: {first_ok}\n{first_said}\n\
         {}: {second_ok}\n{second_said}\nas {} then {}: {}\nas {} then {}: {}\n\
         as {} alone: {}\nas {} alone: {}",
        first.name,
        second.name,
        first.name,
        second.name,
        first.name,
        second.name,
        differences(&held, &as_in_order),
        second.name,
        first.name,
        differences(&held, &as_reversed),
        first.name,
        as_alone(first),
        second.name,
        as_alone(second)
    );
    assert!(held.paired, "the authority's halves torn apart: {account}");
    let serial = ([first_ok, second_ok] == in_order[..] && held == as_in_order)
        || ([second_ok, first_ok] == reversed[..] && held == as_reversed);
    let alone = |recipe: &Recipe, ok: bool| {
        let (made, as_alone) = template.serially(&[recipe]);
        [ok] == made[..] && held == as_alone
    };
    let refused = |ok: bool, said: &str| !ok && said.contains("othing was written");
    let first_refused = refused(first_ok, &first_said) && alone(second, second_ok);
    let second_refused = refused(second_ok, &second_said) && alone(first, first_ok);
    assert!(
        serial || first_refused || second_refused,
        "neither serial order, nor one refused whole: {account}"
    );
    assert_eq!(left_beside(&at), Vec::<String>::new(), "{account}");
}

/// How often each pair lost a write, or ended as no serial order of the two
/// ends, in 100 rounds against develop at 4ff84787f3d, the base of the
/// change that made the commands hold their writes (2026-12-30, this test's
/// rounds against that base's sources of `atomos-cli`, `atomos-yaml-edit`
/// and `atomos-vault`); a pair not named, in none. What it is measured for
/// is [`rounds_of`]: how many rounds a pair needs to find such a loss again.
const AGAINST_DEVELOP: &[(&str, &str, u32)] = &[
    ("vault set alpha", "vault set beta", 1),
    ("vault set alpha", "vault delete gamma", 1),
    ("vault set alpha", "key rotate ssh-host-authority", 1),
    ("vault set alpha", "key create recovery", 2),
    ("vault set alpha", "admin set bert", 1),
    ("vault set beta", "vault delete gamma", 2),
    ("vault set beta", "vault rename delta", 1),
    ("vault set beta", "admin add carl", 1),
    ("vault set beta", "admin set bert", 2),
    ("vault delete gamma", "vault rename delta", 1),
    ("vault delete gamma", "key rotate ssh-host-authority", 1),
    ("vault delete gamma", "key create recovery", 1),
    ("vault delete gamma", "admin add carl", 1),
    ("vault delete gamma", "admin set bert", 1),
    ("vault delete gamma", "admin remove bert", 1),
    ("key create recovery", "admin add carl", 16),
    ("key create recovery", "admin set bert", 17),
    ("key create recovery", "admin remove bert", 5),
    ("admin add carl", "admin set bert", 36),
    ("admin add carl", "admin remove bert", 16),
    ("admin set bert", "admin remove bert", 1),
    ("ssh admit gw", "ssh admit nas", 3),
    ("ssh admit gw", "ssh revoke fw", 3),
    ("ssh admit nas", "ssh revoke fw", 1),
    ("vault init", "vault init again", 20),
    ("init by ada", "init by bert", 1),
    ("init by ada", "admin init carl", 3),
    ("init by bert", "admin init carl", 2),
];

/// The chance a pair's rounds are to find a loss again that it showed
/// against develop ([`AGAINST_DEVELOP`]).
const CHANCE: f64 = 0.9;

/// The most rounds of a pair: a pair that lost a write once in 100 rounds
/// against develop needs 230 rounds for [`CHANCE`], more than the test's
/// time bears. A kind of loss is found by any pair it shows in: the vault's
/// lock missing, which fifteen pairs showed, 17 times in their 1,500
/// rounds, goes unfound by 24 rounds of each about once in 60 runs.
const MOST: usize = 24;

/// The fewest rounds of a pair: one that lost nothing against develop is
/// run twice, each order of the two at least once in most runs.
const LEAST: usize = 2;

/// The rounds of the pair `one` and `two`, by their names: as many as
/// find a loss it showed against develop with [`CHANCE`], between [`LEAST`]
/// and [`MOST`].
fn rounds_of(one: &str, two: &str) -> usize {
    let failed = AGAINST_DEVELOP
        .iter()
        .find(|(first, second, _)| {
            [*first, *second] == [one, two] || [*second, *first] == [one, two]
        })
        .map_or(0, |(_, _, failed)| *failed);
    if failed == 0 {
        return LEAST;
    }
    let missed = 1.0 - f64::from(failed) / 100.0;
    let (mut rounds, mut all_missed) = (1, missed);
    while all_missed > 1.0 - CHANCE && rounds < MOST {
        rounds += 1;
        all_missed *= missed;
    }
    rounds.max(LEAST)
}

/// Every pair of [`recipes`] of one scene whose states meet, by their
/// places.
fn pairs() -> Vec<(usize, usize)> {
    let recipes = recipes();
    let mut pairs = Vec::new();
    for (one, first) in recipes.iter().enumerate() {
        for (two, second) in recipes.iter().enumerate().skip(one + 1) {
            if first.scene == second.scene
                && first
                    .writes
                    .iter()
                    .any(|state| second.writes.contains(state))
            {
                pairs.push((one, two));
            }
        }
    }
    pairs
}

mod catalogue {
    //! Every command says what it writes, and the commands a round runs
    //! are among them.

    use std::collections::BTreeSet;

    use super::{AGAINST_DEVELOP, WRITES, pairs, recipes};

    #[test]
    fn every_command_of_the_tree_says_what_it_writes_once() {
        let tree: BTreeSet<String> =
            atomos_cli::command_line::documented(&atomos_cli::command_line::command())
                .into_iter()
                .map(|(words, _)| words.join(" "))
                .collect();
        let said: Vec<&str> = WRITES.iter().map(|(command, _)| *command).collect();
        let once: BTreeSet<String> = said.iter().map(|command| (*command).to_owned()).collect();
        assert_eq!(once.len(), said.len(), "a command said twice");
        assert_eq!(once, tree);
    }

    #[test]
    fn a_command_a_round_runs_writes_what_its_command_says_and_meets_another() {
        for recipe in recipes() {
            let (_, writes) = WRITES
                .iter()
                .find(|(command, _)| *command == recipe.command)
                .expect("a command of the tree");
            assert!(
                recipe.writes.iter().all(|state| writes.contains(state)),
                "{}",
                recipe.name
            );
        }
        // Each pair measured against develop is one a round runs.
        let names: Vec<(&str, &str)> = pairs()
            .into_iter()
            .map(|(one, two)| (recipes()[one].name, recipes()[two].name))
            .collect();
        for (one, two, _) in AGAINST_DEVELOP {
            assert!(names.contains(&(*one, *two)), "{one} beside {two}");
        }
        // Each meets another: no command a round runs is left unpaired.
        let paired: BTreeSet<usize> = pairs()
            .into_iter()
            .flat_map(|(one, two)| [one, two])
            .collect();
        assert_eq!(paired.len(), recipes().len());
    }
}

mod rounds {
    //! Each pair whose states meet, round after round.

    use std::convert::Infallible;

    use atomos_testkit::simulation::{Seed, simulate};

    use super::{pairs, recipes, rounds_of, staggered_round};

    /// Technique: concurrent pairs, each round on a fresh copy of its
    /// scene's project, the second started at a line of the first's its
    /// seed draws. Oracle: the serial orders of the two -- each made or
    /// refused as an order makes it, or one refused whole saying so -- the
    /// SSH host authority's two halves one pair, and nothing of a write
    /// left beside a file.
    #[test]
    fn two_commands_at_once_end_as_one_order_of_them_or_one_refused_whole() {
        let recipes = recipes();
        let cases: Vec<(usize, usize)> = pairs()
            .into_iter()
            .flat_map(|(one, two)| {
                std::iter::repeat_n((one, two), rounds_of(recipes[one].name, recipes[two].name))
            })
            .collect();
        let seeds = 0..u64::try_from(cases.len()).expect("a count");
        simulate(seeds, &[], |Seed(seed)| {
            let (one, two) = cases[usize::try_from(seed).expect("a place")];
            staggered_round(&recipes[one], &recipes[two], seed);
            Ok::<_, Infallible>(1)
        })
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    }
}
