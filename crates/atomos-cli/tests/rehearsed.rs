// SPDX-License-Identifier: Apache-2.0

//! Every rehearsal from the outside (CLI-060): each command that takes
//! `-n/--dry-run` -- as the command line's surface lists them, so that a
//! command given the flag later is in this table or the test fails --
//! rehearsed where its act would be done, with nothing on standard input
//! and no terminal, so that a passphrase or a confirmation asked for fails
//! the run; it says what would be done, and leaves every file under its
//! project, its administrator's key and its cache as it found them. And
//! each rehearsed again under `--yes` at a terminal: refused there where its
//! run asks, as the run is.
//!
//! What each act does, and the refusals its rehearsal shares with it, are
//! held beside the act: `tests/register.rs`, `tests/key.rs`,
//! `tests/admin.rs`, `tests/says.rs`, `tests/brake.rs`.

#[expect(
    dead_code,
    reason = "the helpers of the targets that run a project's administrators and builds"
)]
mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::founding::{admits, founded, project_with};
use common::{PHRASE, Workspace, opened, run, run_as, says_whole};

/// The command line's surface, every command with what it takes, as the
/// grammar writes it (CLI-095): the list a rehearsal's table is held to.
const SURFACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli/surface.txt");

/// What a project is made ready as, for a rehearsal of its table.
#[derive(Clone, Copy)]
enum Ready {
    /// A project without a plane whose one administrator, ada, keeps a
    /// register ([`with_a_register`]).
    Registered,
    /// A project with a plane whose recovery key admitted bert, beside
    /// anna and dora, whom ada admitted ([`with_a_recovery_use`]).
    Administered,
    /// A project whose vault was put back from before its last write, as
    /// `git checkout -- .` puts a folder back ([`with_a_vault_put_back`]).
    PutBack,
    /// A project whose `gw` ends a tunnel that lets the sensor in, its
    /// preshared key kept ([`with_a_device_let_in`]).
    Tunnelled,
}

/// A rehearsal: the command the surface names, the arguments after
/// `atomos` -- `-n` or `--dry-run` among them, and a global flag before the
/// command where it takes one -- whose key acts, and what it says it would
/// do.
struct Rehearsal {
    /// The command, as the surface names it.
    command: &'static str,
    /// The arguments, `{at}` standing for the project's directory.
    arguments: &'static [&'static str],
    /// The project it runs in.
    ready: Ready,
    /// The administrator whose key acts, by the directory of their key;
    /// none for ada's, the project's first.
    acting: Option<&'static str>,
    /// Each phrase it says.
    says: &'static [&'static str],
    /// Whether its act, when it runs, asks for answers -- a passphrase, a
    /// recovery key's words: under `--yes` with standard input a terminal,
    /// where they would come from, its rehearsal refuses as its run does.
    asks: bool,
}

/// Every rehearsal, one or more for each command that takes the flag.
const REHEARSALS: &[Rehearsal] = &[
    Rehearsal {
        command: "atomos device admit",
        arguments: &[
            "device",
            "admit",
            "spare",
            "--identity",
            "spare.ek.pub",
            "-n",
        ],
        ready: Ready::Registered,
        acting: None,
        says: &[
            "Act would be logged in the admission register",
            "Standing admitted",
            "Asked when it runs the passphrase of your administrator key",
        ],
        asks: true,
    },
    Rehearsal {
        command: "atomos device lock",
        arguments: &["device", "lock", "laptop", "--dry-run"],
        ready: Ready::Registered,
        acting: None,
        says: &["Act lock", "Standing locked"],
        asks: true,
    },
    Rehearsal {
        command: "atomos device lock",
        arguments: &["--yes=gw", "device", "lock", "gw", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &["Act lock", "Machine gw", "Standing locked"],
        asks: true,
    },
    Rehearsal {
        command: "atomos device unlock",
        arguments: &["device", "unlock", "desk", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &["Act unlock", "Standing admitted"],
        asks: true,
    },
    Rehearsal {
        command: "atomos device revoke",
        arguments: &["device", "revoke", "laptop", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &["Act revoke", "Standing revoked"],
        asks: true,
    },
    Rehearsal {
        command: "atomos device lift",
        arguments: &["device", "lift", "printer", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &["Act lift", "Standing admitted"],
        asks: true,
    },
    Rehearsal {
        command: "atomos device wipe",
        arguments: &["device", "wipe", "desk", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &["Act wipe", "Standing to be wiped"],
        asks: true,
    },
    Rehearsal {
        command: "atomos key create",
        arguments: &[
            "key",
            "create",
            "recovery",
            "--recovery-key-output",
            "{at}/paper-never-written.txt",
            "-n",
        ],
        ready: Ready::Registered,
        acting: None,
        says: &["Recovery key would be made", "Made by ada"],
        asks: true,
    },
    Rehearsal {
        command: "atomos key create",
        arguments: &["key", "create", "pcr-policy", "--machine", "gw", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &["PCR policy keys would be made", "Machine gw"],
        asks: false,
    },
    Rehearsal {
        command: "atomos key create",
        arguments: &["key", "create", "secure-boot-db", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &["Secure Boot db key would be made"],
        asks: false,
    },
    Rehearsal {
        command: "atomos cache prune",
        arguments: &["cache", "prune", "--cache", "{at}/cache", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &["Cache would be pruned"],
        asks: false,
    },
    Rehearsal {
        command: "atomos admin set",
        arguments: &["admin", "set", "anna", "--right=diagnostics", "-n"],
        ready: Ready::Administered,
        acting: None,
        says: &[
            "Administrator would be appointed anew",
            "Is diagnostics",
            "Would be signed by ada",
        ],
        asks: true,
    },
    Rehearsal {
        command: "atomos admin confirm",
        arguments: &["admin", "confirm", "bert", "--because", "ada asked", "-n"],
        ready: Ready::Administered,
        acting: Some("dora"),
        says: &["Use of the recovery key would be confirmed", "By dora"],
        asks: true,
    },
    Rehearsal {
        command: "atomos vault restore",
        arguments: &["vault", "restore", "-n"],
        ready: Ready::PutBack,
        acting: None,
        says: &["Vault would be restored", "Comes back pppoe-isp"],
        asks: true,
    },
    Rehearsal {
        command: "atomos vault accept",
        arguments: &["vault", "accept", "-n"],
        ready: Ready::PutBack,
        acting: None,
        says: &[
            "Vault would be accepted",
            "Kept as the last written the vault as it is",
        ],
        asks: false,
    },
    Rehearsal {
        command: "atomos admin confirm",
        arguments: &[
            "admin",
            "confirm",
            "--statement",
            "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
            "--because",
            "ada published twice on purpose",
            "-n",
        ],
        ready: Ready::Registered,
        acting: None,
        says: &[
            "Acts past a limit would be confirmed",
            "1 publications by ada",
        ],
        asks: true,
    },
    Rehearsal {
        command: "atomos ssh add",
        arguments: &["ssh", "add", "-n"],
        ready: Ready::Registered,
        acting: None,
        says: &[
            "SSH login key would be added to the agent",
            "Asks before each signature",
        ],
        asks: false,
    },
    Rehearsal {
        command: "atomos vpn add",
        arguments: &[
            "vpn",
            "add",
            "phone",
            "--network",
            "vpn",
            "--address",
            "10.99.0.3",
            "--key",
            "BAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiM=",
            "--tunnel",
            "split",
            "-n",
        ],
        ready: Ready::Tunnelled,
        acting: None,
        says: &["Device not let in: a dry run"],
        asks: true,
    },
    Rehearsal {
        command: "atomos vpn remove",
        arguments: &["vpn", "remove", "sensor-hall", "--network", "vpn", "-n"],
        ready: Ready::Tunnelled,
        acting: None,
        says: &["Device not removed: a dry run"],
        asks: true,
    },
];

/// Where a rehearsal is told an SSH agent listens (`SSH_AUTH_SOCK`), in the
/// project's directory `at`: a socket nobody made, which no rehearsal
/// reaches -- `atomos ssh add` says the agent it would hand the key to.
fn agent_socket(at: &Path) -> PathBuf {
    at.join("no-agent.socket")
}

/// Every command of the surface that takes `-n, --dry-run`.
fn rehearsing_commands() -> BTreeSet<String> {
    let surface = std::fs::read_to_string(SURFACE).expect("the surface");
    let mut found = BTreeSet::new();
    let mut command: Option<&str> = None;
    for line in surface.lines() {
        if line.starts_with("atomos") {
            command = Some(line.split("  ").next().unwrap_or(line));
        } else if line.trim() == "-n, --dry-run"
            && let Some(command) = command
        {
            found.insert(command.to_owned());
        }
    }
    found
}

/// Verifies: CLI-060. Technique: exhaustive. Oracle: specification.
///
/// The table's commands are the surface's that take `-n/--dry-run`, each
/// once at least: a command that takes it later fails here until it has
/// its row, and the rows below rehearse it.
#[test]
fn every_command_that_takes_dry_run_has_its_rehearsal_in_the_table() {
    let commands = rehearsing_commands();
    assert!(
        commands.contains("atomos device lock") && commands.contains("atomos cache prune"),
        "the surface read: {commands:?}"
    );
    let tabled: BTreeSet<String> = REHEARSALS
        .iter()
        .map(|rehearsal| rehearsal.command.to_owned())
        .collect();
    assert_eq!(tabled, commands);
    for rehearsal in REHEARSALS {
        let line = rehearsal.command.split(' ').skip(1).collect::<Vec<_>>();
        let words: Vec<&str> = rehearsal
            .arguments
            .iter()
            .copied()
            .skip_while(|argument| argument.starts_with('-'))
            .collect();
        assert!(
            words.starts_with(&line)
                && rehearsal
                    .arguments
                    .iter()
                    .any(|argument| matches!(*argument, "-n" | "--dry-run")),
            "{}: {:?}",
            rehearsal.command,
            rehearsal.arguments
        );
    }
}

/// Verifies: CLI-060, CLI-055. Technique: decision-table. Oracle: specification.
///
/// Each rehearsal, where its act would be done, on a terminal where
/// nothing is typed -- every passphrase, recovery word or confirmation it
/// asked for would wait there unanswered, and a rehearsal checks where each
/// secret would come from as its run does (REQ-VAULT-241): under `--yes`,
/// the passphrase's file named and never read -- it ends by
/// itself, succeeds, says what would be done, and every file under the
/// project, the administrators' keys and the cache is as it was: written,
/// made and taken away alike.
#[test]
fn every_rehearsal_asks_nothing_and_leaves_every_file_as_it_was() {
    let registered = with_a_register();
    let administered = with_a_recovery_use();
    let put_back = with_a_vault_put_back();
    let tunnelled = with_a_device_let_in();
    let (_held, phrase) = common::passphrase_file(PHRASE);
    for rehearsal in REHEARSALS {
        let at: &Path = match rehearsal.ready {
            Ready::Registered => &registered,
            Ready::Administered => &administered,
            Ready::PutBack => &put_back,
            Ready::Tunnelled => &tunnelled,
        };
        let key = rehearsal.acting.map_or_else(
            || common::administrator_key(at),
            |name| person_s_key(at, name),
        );
        let at_text = at.display().to_string();
        let scripted = (rehearsal.arguments.iter())
            .any(|argument| argument.starts_with("--yes"))
            .then(|| ["--passphrase-file".to_owned(), phrase.display().to_string()]);
        let arguments: Vec<String> = (rehearsal.arguments.iter())
            .map(|argument| argument.replace("{at}", &at_text))
            .chain(scripted.into_iter().flatten())
            .collect();
        let before = common::every_file(at);
        let socket = agent_socket(at);
        let ran = common::at_a_terminal_in(
            at,
            &key,
            &arguments,
            &[("SSH_AUTH_SOCK", Some(socket.as_path()))],
        );
        let said = format!("{}{}", ran.said, ran.shown);
        assert!(ran.ended && ran.ok, "{arguments:?}: {said}");
        for phrase in rehearsal.says {
            assert!(
                says_whole(&said, phrase),
                "{arguments:?}, {phrase:?}: {said}"
            );
        }
        assert!(
            common::every_file(at) == before,
            "{arguments:?} changed what is under {at_text}: {said}"
        );
    }
}

/// Verifies: CLI-060, CLI-055. Technique: decision-table. Oracle: specification.
///
/// Each rehearsal under `--yes` on a terminal: one whose act asks when it
/// runs refuses before anything else, as its run does -- under `--yes` a
/// secret comes only from the file its flag names, and none is named
/// (REQ-VAULT-241), nor the file a new recovery key's words would go to
/// (CLI-044) -- and one whose act asks nothing says what it would do;
/// neither asks anything there, and every file is as it was.
#[test]
fn every_rehearsal_under_yes_at_a_terminal_refuses_where_its_run_would() {
    let registered = with_a_register();
    let administered = with_a_recovery_use();
    let put_back = with_a_vault_put_back();
    let tunnelled = with_a_device_let_in();
    for rehearsal in REHEARSALS {
        let at: &Path = match rehearsal.ready {
            Ready::Registered => &registered,
            Ready::Administered => &administered,
            Ready::PutBack => &put_back,
            Ready::Tunnelled => &tunnelled,
        };
        let key = rehearsal.acting.map_or_else(
            || common::administrator_key(at),
            |name| person_s_key(at, name),
        );
        let at_text = at.display().to_string();
        // `--yes` before the command, where the row gives none of its own.
        let yes = (!rehearsal
            .arguments
            .iter()
            .any(|argument| argument.starts_with("--yes")))
        .then_some("--yes");
        let arguments: Vec<String> = yes
            .into_iter()
            .chain(rehearsal.arguments.iter().copied())
            .map(|argument| argument.replace("{at}", &at_text))
            .collect();
        let before = common::every_file(at);
        let socket = agent_socket(at);
        let ran = common::at_a_terminal_in(
            at,
            &key,
            &arguments,
            &[("SSH_AUTH_SOCK", Some(socket.as_path()))],
        );
        let said = format!("{}{}", ran.said, ran.shown);
        // A secret nobody is there to type, or a new recovery key's words
        // with nowhere a script's words go: each names the flag that gives
        // it.
        let refused = [
            "--yes says nobody is there to type it: name its file with",
            "name a file for them with --recovery-key-output",
        ]
        .iter()
        .any(|refusal| said.contains(refusal));
        assert!(
            ran.ended && ran.ok != rehearsal.asks && refused == rehearsal.asks,
            "{arguments:?}: {said}"
        );
        if !rehearsal.asks {
            for phrase in rehearsal.says {
                assert!(
                    says_whole(&said, phrase),
                    "{arguments:?}, {phrase:?}: {said}"
                );
            }
        }
        assert!(
            common::every_file(at) == before,
            "{arguments:?} changed what is under {at_text}: {said}"
        );
    }
}

/// The project of [`Ready::Registered`]: the machines `gw` and `laptop` at
/// berlin, no plane, and ada, its one administrator, whose register admits
/// `gw` as infrastructure, `laptop` and `desk` as endpoints -- `desk`
/// locked -- and `printer`, revoked; an identity for `spare` beside it, and
/// a cache in `cache`.
fn with_a_register() -> Workspace {
    let at = Workspace::new("rehearsed-registered");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n  - name: laptop\n    instances: one\n",
    )
    .expect("a project");
    for machine in ["gw", "laptop"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            format!("# {machine}, with nothing to build\n"),
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(&at).expect("its choices written");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    for (machine, role) in [
        ("gw", "infrastructure"),
        ("laptop", "endpoint"),
        ("desk", "endpoint"),
        ("printer", "endpoint"),
        ("spare", "endpoint"),
    ] {
        let identity = format!("{machine}.ek.pub");
        std::fs::write(
            at.join(&identity),
            format!("the public area of {machine}'s EK"),
        )
        .expect("an identity");
        if machine == "spare" {
            continue;
        }
        let admitted = [
            "device",
            "admit",
            machine,
            "--identity",
            &identity,
            "--role",
            role,
        ];
        let (ok, said) = run(&at, &admitted, &[PHRASE]);
        assert!(ok, "{said}");
    }
    for (verb, machine) in [("lock", "desk"), ("revoke", "printer")] {
        let (ok, said) = run(&at, &["device", verb, machine], &[PHRASE]);
        assert!(ok, "{said}");
    }
    // `gw`'s host key recorded: what `atomos ssh add` restricts the login
    // key to.
    let host = atomos_vault::administrator::PrivateKey::generate()
        .and_then(|key| key.public())
        .expect("a host key");
    let (ok, said) = run(
        &at,
        &[
            "ssh",
            "admit",
            "gw",
            "--key",
            &host.to_string(),
            "--fingerprint",
            &host.fingerprint(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let cache = at.join("cache").display().to_string();
    let (ok, said) = run(&at, &["cache", "show", "--cache", &cache], &[]);
    assert!(ok, "{said}");
    exceeded(&at, "gw");
    at
}

/// The statement of the publication [`exceeded`] records: the table's
/// `atomos admin confirm --statement` names it, as `atomos brake show`
/// writes it.
const EXCEEDED: [u8; 32] = [0x5a; 32];

/// `machine`'s brake record in the project in `at`: one publication by ada,
/// of [`EXCEEDED`], done past a limit and confirmed by nobody -- what
/// `atomos admin confirm --statement` would confirm.
fn exceeded(at: &Path, machine: &str) {
    let mut ledger = atomos_brake::ledger::Ledger::default();
    ledger
        .append(
            atomos_brake::clock::Reading {
                wall: 1_798_000_000_000,
                synchronised: true,
                boot: None,
                tpm: None,
            },
            atomos_brake::ledger::Record::Act(atomos_brake::ledger::Acted {
                class: atomos_brake::class::Class::Publications,
                actor: "ada".to_owned(),
                weight: 1,
                objects: vec!["20261231t0000z".to_owned()],
                statement: EXCEEDED,
                outcome: atomos_brake::ledger::Outcome::Exceeded,
            }),
        )
        .expect("appended");
    let records = at.join("atomos.project.brake");
    std::fs::create_dir_all(&records).expect("made");
    std::fs::write(records.join(format!("{machine}.record")), ledger.text()).expect("recorded");
}

/// The project of [`Ready::Administered`]: a plane on `gw`, its first
/// administrator ada, its recovery key -- whose words are in `paper.txt`
/// -- anna and dora admitted by ada, and bert by the recovery key, a use
/// that waits to be confirmed.
fn with_a_recovery_use() -> Workspace {
    let at = project_with("rehearsed-administered", "");
    founded(&at);
    let paper = at.join("paper.txt");
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-output",
            &paper.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    for name in ["anna", "dora"] {
        let key = person_s_key(&at, name);
        common::asks(&at, &key, name, PHRASE);
        admits(&at, &key, name);
    }
    let bert = person_s_key(&at, "bert");
    common::asks(&at, &bert, "bert", PHRASE);
    let words = std::fs::read_to_string(&paper)
        .expect("the words")
        .split_whitespace()
        .filter(|token| !token.bytes().all(|byte| byte.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ");
    let fingerprint = opened(&bert).public().expect("public").fingerprint();
    let (ok, said) = run_as(
        &at,
        &bert,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--recovery",
            "--fingerprint",
            &fingerprint,
        ],
        &[&words],
    );
    assert!(ok, "{said}");
    at
}

/// The project of [`Ready::PutBack`]: `gw`, whose PPPoE password is the
/// vault's `pppoe-isp`; ada, its one administrator, made the vault; the
/// entry put in after; and the vault then put
/// back as it was before that write, which this computer keeps a copy of
/// (`atomos vault restore` puts the entry back, `atomos vault accept`
/// keeps the vault as it is).
fn with_a_vault_put_back() -> Workspace {
    let at = common::vault::project_of_gw("rehearsed-put-back");
    let (ok, said) = run(
        &at,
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
    let vault = at.join("atomos.project.vault");
    let before = std::fs::read(&vault).expect("the vault ada made");
    let (ok, said) = common::stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, "hunter2"),
    );
    assert!(ok, "{said}");
    std::fs::write(&vault, before).expect("put back");
    at
}

/// The project of [`Ready::Tunnelled`]: `gw`, at a domain the internet
/// resolves, ends the tunnel of `vpn`, which lets the sensor in by its own
/// key; ada, its one administrator, made the vault, and `atomos vpn add`
/// kept the sensor's preshared key, which its side made, in it.
fn with_a_device_let_in() -> Workspace {
    let at = common::vault::project_of_gw("rehearsed-tunnelled");
    std::fs::write(
        at.join("atomos.project.yaml"),
        common::vault::PROJECT
            .replacen(
                "name: office\n",
                "name: office\ndomain: office.example.com\n",
                1,
            )
            .replacen(
                "machines:\n",
                "  - name: vpn\n    range: 10.99.0.0/24\n    vpn:\n      peers:\n        - \
                 name: sensor-hall\n          address: 10.99.0.2\n          key: \
                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nmachines:\n",
                1,
            ),
    )
    .expect("a project with a tunnel");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    role: consumer\n    address: dhcp\n  \
         - network: vpn\n    role: provider\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\n\
         vault:\n  unlock: passphrase\n",
    )
    .expect("a configuration");
    atomos_config::recommended::write(&at).expect("its choices written");
    let (ok, said) = run(
        &at,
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
    atomos_config::recommended::write(&at).expect("its choices written");
    common::administrator::held_acknowledged(&at, "a rehearsal, on a bench that boots nothing");
    let (ok, said) = run(
        &at,
        &[
            "vpn",
            "add",
            "sensor-hall",
            "--network",
            "vpn",
            "--key",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "--preshared-key",
            "-",
        ],
        &[PHRASE, "cHJlc2hhcmVkIGtleSBvZiB0aGUgdmF1bHRlZCBsYWI="],
    );
    assert!(ok, "{said}");
    at
}

/// Where `name`'s administrator key is in `at`.
fn person_s_key(at: &Path, name: &str) -> PathBuf {
    at.join(format!("{name}/id_atomos"))
}
