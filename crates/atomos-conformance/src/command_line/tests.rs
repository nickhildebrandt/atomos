// SPDX-License-Identifier: Apache-2.0

//! The standard held to a program's tree: each check proved on the trees
//! that break it and on one that keeps every rule, the book and the checks
//! one standard, and a gaps list read and a new departure said. Apart from
//! the checks so that each file stays short.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;

use atomos_arguments::{Environment, Refusal, faults, read};

use super::{
    ABBREVIATIONS, ACRONYMS, CHECKS, COMMON_FLAGS, Class, CommonFlag, Departure, Error, Rehearsed,
    Standard, Unlisted, VERBS, Verb, WORDS, changing_without_rehearsal, departures, listed, nodes,
    refused, rules, says_what_it_does, table,
};

/// Verifies: M3.221, the one reading of the book's tables and rules that
/// every program's checks share (the coordinator's ruling of 2026-12-27,
/// 25-climove item 3). Technique: partition -- a table found, one the book
/// lacks, a rule given once and twice. Oracle: the text handed.
#[test]
fn the_book_s_tables_and_rules_are_read_once_for_every_program() {
    let book = "# Book\n\n| Verb | Changes state |\n| --- | --- |\n| `list` | no |\n| `run` | yes |\n\n\
                | CLI-001 | A rule | tree |\n| CLI-002 | Another | review |\n";
    assert_eq!(
        table(book, "| Verb |"),
        Some(vec![
            vec!["list".to_owned(), "no".to_owned()],
            vec!["run".to_owned(), "yes".to_owned()],
        ])
    );
    assert_eq!(table(book, "| Flag |"), None);
    assert_eq!(
        rules(book),
        Ok(BTreeMap::from([
            ("CLI-001".to_owned(), "tree".to_owned()),
            ("CLI-002".to_owned(), "review".to_owned()),
        ]))
    );
    assert_eq!(
        rules(&format!("{book}| CLI-001 | Again | tree |\n")),
        Err(Error::Twice("CLI-001".to_owned()))
    );
}

/// The book, by the path ci/affected.py reads to run these tests again when
/// it changes.
const BOOK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli/standard.md");

/// The top-level verbs of the trees the checks are proved on: `atomos`'s,
/// as the book's "Top-level verb" table has them.
const TOP_LEVEL: &[Verb] = &[
    Verb {
        word: "init",
        changes: true,
    },
    Verb {
        word: "validate",
        changes: false,
    },
    Verb {
        word: "build",
        changes: true,
    },
    Verb {
        word: "test",
        changes: false,
    },
    Verb {
        word: "install",
        changes: true,
    },
    Verb {
        word: "publish",
        changes: true,
    },
    Verb {
        word: "approve",
        changes: true,
    },
    Verb {
        word: "scan",
        changes: false,
    },
    Verb {
        word: "doctor",
        changes: false,
    },
    Verb {
        word: "diff",
        changes: false,
    },
    Verb {
        word: "completion",
        changes: false,
    },
];

/// The standard the checks are proved under: `atomos`'s lists, as the book
/// has them, and the book's shared ones.
const ATOMOS: Standard = Standard {
    program: "atomos",
    top_level: TOP_LEVEL,
    holding: &[],
    nouns: &[
        "admin",
        "vault",
        "key",
        "lock",
        "cache",
        "installer",
        "journal",
        "dns",
        "brake",
        "backup",
        "coverage",
        "module",
        "device",
        "doc",
        "protection",
        "ledger",
        "ssh",
    ],
    verbs: &[VERBS],
    objects: &[
        "MACHINE",
        "ENTRY",
        "NAME",
        "FROM",
        "TO",
        "DIRECTORY",
        "STATEMENT",
        "BILL",
        "IMAGE",
        "DEVICE",
        "MANIFEST",
        "SHELL",
        "KEY",
    ],
    pairs: &[["FROM", "TO"]],
    words: &[WORDS],
    acronyms: ACRONYMS,
    abbreviations: ABBREVIATIONS,
    common_flags: COMMON_FLAGS,
    project: "CONFIG",
    rehearsed: Rehearsed::Changing,
};

/// The trees the checks are proved on: one that keeps every rule, and each
/// of the others one way of breaking one check.
pub(super) mod fixtures {
    use atomos_arguments::{Argument, Arity, Command, Exit, Flag, Kind, Operand, Program};

    /// Success.
    static OK: Exit = Exit {
        status: 0,
        meaning: "if OK",
    };

    /// A command line refused.
    static USAGE: Exit = Exit {
        status: 2,
        meaning: "if the command line is wrong",
    };

    /// `-v/--verbose`, as the table has it.
    static VERBOSE: Flag = Flag::long("verbose", "Show everything")
        .short(b'v')
        .global();

    /// `-y/--yes[=NAME]`, as the table has it: its name only after `=`.
    static YES: Flag = Flag::long("yes", "Nobody is there")
        .short(b'y')
        .may_take(Argument::of(Kind::Name("device")))
        .global()
        .whole();

    /// `--json`, as the table has it.
    static JSON: Flag = Flag::long("json", "Answer in JSON").global();

    /// A rehearsal, as every changing command takes it: one flag of many
    /// commands.
    static DRY_RUN: Flag = Flag::long("dry-run", "Change nothing").short(b'n');

    /// The project, as every command that reads one takes it.
    static PROJECT: Flag = Flag::long("project", "The project")
        .short(b'p')
        .takes(Argument::of(Kind::Path));

    /// A secret's file, which keeps CLI-030.
    static RECOVERY_KEY_FILE: Flag =
        Flag::long("recovery-key-file", "The recovery key's file").takes(Argument::of(Kind::File));

    /// A flag of a command for nobody, without help: no departure there.
    static IMAGE: Flag = Flag::long("image", "").takes(Argument::of(Kind::File));

    /// The global flags, as the table has them.
    static TOP_FLAGS: [&Flag; 3] = [&VERBOSE, &YES, &JSON];

    /// A required operand of one word, named for its object.
    const fn object(name: &'static str) -> Operand {
        Operand::new(Argument::new(name, Kind::Text), Arity::One, "The object")
    }

    /// `build [MACHINE]...`: a top-level verb that changes state.
    static BUILD: Command = Command {
        flags: &[&DRY_RUN, &PROJECT],
        operands: &[Operand::new(
            Argument::new("MACHINE", Kind::Text),
            Arity::Any,
            "The machines",
        )],
        ..Command::named("build", "Build the project's machines")
    };

    /// `vault add ENTRY`.
    static VAULT_ADD: Command = Command {
        flags: &[&DRY_RUN, &PROJECT, &RECOVERY_KEY_FILE],
        operands: &[object("ENTRY")],
        ..Command::named("add", "Add an entry")
    };

    /// `vault list`: a verb that changes nothing, and need not rehearse.
    static VAULT_LIST: Command = Command::named("list", "List the entries");

    /// `vault remove ENTRY`, the inverse of `add`.
    static VAULT_REMOVE: Command = Command {
        flags: &[&DRY_RUN, &PROJECT],
        operands: &[object("ENTRY")],
        ..Command::named("remove", "Remove an entry")
    };

    /// `vault rename FROM TO`: the ordered pair.
    static VAULT_RENAME: Command = Command {
        flags: &[&DRY_RUN],
        operands: &[object("FROM"), object("TO")],
        ..Command::named("rename", "Rename an entry")
    };

    /// `vault`: a noun with an inverse pair.
    static VAULT: Command = Command {
        commands: &[&VAULT_ADD, &VAULT_LIST, &VAULT_REMOVE, &VAULT_RENAME],
        ..Command::named("vault", "The project's vault of secrets")
    };

    /// `__sandbox FILE`: a command for nobody, hidden, held to none of the
    /// rules of the commands for people.
    static SANDBOX: Command = Command {
        flags: &[&IMAGE],
        operands: &[Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::One,
            "",
        )],
        shown: false,
        ..Command::named("__sandbox", "")
    };

    /// The program, `atomos` with the commands of the tree that keeps every
    /// rule and `commands` beside them.
    macro_rules! atomos {
        ($flags:expr, [$($command:expr),* $(,)?]) => {
            Program {
                root: &Command {
                    flags: $flags,
                    commands: &[$($command),*],
                    ..Command::named("atomos", "Build images")
                },
                usage: 2,
                exits: &[&OK, &USAGE],
            }
        };
    }

    /// A tree that keeps every rule: a top-level verb, a noun with an
    /// inverse pair, a verb that changes nothing and the ordered pair of
    /// objects, a secret's file, one flag of several commands, and a command
    /// for nobody, hidden.
    pub(in super::super) static CONFORMING: Program =
        atomos!(&TOP_FLAGS, [&BUILD, &VAULT, &SANDBOX]);

    /// `key rotate recovery`: a command three words below the program.
    static RECOVERY: Command = Command::named("recovery", "The recovery key");
    /// `key rotate`, with a command beneath it.
    static ROTATE_DEEP: Command = Command {
        commands: &[&RECOVERY],
        ..Command::named("rotate", "Rotate a key")
    };
    /// `key`, with a verb that has a command beneath it.
    static KEY_DEEP: Command = Command {
        commands: &[&ROTATE_DEEP],
        ..Command::named("key", "Keys")
    };
    /// A command three words below the program.
    pub(in super::super) static THREE_DEEP: Program =
        atomos!(&TOP_FLAGS, [&BUILD, &VAULT, &SANDBOX, &KEY_DEEP]);

    /// `render`: no top-level verb of the list.
    static RENDER: Command = Command::named("render", "Render a machine");
    /// `settings show`.
    static SETTINGS_SHOW: Command = Command::named("show", "Show them");
    /// `settings`: no noun of the list.
    static SETTINGS: Command = Command {
        commands: &[&SETTINGS_SHOW],
        ..Command::named("settings", "Settings")
    };
    /// `cache collect`: no verb of the list.
    static COLLECT: Command = Command::named("collect", "Collect it");
    /// `cache`, whose one verb is none of the list.
    static CACHE_COLLECTING: Command = Command {
        commands: &[&COLLECT],
        ..Command::named("cache", "The cache")
    };
    /// A top-level verb, a noun and a verb none of the lists has.
    pub(in super::super) static OFF_THE_LISTS: Program = atomos!(
        &TOP_FLAGS,
        [
            &BUILD,
            &VAULT,
            &SANDBOX,
            &RENDER,
            &SETTINGS,
            &CACHE_COLLECTING
        ]
    );

    /// A long name in capitals.
    static CACHE_CAPITAL: Flag =
        Flag::long("Cache", "The cache").takes(Argument::of(Kind::Directory));
    /// A long name of a word the vocabulary lacks.
    static ABBREVIATED_DIRECTORY: Flag =
        Flag::long("cfg-dir", "Its directory").takes(Argument::of(Kind::Directory));
    /// A long name with an empty word.
    static DRY_TWICE: Flag = Flag::long("dry--run", "Twice");
    /// `build` with three misnamed flags.
    static BUILD_MISNAMED: Command = Command {
        flags: &[
            &DRY_RUN,
            &PROJECT,
            &CACHE_CAPITAL,
            &ABBREVIATED_DIRECTORY,
            &DRY_TWICE,
        ],
        ..BUILD
    };
    /// A command in capitals.
    static VALIDATE_CAPITAL: Command = Command::named("Validate", "Validate it");
    /// A command for nobody of a word the vocabulary lacks.
    static ABBREVIATED_HIDDEN: Command = Command {
        shown: false,
        ..Command::named("__cfg", "")
    };
    /// A command in capitals, one for nobody of a word the vocabulary
    /// lacks, a long name in capitals, one of a word it lacks, and one with
    /// an empty word.
    pub(in super::super) static MISNAMED: Program = atomos!(
        &TOP_FLAGS,
        [
            &BUILD_MISNAMED,
            &VAULT,
            &SANDBOX,
            &VALIDATE_CAPITAL,
            &ABBREVIATED_HIDDEN
        ]
    );

    /// A command for people, hidden.
    static VALIDATE_HIDDEN: Command = Command {
        shown: false,
        ..Command::named("validate", "Validate it")
    };
    /// A command for nobody, shown.
    static SANDBOX_SHOWN: Command = Command::named("__sandbox", "The sandbox");
    /// A command for people hidden, and one for nobody shown.
    pub(in super::super) static HIDDEN_WRONGLY: Program = atomos!(
        &TOP_FLAGS,
        [&BUILD, &VAULT, &VALIDATE_HIDDEN, &SANDBOX_SHOWN]
    );

    /// `cache remove`, with no `add`.
    static CACHE_REMOVE: Command = Command::named("remove", "Remove it");
    /// A noun that removes what it never adds.
    static CACHE_REMOVING: Command = Command {
        commands: &[&CACHE_REMOVE],
        ..Command::named("cache", "The cache")
    };
    /// `key retire`, with no `rotate`.
    static KEY_RETIRE: Command = Command::named("retire", "Retire it");
    /// A noun that retires what it never rotates.
    static KEY_RETIRING: Command = Command {
        commands: &[&KEY_RETIRE],
        ..Command::named("key", "Keys")
    };
    /// A noun that removes what it never adds, and one that retires what it
    /// never rotates.
    pub(in super::super) static UNPAIRED: Program = atomos!(
        &TOP_FLAGS,
        [&BUILD, &VAULT, &SANDBOX, &CACHE_REMOVING, &KEY_RETIRING]
    );

    /// An operand named for no object.
    static TEST_FILE: Command = Command {
        operands: &[Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::One,
            "The file",
        )],
        ..Command::named("test", "Test an image")
    };
    /// Three operands.
    static SCAN_THREE: Command = Command {
        operands: &[object("NAME"), object("BILL"), object("IMAGE")],
        ..Command::named("scan", "Scan a bill")
    };
    /// Two operands that are no ordered pair.
    static APPROVE_TWO: Command = Command {
        operands: &[object("STATEMENT"), object("MACHINE")],
        ..Command::named("approve", "Approve a statement")
    };
    /// The ordered pair, its first optional: GNU's model takes it, the
    /// standard does not.
    static INSTALL_OPTIONAL_FIRST: Command = Command {
        operands: &[
            Operand::new(Argument::new("FROM", Kind::Text), Arity::Optional, "From"),
            object("TO"),
        ],
        ..Command::named("install", "Install a machine")
    };
    /// The ordered pair, its first repeated, as GNU cp's `SOURCE... DEST`.
    static INIT_REPEATED_FIRST: Command = Command {
        operands: &[
            Operand::new(Argument::new("FROM", Kind::Text), Arity::Some, "From"),
            object("TO"),
        ],
        ..Command::named("init", "Make a project")
    };
    /// The project as an operand.
    static VALIDATE_CONFIG: Command = Command {
        operands: &[Operand::new(
            Argument::new("CONFIG", Kind::Path),
            Arity::One,
            "The project",
        )],
        ..Command::named("validate", "Validate the project")
    };
    /// An operand named for no object, three, two that are no ordered
    /// pair, an optional and a repeated one before another, the project as
    /// an operand.
    pub(in super::super) static OPERANDS_OFF_THEIR_OBJECT: Program = atomos!(
        &TOP_FLAGS,
        [
            &BUILD,
            &VAULT,
            &SANDBOX,
            &TEST_FILE,
            &SCAN_THREE,
            &APPROVE_TWO,
            &INSTALL_OPTIONAL_FIRST,
            &INIT_REPEATED_FIRST,
            &VALIDATE_CONFIG,
        ]
    );

    /// A secret as a flag's argument.
    static PASSPHRASE: Flag =
        Flag::long("passphrase", "A passphrase").takes(Argument::of(Kind::Text));
    /// A secret's file.
    static TOKEN_FILE: Flag =
        Flag::long("token-file", "A token's file").takes(Argument::of(Kind::File));
    /// A switch named for a secret.
    static SECRET: Flag = Flag::long("secret", "Ask for the secret");
    /// `build` with the three.
    static BUILD_SECRETS: Command = Command {
        flags: &[&DRY_RUN, &PROJECT, &PASSPHRASE, &TOKEN_FILE, &SECRET],
        ..BUILD
    };
    /// A secret given as a flag's argument, beside a secret's file and a
    /// switch named for a secret, which keep the rule.
    pub(in super::super) static SECRET_AS_A_VALUE: Program =
        atomos!(&TOP_FLAGS, [&BUILD_SECRETS, &VAULT, &SANDBOX]);

    /// `--keys`, once.
    static KEYS: Flag = Flag::long("keys", "The keys").takes(Argument::of(Kind::Directory));
    /// `--keys` again, another flag of the same name.
    static KEYS_AGAIN: Flag = Flag::long("keys", "Other keys").takes(Argument::of(Kind::Directory));
    /// `--machine` without its letter.
    static MACHINE_LETTERLESS: Flag =
        Flag::long("machine", "A machine").takes(Argument::of(Kind::Name("machine")));
    /// `--output` whose argument is named otherwise than the table's.
    static OUTPUT_FILE: Flag = Flag::long("output", "Where it goes")
        .short(b'o')
        .takes(Argument::of(Kind::File));
    /// A letter for a flag of no row.
    static CACHE_LETTER: Flag = Flag::long("cache", "The cache")
        .short(b'c')
        .takes(Argument::of(Kind::Directory));
    /// A letter alone.
    static FAST: Flag = Flag::letter(b'f', "Fast");
    /// `build` with the four.
    static BUILD_TWO_MEANINGS: Command = Command {
        flags: &[
            &DRY_RUN,
            &PROJECT,
            &KEYS,
            &MACHINE_LETTERLESS,
            &OUTPUT_FILE,
            &CACHE_LETTER,
            &FAST,
        ],
        ..BUILD
    };
    /// `vault add` with the second `--keys`.
    static VAULT_ADD_KEYS: Command = Command {
        flags: &[&DRY_RUN, &PROJECT, &RECOVERY_KEY_FILE, &KEYS_AGAIN],
        ..VAULT_ADD
    };
    /// `vault` with it.
    static VAULT_KEYS: Command = Command {
        commands: &[&VAULT_ADD_KEYS, &VAULT_LIST, &VAULT_REMOVE, &VAULT_RENAME],
        ..VAULT
    };
    /// One long name of two flags, two common flags spelled otherwise than
    /// their rows (`--machine` without `-m`, `--output FILE`), and two
    /// letters the table does not have.
    pub(in super::super) static FLAGS_OF_TWO_MEANINGS: Program =
        atomos!(&TOP_FLAGS, [&BUILD_TWO_MEANINGS, &VAULT_KEYS, &SANDBOX]);

    /// `--output` of another scope than its row's.
    static OUTPUT_GLOBAL: Flag = Flag::long("output", "Where it goes")
        .short(b'o')
        .takes(Argument::of(Kind::Path))
        .global();
    /// `build` with it.
    static BUILD_OUTPUT_GLOBAL: Command = Command {
        flags: &[&DRY_RUN, &PROJECT, &OUTPUT_GLOBAL],
        ..BUILD
    };
    /// A common flag of another scope than its row's.
    pub(in super::super) static SCOPE_OFF_THE_TABLE: Program =
        atomos!(&TOP_FLAGS, [&BUILD_OUTPUT_GLOBAL, &VAULT, &SANDBOX]);

    /// A letter counted.
    static QUIET: Flag = Flag::letter(b'q', "Less").repeated();
    /// A long name counted.
    static FRESH_COUNTED: Flag = Flag::long("fresh", "Not cached").repeated();
    /// `build` with both.
    static BUILD_COUNTED: Command = Command {
        flags: &[&DRY_RUN, &PROJECT, &QUIET, &FRESH_COUNTED],
        ..BUILD
    };
    /// A counted letter and a counted long name.
    pub(in super::super) static COUNTED: Program =
        atomos!(&TOP_FLAGS, [&BUILD_COUNTED, &VAULT, &SANDBOX]);

    /// A global flag the table does not have.
    static CACHE_GLOBAL: Flag = Flag::long("cache", "The cache")
        .takes(Argument::of(Kind::Directory))
        .global();
    /// `--json` missing at the top, and a global flag the table does not
    /// have.
    pub(in super::super) static GLOBAL_MISSING: Program =
        atomos!(&[&VERBOSE, &YES, &CACHE_GLOBAL], [&BUILD, &VAULT, &SANDBOX]);

    /// `--yes` whose name is the next word, `--yes sdc`.
    static YES_BARE: Flag = Flag::long("yes", "Nobody is there")
        .short(b'y')
        .takes(Argument::of(Kind::Name("device")))
        .global()
        .whole();
    /// `--yes` whose name is a bare value.
    pub(in super::super) static YES_WITH_A_BARE_VALUE: Program =
        atomos!(&[&VERBOSE, &YES_BARE, &JSON], [&BUILD, &VAULT, &SANDBOX]);

    /// `vault` declaring a global flag.
    static VAULT_GLOBAL: Command = Command {
        flags: &[&CACHE_GLOBAL],
        ..VAULT
    };
    /// A global flag declared on a noun.
    pub(in super::super) static GLOBAL_ON_A_NOUN: Program =
        atomos!(&TOP_FLAGS, [&BUILD, &VAULT_GLOBAL, &SANDBOX]);

    /// A changing verb without a rehearsal.
    static INSTALL_BARE: Command = Command::named("install", "Install a machine");
    /// A reading verb without one, which need not.
    static VALIDATE: Command = Command::named("validate", "Validate the project");
    /// A changing command and one of a verb the lists lack, neither able
    /// to rehearse, beside a reading one that need not.
    pub(in super::super) static CHANGING_WITHOUT_DRY_RUN: Program = atomos!(
        &TOP_FLAGS,
        [
            &BUILD,
            &VAULT,
            &SANDBOX,
            &INSTALL_BARE,
            &VALIDATE,
            &CACHE_COLLECTING
        ]
    );

    /// A line too long, ending in a full stop.
    static VALIDATE_LONG: Command = Command::named(
        "validate",
        "Check a configuration without building anything, and say every error it finds.",
    );
    /// A line not capitalised, and an operand without help.
    static SCAN_LOWER: Command = Command {
        operands: &[Operand::new(
            Argument::new("BILL", Kind::Path),
            Arity::One,
            "",
        )],
        ..Command::named("scan", "scan a bill")
    };
    /// No line at all.
    static DOCTOR: Command = Command::named("doctor", "");
    /// A flag without help.
    static FRESH_UNHELPED: Flag = Flag::long("fresh", " ");
    /// `build` with it.
    static BUILD_UNHELPED: Command = Command {
        flags: &[&DRY_RUN, &PROJECT, &FRESH_UNHELPED],
        ..BUILD
    };
    /// A command's line too long and ending in a full stop, one not
    /// capitalised, one without a line, and a flag and an operand without
    /// help.
    pub(in super::super) static UNHELPFUL: Program = atomos!(
        &TOP_FLAGS,
        [
            &BUILD_UNHELPED,
            &VAULT,
            &SANDBOX,
            &VALIDATE_LONG,
            &SCAN_LOWER,
            &DOCTOR
        ]
    );

    /// A command reading by its verb that acts beyond its project, and has
    /// no rehearsal.
    static VALIDATE_BEYOND: Command = Command {
        reach: atomos_arguments::Reach::Beyond,
        ..Command::named("validate", "Validate the project")
    };
    /// `install`, acting beyond its project, with its rehearsal.
    static INSTALL_REHEARSED: Command = Command {
        flags: &[&DRY_RUN],
        reach: atomos_arguments::Reach::Beyond,
        ..Command::named("install", "Install a machine")
    };
    /// Beside the changing commands within the project, one that reaches
    /// beyond without a rehearsal and one with it.
    pub(in super::super) static BEYOND_WITHOUT_DRY_RUN: Program = atomos!(
        &TOP_FLAGS,
        [
            &BUILD,
            &VAULT,
            &SANDBOX,
            &INSTALL_REHEARSED,
            &VALIDATE_BEYOND,
            &CACHE_COLLECTING
        ]
    );

    /// A rehearsal given once, at the top, for every command beneath: a
    /// departure from CLI-038, and a rehearsal CLI-060 takes.
    static DRY_RUN_GLOBAL: Flag = Flag::long("dry-run", "Change nothing").short(b'n').global();
    /// A tree whose one changing command rehearses by a flag above it.
    pub(in super::super) static REHEARSAL_ABOVE: Program =
        atomos!(&[&VERBOSE, &YES, &JSON, &DRY_RUN_GLOBAL], [&INSTALL_BARE]);

    /// `cargo xtask`'s globals: its table has no `--yes`, as it asks
    /// nothing.
    static XTASK_FLAGS: [&Flag; 2] = [&VERBOSE, &JSON];
    /// `component list`.
    static COMPONENT_LIST: Command = Command::named("list", "List the components");
    /// `component`, a noun of `cargo xtask`'s own.
    static COMPONENT: Command = Command {
        commands: &[&COMPONENT_LIST],
        ..Command::named("component", "The workspace's components")
    };
    /// A tree of `cargo xtask`'s kind: a noun of its own, of a word of its
    /// own, and its own globals.
    pub(in super::super) static XTASK: Program = Program {
        root: &Command {
            flags: &XTASK_FLAGS,
            commands: &[&COMPONENT],
            ..Command::named("xtask", "Run the workspace's tasks")
        },
        usage: 2,
        exits: &[&OK, &USAGE],
    };

    /// `validate component`, `build component`: the component, the thing
    /// each top-level verb holds.
    static HELD: Command = Command::named("component", "The workspace's components");
    /// `validate`, holding the component.
    static VALIDATE_HOLDING: Command = Command {
        commands: &[&HELD],
        ..Command::named("validate", "Check the workspace")
    };
    /// `build`, holding the component, and building everything where it
    /// is named alone.
    static BUILD_HOLDING: Command = Command {
        commands: &[&HELD],
        alone: true,
        ..Command::named("build", "Build the workspace's things")
    };
    /// A tree of `cargo xtask`'s kind whose top-level verbs hold the things
    /// they act on, each by its noun.
    pub(in super::super) static HOLDING: Program = Program {
        root: &Command {
            flags: &XTASK_FLAGS,
            commands: &[&BUILD_HOLDING, &VALIDATE_HOLDING],
            ..Command::named("xtask", "Run the workspace's tasks")
        },
        usage: 2,
        exits: &[&OK, &USAGE],
    };
}

/// `cargo xtask`'s standard, of the kind a program of its own hands in: a
/// noun and a word of its own, and the common table without `--yes`.
const XTASK: Standard = Standard {
    program: "cargo xtask",
    top_level: &[],
    holding: &[],
    nouns: &["component"],
    verbs: &[VERBS],
    objects: &[],
    pairs: &[],
    words: &[WORDS, &["component"]],
    acronyms: ACRONYMS,
    abbreviations: ABBREVIATIONS,
    common_flags: &[
        CommonFlag {
            long: "verbose",
            short: Some(b'v'),
            value: None,
            global: true,
        },
        CommonFlag {
            long: "json",
            short: None,
            value: None,
            global: true,
        },
    ],
    project: "CONFIG",
    rehearsed: Rehearsed::Changing,
};

/// Verifies: CLI-001, CLI-002, CLI-003, CLI-004, CLI-006, CLI-010, CLI-014, CLI-020, CLI-021, CLI-022, CLI-030, CLI-035, CLI-036, CLI-037, CLI-038, CLI-060, CLI-070, CLI-082. Technique: partition. Oracle: specification.
/// Per check, trees breaking each rule it holds in each way the model can
/// express, and one that keeps every rule; each departure listed is one by
/// the rule's own statement in the book, and no other is. Every tree is
/// one the reader takes: it has no fault.
#[test]
fn every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_tree() {
    let conforming = &fixtures::CONFORMING;
    assert_eq!(faults(conforming), Vec::<String>::new());
    for check in CHECKS {
        let mut broken = BTreeSet::new();
        for (tree, expected) in check.breakers {
            assert_eq!(faults(tree), Vec::<String>::new(), "{}", check.statement);
            let mut found: Vec<String> = (check.found)(tree, &ATOMOS)
                .iter()
                .map(ToString::to_string)
                .collect();
            found.sort();
            assert_eq!(found, *expected, "{}", check.statement);
            broken.extend(
                found
                    .iter()
                    .filter_map(|one| one.split(' ').next())
                    .map(str::to_owned),
            );
        }
        let held: BTreeSet<String> = match check.class {
            // The model cannot hold the departure: nothing to break.
            Class::Construction(_) => BTreeSet::new(),
            Class::Positive | Class::Security(_) => check
                .verifies
                .iter()
                .map(|rule| (*rule).to_owned())
                .collect(),
        };
        assert_eq!(
            broken, held,
            "{}: every rule it holds broken",
            check.statement
        );
        assert_eq!(
            (check.found)(conforming, &ATOMOS),
            Vec::new(),
            "{}",
            check.statement
        );
    }
    assert_eq!(departures(conforming, &ATOMOS), Vec::new());
}

/// Verifies: CLI-082. Technique: exhaustive. Oracle: specification.
/// Every proper prefix of every command's word of the conforming tree, read
/// where the command stands, is refused as no command: the reader matches a
/// word whole, which is why CLI-082's check is construction; and the whole
/// word is taken.
#[test]
fn a_command_s_word_is_taken_only_whole() {
    let environment = Environment::default();
    let program = &fixtures::CONFORMING;
    let mut prefixes = 0;
    for node in nodes(program) {
        let Some((word, above)) = node.words.split_last() else {
            continue;
        };
        let mut given: Vec<OsString> = above.iter().map(OsString::from).collect();
        for cut in 1..word.len() {
            given.push(OsString::from(&word[..cut]));
            let refused = read(program, &given, &environment)
                .map(|_| ())
                .map_err(|error| error.refusal);
            assert!(
                matches!(refused, Err(Refusal::UnknownCommand { .. })),
                "{given:?}: {refused:?}"
            );
            given.pop();
            prefixes += 1;
        }
        given.push(OsString::from(*word));
        let whole = read(program, &given, &environment).map_err(|error| error.refusal);
        assert!(
            !matches!(whole, Err(Refusal::UnknownCommand { .. })),
            "{given:?}: {whole:?}"
        );
    }
    assert!(prefixes > 20, "{prefixes} prefixes read");
}

/// Verifies: CLI-001, CLI-002, CLI-003, CLI-004, CLI-038. Technique:
/// partition (one tree, two programs' standards). Oracle: specification.
/// A subject begins with the program's words, and a tree is held to the
/// lists of the standard it is handed: `cargo xtask`'s noun and word, and
/// its table without `--yes`, keep the rules there and break them under
/// `atomos`'s.
#[test]
fn a_tree_is_held_to_the_lists_of_the_standard_it_is_handed() {
    assert_eq!(departures(&fixtures::XTASK, &XTASK), Vec::new());
    let said: Vec<String> = departures(&fixtures::XTASK, &ATOMOS)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said,
        [
            "CLI-003 atomos component",
            "CLI-004 atomos component",
            "CLI-038 atomos --yes",
        ]
    );
    let in_three_deep: Vec<String> = departures(&fixtures::THREE_DEEP, &XTASK)
        .iter()
        .filter(|departure| departure.rule == "CLI-001")
        .map(ToString::to_string)
        .collect();
    assert_eq!(in_three_deep, ["CLI-001 cargo xtask key rotate recovery"]);
}

/// Verifies: CLI-002, CLI-003, CLI-010, CLI-060. Technique: partition (a
/// top-level verb that holds the things it acts on, under a standard that
/// lists it so and one that does not). Oracle: specification (the part on
/// `cargo xtask`: beneath such a verb a word is a noun, and the verb is
/// the top-level verb's, which says whether the command changes state).
#[test]
fn a_top_level_verb_holds_its_things_by_their_nouns() {
    static TOP_LEVEL_HOLDING: &[Verb] = &[
        Verb {
            word: "build",
            changes: true,
        },
        Verb {
            word: "validate",
            changes: false,
        },
    ];
    let holding = Standard {
        top_level: TOP_LEVEL_HOLDING,
        holding: &["build", "validate"],
        ..XTASK
    };
    let said = |standard: &Standard| -> Vec<String> {
        let mut said: Vec<String> = departures(&fixtures::HOLDING, standard)
            .iter()
            .map(ToString::to_string)
            .collect();
        said.sort();
        said
    };
    // A verb that also runs alone changes state there too: it is held to
    // `--dry-run` as its leaves are.
    assert_eq!(
        said(&holding),
        [
            "CLI-060 cargo xtask build",
            "CLI-060 cargo xtask build component"
        ]
    );
    let mut unheld = said(&XTASK);
    unheld.retain(|said| said != "CLI-060 cargo xtask build");
    assert_eq!(
        unheld,
        [
            "CLI-003 cargo xtask build",
            "CLI-003 cargo xtask validate",
            "CLI-010 cargo xtask build component",
            "CLI-010 cargo xtask validate component",
            "CLI-060 cargo xtask build component",
            "CLI-060 cargo xtask validate component",
        ]
    );
}

/// Verifies: CLI-060. Technique: partition (a rehearsal of the command's
/// own, one from above, none). Oracle: specification. A global flag
/// reaches every command beneath, so a `--dry-run` declared above is the
/// command's own; the tree still departs from CLI-035 and CLI-038 there,
/// the table's rehearsal being no global flag.
#[test]
fn a_rehearsal_a_command_above_declares_global_is_taken() {
    assert_eq!(
        changing_without_rehearsal(&fixtures::REHEARSAL_ABOVE, &ATOMOS),
        Vec::new()
    );
    let said: Vec<String> = departures(&fixtures::REHEARSAL_ABOVE, &ATOMOS)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(said, ["CLI-035 --dry-run", "CLI-038 atomos --dry-run"]);
}

/// Verifies: CLI-060 as amended for `cargo xtask` (2026-12-29).
/// Technique: decision table -- the verb changes state or not, the command
/// reaches beyond its project or not, it rehearses or not. Oracle:
/// specification -- under [`Rehearsed::Beyond`] a command must rehearse
/// exactly where it acts beyond its project, whatever its verb; under the
/// book's [`Rehearsed::Changing`] the verb alone decides.
#[test]
fn a_standard_of_reach_asks_a_rehearsal_of_what_acts_beyond_its_project_alone() {
    let beyond = Standard {
        rehearsed: Rehearsed::Beyond,
        ..ATOMOS
    };
    let said = |program: &atomos_arguments::Program, standard: &Standard| -> Vec<String> {
        changing_without_rehearsal(program, standard)
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    // Changing verbs within the project need none.
    assert_eq!(
        said(&fixtures::CHANGING_WITHOUT_DRY_RUN, &beyond),
        Vec::<String>::new()
    );
    // A reading verb acting beyond needs one; a changing one beyond that
    // has it is taken.
    assert_eq!(
        said(&fixtures::BEYOND_WITHOUT_DRY_RUN, &beyond),
        ["CLI-060 atomos validate"]
    );
    // The book's standard reads the verbs alone: the collecting verb, no
    // verb of the lists, needs one; the reading verb beyond needs none.
    assert_eq!(
        said(&fixtures::BEYOND_WITHOUT_DRY_RUN, &ATOMOS),
        ["CLI-060 atomos cache collect"]
    );
}

/// Verifies: CLI-070. Technique: boundary. Oracle: specification. A
/// summary of 72 columns is one line, of 73 is not; the first letter a
/// capital, the last no full stop, one line.
#[test]
fn a_summary_is_one_capitalised_line_of_at_most_seventy_two_columns() {
    let widest = format!("B{}", "u".repeat(71));
    assert!(says_what_it_does(&widest));
    assert!(!says_what_it_does(&format!("{widest}d")));
    assert!(says_what_it_does("Build"));
    assert!(!says_what_it_does("build"));
    assert!(!says_what_it_does("Build."));
    assert!(!says_what_it_does("Build\nimages"));
    assert!(!says_what_it_does(""));
}

/// Verifies: STD-UNI-09. Technique: partition (one example per form).
/// Oracle: specification (decision 0279's debt-row form, `<rule>
/// <subject>`, draft, §5, and its class letters, §2).
#[test]
fn a_departure_is_said_as_its_rule_and_its_subject_and_a_class_by_its_letter() {
    let departure = Departure {
        rule: "CLI-022",
        subject: "cargo xtask vault set".to_owned(),
    };
    assert_eq!(departure.to_string(), "CLI-022 cargo xtask vault set");
    assert_eq!(Class::Positive.letter(), 'P');
    assert_eq!(Class::Construction("a reason").letter(), 'C');
    assert_eq!(Class::Security("a reason").letter(), 'S');
}

/// Verifies: CLI-004. Technique: partition (each kind of word). Oracle:
/// specification (CLI-004, whose form of a name the vocabulary's words
/// carry; a word in two kinds, or twice, would make the book's table
/// ambiguous).
#[test]
fn every_word_of_the_vocabulary_is_lower_case_ascii_once_in_order_and_of_one_kind() {
    let mut seen = BTreeSet::new();
    for kind in [WORDS, ACRONYMS, ABBREVIATIONS] {
        let mut sorted = kind.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, kind, "a kind's words, once each and in order");
        for word in kind {
            assert!(
                word.starts_with(|letter: char| letter.is_ascii_lowercase())
                    && word
                        .chars()
                        .all(|letter| letter.is_ascii_lowercase() || letter.is_ascii_digit()),
                "`{word}` is lower-case ASCII beginning with a letter"
            );
            assert!(seen.insert(*word), "`{word}` is of one kind");
        }
    }
}

/// The book's text.
fn book() -> String {
    std::fs::read_to_string(BOOK).expect("docs/cli/standard.md is readable")
}

/// Whether a cell of the book says yes or no.
fn yes(cell: &str) -> bool {
    match cell {
        "yes" => true,
        "no" => false,
        other => panic!("`{other}` says neither yes nor no"),
    }
}

/// Verifies: CLI-004, CLI-010, CLI-035, CLI-036, CLI-038, CLI-060.
/// Technique: partition (each shared table). Oracle: specification (the
/// book, the standard people read; each list here is its table's columns).
#[test]
fn the_book_s_shared_tables_are_the_ones_the_checks_hold_to() {
    let book = book();
    let verbs: Vec<(String, bool)> = table(&book, "| Verb |")
        .expect("the book has a table `| Verb |`")
        .iter()
        .map(|row| (row[0].clone(), yes(&row[1])))
        .collect();
    let held: Vec<(String, bool)> = VERBS
        .iter()
        .map(|verb| (verb.word.to_owned(), verb.changes))
        .collect();
    assert_eq!(verbs, held, "the verbs");
    let vocabulary: BTreeMap<String, Vec<String>> = table(&book, "| Kind |")
        .expect("the book has a table `| Kind |`")
        .into_iter()
        .map(|row| {
            let words = row[1]
                .split(", ")
                .map(|word| word.trim_matches('`').to_owned())
                .collect();
            (row[0].clone(), words)
        })
        .collect();
    let held: BTreeMap<String, Vec<String>> = [
        ("abbreviation", ABBREVIATIONS),
        ("acronym", ACRONYMS),
        ("word", WORDS),
    ]
    .into_iter()
    .map(|(kind, words)| {
        (
            kind.to_owned(),
            words.iter().map(|word| (*word).to_owned()).collect(),
        )
    })
    .collect();
    assert_eq!(vocabulary, held, "the vocabulary");
    let none = |cell: &str| (cell != "--").then(|| cell.to_owned());
    let flags: Vec<(String, Option<String>, Option<String>, bool)> = table(&book, "| Flag |")
        .expect("the book has a table `| Flag |`")
        .iter()
        .map(|row| {
            (
                row[0].clone(),
                none(&row[1]),
                none(&row[2]).map(|value| value.trim_matches(['<', '>']).to_owned()),
                yes(&row[3]),
            )
        })
        .collect();
    let held: Vec<(String, Option<String>, Option<String>, bool)> = COMMON_FLAGS
        .iter()
        .map(|flag| {
            (
                format!("--{}", flag.long),
                flag.short.map(|short| format!("-{}", char::from(short))),
                flag.value.map(str::to_owned),
                flag.global,
            )
        })
        .collect();
    assert_eq!(flags, held, "the common flags");
}

/// Verifies: CLI-002, CLI-003, CLI-020. Technique: model equality (the
/// top-level verbs, the nouns, the objects). Oracle: specification (the
/// book's tables of `atomos`, which the standard the checks are proved
/// under is, so that it cannot hold other lists than the book's).
#[test]
fn the_standard_the_checks_are_proved_under_is_atomos_s_as_the_book_has_it() {
    let book = book();
    let first = |header: &str| -> Vec<String> {
        table(&book, header)
            .unwrap_or_else(|| panic!("the book has a table `{header}`"))
            .into_iter()
            .map(|row| row[0].clone())
            .collect()
    };
    let top: Vec<(String, bool)> = table(&book, "| Top-level verb |")
        .expect("the book has a table `| Top-level verb |`")
        .iter()
        .map(|row| (row[0].clone(), yes(&row[1])))
        .collect();
    let held: Vec<(String, bool)> = ATOMOS
        .top_level
        .iter()
        .map(|verb| (verb.word.to_owned(), verb.changes))
        .collect();
    assert_eq!(top, held, "the top-level verbs");
    assert_eq!(first("| Noun |"), ATOMOS.nouns, "the nouns");
    let objects: Vec<String> = first("| Object |")
        .iter()
        .map(|object| object.trim_matches(['<', '>']).to_owned())
        .collect();
    assert_eq!(objects, ATOMOS.objects, "the objects");
}

/// Verifies: STD-UNI-09. Technique: partition (both ways). Oracle:
/// specification (the book's check column, which names `tree` for a rule
/// these checks hold, its class for a positive check and a security
/// invariant's reason).
#[test]
fn every_rule_the_book_holds_by_the_tree_is_a_check_s_and_every_check_s_is_the_book_s() {
    let rules = rules(&book()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held: BTreeSet<String> = CHECKS
        .iter()
        .flat_map(|check| check.verifies.iter().map(|rule| (*rule).to_owned()))
        .collect();
    let by_tree: BTreeSet<String> = rules
        .iter()
        .filter(|(_, check)| check.starts_with("tree"))
        .map(|(rule, _)| rule.clone())
        .collect();
    assert_eq!(by_tree, held, "the rules the book holds by `tree`");
    for check in CHECKS {
        for rule in check.verifies {
            let said = match check.class {
                Class::Positive => "tree (P)".to_owned(),
                Class::Construction(_) => "tree".to_owned(),
                Class::Security(reason) => format!("tree (S): {reason}"),
            };
            assert!(
                rules[*rule].starts_with(&said),
                "{rule}: the book says `{}`, the check is `{said}`",
                rules[*rule]
            );
        }
    }
}

/// Verifies: STD-UNI-09. Technique: partition (the header's comments, a
/// blank line, rows; a list of no row). Oracle: specification (decision
/// 0279 §5's debt row: its identifier, then the departure).
#[test]
fn a_gaps_list_names_the_departure_of_each_row() {
    let header = "# Exceptions: where it departs.\n# kind: exceptions\n\
                  # columns:\tid\tdeparture\tdecision\twhy\n";
    let text = format!(
        "{header}\n\
         cli-gap-001\tCLI-002 atomos completions\tQ-501\tuntil: 2027-01-31\trow: M3.44\ta plural\n\
         cli-gap-002\tCLI-060 atomos build\tQ-501\tuntil: 2027-01-31\trow: M3.44\twhy\n"
    );
    assert_eq!(
        listed(&text, "cli-gap-"),
        Ok(vec![
            "CLI-002 atomos completions".to_owned(),
            "CLI-060 atomos build".to_owned()
        ])
    );
    assert_eq!(listed(header, "cli-gap-"), Ok(Vec::new()));
}

/// Verifies: STD-UNI-09, the gaps list read whole or refused. Technique:
/// partition -- a header of other columns, a line of no row, a row that is
/// no debt, an identifier of another form, one given twice. Oracle:
/// specification (the list's declaration and CONTRIBUTING §10's debts).
#[test]
fn a_gaps_list_out_of_its_form_is_refused_by_its_line() {
    let header = "# kind: exceptions\n# columns:\tid\tdeparture\tdecision\twhy\n";
    let row = |id: &str| format!("{id}\tCLI-002 a b\tQ-501\tuntil: 2027-01-31\trow: M3.44\twhy\n");
    assert!(matches!(
        listed("# kind: exceptions\n# columns:\tid\twhy\n", "cli-gap-"),
        Err(Unlisted::Undeclared(_))
    ));
    assert!(matches!(
        listed(&format!("{header}cli-gap-001\tCLI-002 a b\n"), "cli-gap-"),
        Err(Unlisted::Misread { line: 3, .. })
    ));
    assert_eq!(
        listed(
            &format!("{header}cli-gap-001\tCLI-002 a b\tQ-501\twhy\n"),
            "cli-gap-"
        ),
        Err(Unlisted::Undated(3))
    );
    for id in ["xtask-gap-001", "cli-gap-01", "cli-gap-0a1"] {
        assert!(
            matches!(
                listed(&format!("{header}{}", row(id)), "cli-gap-"),
                Err(Unlisted::Identifier { line: 3, .. })
            ),
            "{id}"
        );
    }
    assert_eq!(
        listed(
            &format!("{header}{}{}", row("cli-gap-001"), row("cli-gap-001")),
            "cli-gap-"
        )
        .map_err(|unlisted| unlisted.to_string()),
        Err("line 4: a row's identifier is `cli-gap-<nnn>`, its own, not `cli-gap-001`".to_owned())
    );
}

/// Verifies: STD-UNI-09. Technique: partition (a departure of a check, one
/// of no check). Oracle: specification (Q-501's rule, word for word in the
/// book -- no row is added after it is created -- and CLI-060's check, whose
/// statement says what to build).
#[test]
fn a_new_departure_is_refused_by_its_rule_its_subject_and_what_to_build_never_by_a_row() {
    let departure = Departure {
        rule: "CLI-060",
        subject: "cargo xtask key create".to_owned(),
    };
    let stray = Departure {
        rule: "CLI-999",
        subject: "cargo xtask".to_owned(),
    };
    let said = refused(&[&departure, &stray]);
    let rehearsal = CHECKS
        .iter()
        .find(|check| check.verifies == ["CLI-060"])
        .map(|check| check.statement)
        .expect("CLI-060 has a check");
    assert!(
        said.ends_with(&format!(
            "\nCLI-060 cargo xtask key create: build it so that {rehearsal}\n\
             CLI-999 cargo xtask: build it so that "
        )),
        "{said}"
    );
    assert!(said.contains("no row is added after it is created (Q-501)"));
    assert!(
        !said.contains('\t') && !said.contains("-gap-"),
        "no row to add: {said}"
    );
}
