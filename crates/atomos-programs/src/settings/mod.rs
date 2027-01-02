// SPDX-License-Identifier: Apache-2.0

//! The settings of atomos's programs, each declared once beside its
//! program (decision 0410), typed by atomos-preferences-model's
//! [`Definition`]: what the program reads its preferences by, what the
//! build's compiler holds a project's presets and locks to, what the
//! Settings and the commands show, and what the settings synchronisation's
//! claim is made from -- never a second list.
//!
//! A program's manifest says where it runs (`session` in
//! `[package.metadata.atomos]`, [`Program::session`]), which its settings
//! need: a program that declares settings says it, and a person's setting
//! belongs to a program that runs in a person's session, never to one that
//! runs outside every session (a system service, or a helper of one). The machine's settings are a closed list in code,
//! [`MACHINE`], each row naming its bound and the owner's decision that
//! admits it; a machine's setting declared outside it is refused. Both, and
//! each declaration's soundness, are [`refusals`]'s, which the table's
//! test asks of [`DECLARED`].
//!
//! The desktop's settings are declared beside the desktop shell's entry
//! ([`desktop`]); each app's come with its port of the own interface
//! library, the keyboard's and the time zone's with 03-yamlchoices, which
//! adds their rows to [`MACHINE`].
//!
//! ```
//! use atomos_programs::settings::{DECLARED, MACHINE, refusals};
//!
//! assert_eq!(refusals(DECLARED, MACHINE, &[], &[340]), []);
//! ```

use std::collections::BTreeSet;

use atomos_preferences_model::{Bound, DecidedBy, Definition, Unsound};

use crate::{Program, Role, SHELL, Session};

pub mod desktop;

/// A program's settings, declared.
#[derive(Debug, Clone, Copy)]
pub struct Declared {
    /// The program: where it runs, its manifest says ([`Program::session`]).
    pub program: &'static Program,
    /// Its settings.
    pub settings: &'static [Definition],
}

/// Every program's settings, in the table's order of programs.
pub const DECLARED: &[Declared] = &[Declared {
    program: &SHELL,
    settings: &desktop::SETTINGS,
}];

/// A machine's setting the owner admits (D-20261228-0305-9: "nur
/// Tastaturen, Zeitzonen"): its name, its bound and the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    /// The setting's name.
    pub name: &'static str,
    /// What bounds its values.
    pub bound: Bound,
    /// The owner's decision that admits it.
    pub decision: &'static str,
}

/// The machine's settings, a closed list: a further member is the owner's.
pub const MACHINE: &[Admitted] = &[];

/// The settings `program` declares: none where it declares none.
#[must_use]
pub fn of(program: &Program) -> &'static [Definition] {
    declared_in(DECLARED, program)
}

/// The settings `program` declares in `table`.
fn declared_in(table: &[Declared], program: &Program) -> &'static [Definition] {
    table
        .iter()
        .find(|declared| declared.program.name == program.name)
        .map_or(&[], |declared| declared.settings)
}

atomos_error::error! {
    /// What is wrong with a table of declarations.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A program's settings are declared twice.
        #[error("{program}'s settings are declared twice")]
        ProgramTwice {
            /// The program.
            program: &'static str,
        },
        /// A setting's name is declared twice by one program.
        #[error("{program} declares {setting} twice")]
        SettingTwice {
            /// The program.
            program: &'static str,
            /// The setting.
            setting: &'static str,
        },
        /// A declaration is unsound.
        #[error("{program}'s {setting}: {unsound}")]
        Unsound {
            /// The program.
            program: &'static str,
            /// The setting.
            setting: &'static str,
            /// What is wrong.
            unsound: Unsound,
        },
        /// An app is said to run outside every person's session.
        #[error("{program} is an app: it runs in a person's session")]
        AppOutside {
            /// The program.
            program: &'static str,
        },
        /// A program declares settings and its manifest does not say where it
        /// runs.
        #[error("{program} declares settings: its manifest says its `session`, persons or outside")]
        SessionUnsaid {
            /// The program.
            program: &'static str,
        },
        /// A person's setting of a program that runs outside every person's
        /// session.
        #[error("{program} runs outside every person's session: {setting} is no person's to set")]
        PersonOutside {
            /// The program.
            program: &'static str,
            /// The setting.
            setting: &'static str,
        },
        /// A machine's setting that is not on the closed list, or is there with
        /// another bound or decision.
        #[error("{program}'s {setting} is no machine's setting the owner admits")]
        MachineNotAdmitted {
            /// The program.
            program: &'static str,
            /// The setting.
            setting: &'static str,
        },
        /// A source names a measurement that is not in `docs/measurements`.
        #[error(
            "{program}'s {setting} cites measurement {number}, which docs/measurements does not hold"
        )]
        UnknownMeasurement {
            /// The program.
            program: &'static str,
            /// The setting.
            setting: &'static str,
            /// The measurement's number.
            number: u16,
        },
        /// A source names a decision that is not in `docs/decisions`.
        #[error("{program}'s {setting} cites decision {number}, which docs/decisions does not hold")]
        UnknownDecision {
            /// The program.
            program: &'static str,
            /// The setting.
            setting: &'static str,
            /// The decision's number.
            number: u16,
        },
    }
}

/// Everything wrong with `declared`, held to the closed list `admitted`,
/// to `measurements`, the numbers of `docs/measurements`, and to
/// `decisions`, the numbers of `docs/decisions`: none where the table is
/// sound.
#[must_use]
pub fn refusals(
    declared: &[Declared],
    admitted: &[Admitted],
    measurements: &[u16],
    decisions: &[u16],
) -> Vec<Refusal> {
    let mut refusals = Vec::new();
    let mut programs = BTreeSet::new();
    for row in declared {
        let program = row.program.name;
        if !programs.insert(program) {
            refusals.push(Refusal::ProgramTwice { program });
        }
        let session = row.program.session;
        if row.program.role == Role::App && session == Some(Session::Outside) {
            refusals.push(Refusal::AppOutside { program });
        }
        if session.is_none() && !row.settings.is_empty() {
            refusals.push(Refusal::SessionUnsaid { program });
        }
        let mut names = BTreeSet::new();
        for definition in row.settings {
            let setting = definition.name;
            if !names.insert(setting) {
                refusals.push(Refusal::SettingTwice { program, setting });
            }
            refusals.extend(
                definition
                    .faults()
                    .into_iter()
                    .map(|unsound| Refusal::Unsound {
                        program,
                        setting,
                        unsound,
                    }),
            );
            let source = match definition.decided_by {
                DecidedBy::Person(person) => {
                    if session == Some(Session::Outside) {
                        refusals.push(Refusal::PersonOutside { program, setting });
                    }
                    Some(person.source)
                }
                DecidedBy::Machine(machine) => {
                    let listed = Admitted {
                        name: setting,
                        bound: machine.bound,
                        decision: machine.admitted_by,
                    };
                    if !admitted.contains(&listed) {
                        refusals.push(Refusal::MachineNotAdmitted { program, setting });
                    }
                    None
                }
                DecidedBy::Product(product) => Some(product.source),
                DecidedBy::Project(_) => None,
            };
            if let Some(number) = source.and_then(atomos_preferences_model::Evidence::measured)
                && !measurements.contains(&number)
            {
                refusals.push(Refusal::UnknownMeasurement {
                    program,
                    setting,
                    number,
                });
            }
            if let Some(number) = source.and_then(atomos_preferences_model::Evidence::decided)
                && !decisions.contains(&number)
            {
                refusals.push(Refusal::UnknownDecision {
                    program,
                    setting,
                    number,
                });
            }
        }
    }
    refusals
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;
    use atomos_preferences_model::{
        Admission, Applies, Bound, Constant, DecidedBy, Definition, Evidence, Kind, Machine,
        Person, Product, Project, Serves, Stays, Travels, Unsound, Way,
    };

    use super::{
        Admitted, DECLARED, Declared, MACHINE, Refusal, declared_in, desktop, of, refusals,
    };
    use crate::{CALCULATOR, DYNDNS, Program, SHELL, Session};

    /// The Calculator, its manifest saying it runs in a person's session.
    static CALCULATOR_PERSONS: Program = Program {
        session: Some(Session::Persons),
        ..CALCULATOR
    };
    /// The Calculator, its manifest saying it runs outside every session.
    static CALCULATOR_OUTSIDE: Program = Program {
        session: Some(Session::Outside),
        ..CALCULATOR
    };
    /// The dynamic DNS service, its manifest saying it runs outside every
    /// session.
    static DYNDNS_OUTSIDE: Program = Program {
        session: Some(Session::Outside),
        ..DYNDNS
    };

    /// A person's setting, its initial value from `source`.
    const fn person(
        name: &'static str,
        source: Evidence,
        travels: Travels,
        executes: bool,
    ) -> Definition {
        Definition {
            name,
            kind: Kind::Text { length: 64 },
            summary: Message::new("A fixture's setting"),
            decided_by: DecidedBy::Person(Person {
                initial: Constant::Text(""),
                source,
                travels,
                serves: Serves::Way(Way::Work),
                admitted_by: Admission::Record("0410"),
                private: false,
                executes,
                command_only: None,
                offer: None,
            }),
            applies: Applies::Live,
        }
    }

    /// A machine's setting bound by `bound`, admitted by `decision`.
    const fn machine(name: &'static str, bound: Bound, decision: &'static str) -> Definition {
        Definition {
            name,
            kind: Kind::Text { length: 64 },
            summary: Message::new("A fixture's machine setting"),
            decided_by: DecidedBy::Machine(Machine {
                bound,
                admitted_by: decision,
            }),
            applies: Applies::Live,
        }
    }

    /// The fixture's closed list.
    static ADMITTED: [Admitted; 1] = [Admitted {
        name: "keyboard",
        bound: Bound::Offer("keyboards"),
        decision: "D-20261228-0305-9",
    }];

    /// A sound fixture: a person's setting of an app, the admitted
    /// machine's setting of a service.
    static SOUND_APP: [Definition; 1] = [person(
        "greeting",
        Evidence::measurement(35),
        Travels::Yes,
        false,
    )];
    /// The service's sound settings.
    static SOUND_SERVICE: [Definition; 3] = [
        machine("keyboard", Bound::Offer("keyboards"), "D-20261228-0305-9"),
        Definition {
            name: "strict",
            kind: Kind::Boolean,
            summary: Message::new("A fixture's standard"),
            decided_by: DecidedBy::Product(Product {
                standard: Constant::Boolean(true),
                source: Evidence::measurement(35),
                reason: "Measured.",
            }),
            applies: Applies::ProgramStart,
        },
        Definition {
            name: "channel",
            kind: Kind::Boolean,
            summary: Message::new("A fixture's project setting"),
            decided_by: DecidedBy::Project(Project { initial: None }),
            applies: Applies::MachineStart,
        },
    ];

    /// The table's breakers: a person's setting of a system service; a
    /// setting a program executes that travels; a machine's setting off the
    /// closed list, or with another bound or decision; an unknown
    /// measurement; a name twice; a program twice; an app said outside; a
    /// program with settings whose manifest does not say where it runs.
    static PERSON_OUTSIDE: [Definition; 1] = [person(
        "greeting",
        Evidence::gnome("50"),
        Travels::Yes,
        false,
    )];
    /// A setting a program executes, declared to travel.
    static EXECUTED_TRAVELS: [Definition; 1] = [person(
        "at_start",
        Evidence::gnome("50"),
        Travels::Yes,
        true,
    )];
    /// Machine settings off the list.
    static MACHINE_OFF: [Definition; 3] = [
        machine("host_name", Bound::Tzdata, "D-20261228-0305-9"),
        machine("keyboard", Bound::Tzdata, "D-20261228-0305-9"),
        machine("keyboard", Bound::Offer("keyboards"), "D-20261228-0320"),
    ];
    /// An unknown measurement.
    static UNMEASURED: [Definition; 1] = [person(
        "greeting",
        Evidence::measurement(9999),
        Travels::Yes,
        false,
    )];
    /// An unknown decision.
    static UNDECIDED: [Definition; 1] = [person(
        "greeting",
        Evidence::decision(9999),
        Travels::Yes,
        false,
    )];

    /// A sound table holds nothing wrong; the table of atomos's programs
    /// is sound, its measurements read from `docs/measurements`.
    ///
    /// Verifies: REQ-PREFERENCES-18. Technique: table test over every declaration. Oracle: specification; the directory `docs/measurements`.
    #[test]
    fn the_table_of_settings_is_sound() {
        let sound = [
            Declared {
                program: &CALCULATOR_PERSONS,
                settings: &SOUND_APP,
            },
            Declared {
                program: &DYNDNS_OUTSIDE,
                settings: &SOUND_SERVICE,
            },
        ];
        assert_eq!(refusals(&sound, &ADMITTED, &[35], &[]), []);
        let measurements = numbers("measurements");
        assert!(measurements.contains(&35));
        let decisions = numbers("decisions");
        assert!(decisions.contains(&340));
        assert_eq!(refusals(DECLARED, MACHINE, &measurements, &decisions), []);
        assert_eq!(of(&CALCULATOR), []);
        assert_eq!(of(&SHELL), desktop::SETTINGS);
        assert_eq!(
            machine("keyboard", Bound::Offer("keyboards"), "D-20261228-0305-9"),
            SOUND_SERVICE[0]
        );
        assert_eq!(declared_in(&sound, &DYNDNS), SOUND_SERVICE);
        assert_eq!(declared_in(&sound[..1], &DYNDNS), []);
    }

    /// The numbers of `docs/<directory>`, each a page's first four digits.
    fn numbers(directory: &str) -> Vec<u16> {
        let path = format!("{}/../../docs/{directory}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_dir(&path)
            .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)))
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.get(..4)?.parse().ok())
            .collect()
    }

    /// Each breaker of the table is refused, and only it.
    ///
    /// Verifies: REQ-PREFERENCES-18. Technique: partition, a breaker for each refusal. Oracle: specification.
    #[test]
    fn each_breaker_of_the_table_is_refused() {
        let row = |program, settings| Declared { program, settings };
        let cases: [(Vec<Declared>, Vec<Refusal>); 9] = [
            (
                vec![row(&DYNDNS_OUTSIDE, &PERSON_OUTSIDE)],
                vec![Refusal::PersonOutside {
                    program: "atomos-dyndns",
                    setting: "greeting",
                }],
            ),
            (
                vec![row(&CALCULATOR_PERSONS, &EXECUTED_TRAVELS)],
                vec![Refusal::Unsound {
                    program: "atomos-calculator",
                    setting: "at_start",
                    unsound: Unsound::Travels,
                }],
            ),
            (
                vec![row(&DYNDNS_OUTSIDE, &MACHINE_OFF)],
                vec![
                    Refusal::MachineNotAdmitted {
                        program: "atomos-dyndns",
                        setting: "host_name",
                    },
                    Refusal::MachineNotAdmitted {
                        program: "atomos-dyndns",
                        setting: "keyboard",
                    },
                    Refusal::SettingTwice {
                        program: "atomos-dyndns",
                        setting: "keyboard",
                    },
                    Refusal::MachineNotAdmitted {
                        program: "atomos-dyndns",
                        setting: "keyboard",
                    },
                ],
            ),
            (
                vec![row(&CALCULATOR_PERSONS, &UNMEASURED)],
                vec![Refusal::UnknownMeasurement {
                    program: "atomos-calculator",
                    setting: "greeting",
                    number: 9999,
                }],
            ),
            (
                vec![row(&CALCULATOR_PERSONS, &UNDECIDED)],
                vec![Refusal::UnknownDecision {
                    program: "atomos-calculator",
                    setting: "greeting",
                    number: 9999,
                }],
            ),
            (
                vec![
                    row(&CALCULATOR_PERSONS, &SOUND_APP),
                    row(&CALCULATOR_PERSONS, &SOUND_APP),
                ],
                vec![Refusal::ProgramTwice {
                    program: "atomos-calculator",
                }],
            ),
            (
                vec![row(&CALCULATOR_OUTSIDE, &[])],
                vec![Refusal::AppOutside {
                    program: "atomos-calculator",
                }],
            ),
            (
                vec![row(&CALCULATOR, &SOUND_APP)],
                vec![Refusal::SessionUnsaid {
                    program: "atomos-calculator",
                }],
            ),
            (vec![row(&DYNDNS, &[])], vec![]),
        ];
        for (table, expected) in cases {
            assert_eq!(refusals(&table, &ADMITTED, &[35], &[340]), expected);
        }
        let stays = Travels::No(Stays::DeviceFact("The panel's own resolution."));
        assert_eq!(
            person("scale", Evidence::gnome("50"), stays, false).faults(),
            []
        );
    }
}
