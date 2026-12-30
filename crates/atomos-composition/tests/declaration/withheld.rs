// SPDX-License-Identifier: Apache-2.0

//! What a refusal of a declaration withholds (C-SECRET-1,
//! D-20261225-0413-6; REQ-RESOURCE-85): a resource holds a configuration
//! file's content, a command's environment, a request's body, so a secret
//! written there -- or in the wrong place of one -- reaches whatever says a
//! refusal of its text, a message, the journal, the plane, unless the
//! refusal names the place, the kind it found and what was expected alone.
//! Every refusal of the term's reader, of a resource's and an effect's one
//! spelling and of the catalogue is provoked over drawn declarations, each
//! holding a drawn secret in its lines and, in turn, in the place of each of
//! its atoms.

use std::ops::Range;

use atomos_composition::key::{self, FactsRead, Unkeyed};
use atomos_composition::realise::{Nothing, Refusal};
use atomos_composition::realisers::Realisers;
use atomos_composition::resource::{Setting, Structured};
use atomos_composition::{
    Authentication, Catalogue, Effect, Method, Request, Resource, ResourceKind, Status,
};
use atomos_objects::HttpsUrl;
use atomos_testkit::withheld::{part_said, secret};
use proptest::prelude::{
    BoxedStrategy, Just, Strategy, any, prop, prop_assert, prop_oneof, proptest,
};
use proptest::test_runner::TestCaseError;

use super::instance::instance;
use super::kernel_settings::{module, parameter};
use super::{Lines, drawn_resources_of, line, line_texts, names, structured};

/// How a drawn text is spoiled, at one of its atoms, with the secret: each
/// a way the term's reader, a type's own reader or the one spelling refuses.
#[derive(Debug, Clone, Copy)]
enum Spoiling {
    /// The secret in the atom's place: a word, a number, a name, a path, a
    /// digest where it holds none.
    Instead,
    /// The secret as a list where the atom stands.
    Listed,
    /// The secret twice as a list where the atom stands.
    Paired,
    /// The secret quoted with a control character in it.
    Controlled,
    /// The secret quoted with an escape of neither `"` nor `\`.
    Escaped,
    /// The secret's quotation never closed.
    Unclosed,
    /// The secret quoted, though it is written bare.
    Quoted,
    /// The secret quoted, ending in a backslash, which no line may.
    Joined,
    /// The secret after the atom: a field more.
    Added,
    /// The atom gone: a field fewer, and the secret elsewhere.
    Dropped,
    /// The secret nested deeper than any list may.
    Nested,
    /// The secret after the whole text.
    Followed,
}

impl Spoiling {
    const EVERY: [Self; 12] = [
        Self::Instead,
        Self::Listed,
        Self::Paired,
        Self::Controlled,
        Self::Escaped,
        Self::Unclosed,
        Self::Quoted,
        Self::Joined,
        Self::Added,
        Self::Dropped,
        Self::Nested,
        Self::Followed,
    ];

    /// Whether every text so spoiled is refused, whatever atom it is
    /// spoiled at: the term's own syntax refuses it, or a quoted word's
    /// one spelling, which writes the secret bare.
    fn always_refused(self) -> bool {
        matches!(
            self,
            Self::Controlled
                | Self::Escaped
                | Self::Unclosed
                | Self::Quoted
                | Self::Nested
                | Self::Followed
        )
    }

    /// `written` spoiled at the atom `place` picks, with `secret`.
    /// `written` is a canonical term, which has an atom at least: its head.
    fn spoiled(self, written: &str, place: prop::sample::Index, secret: &str) -> String {
        let atom = place.get(&atoms(written)).clone();
        let (head, tail) = secret.split_at(secret.len() / 2);
        let (range, put) = match self {
            Self::Instead => (atom, secret.to_owned()),
            Self::Listed => (atom, format!("({secret})")),
            Self::Paired => (atom, format!("({secret} {secret})")),
            Self::Controlled => (atom, format!("\"{head}\u{7}{tail}\"")),
            Self::Escaped => (atom, format!("\"{head}\\n{tail}\"")),
            Self::Unclosed => (atom, format!("\"{secret}")),
            Self::Quoted => (atom, format!("\"{secret}\"")),
            Self::Joined => (atom, format!("\"{secret}\\\\\"")),
            Self::Added => (atom.end..atom.end, format!(" {secret}")),
            Self::Dropped => {
                let start = atom.start - usize::from(written[..atom.start].ends_with(' '));
                (start..atom.end, String::new())
            }
            Self::Nested => (
                atom,
                format!("{}{secret}{}", "(".repeat(49), ")".repeat(49)),
            ),
            Self::Followed => (written.len()..written.len(), format!(" {secret}")),
        };
        format!("{}{put}{}", &written[..range.start], &written[range.end..])
    }
}

/// The byte ranges of `text`'s atoms, a quoted one with its quotes: the
/// test's own reading of the term's grammar, apart from the crate's.
fn atoms(text: &str) -> Vec<Range<usize>> {
    let mut atoms = Vec::new();
    let mut characters = text.char_indices().peekable();
    while let Some((start, character)) = characters.next() {
        match character {
            '(' | ')' | ' ' | '\t' => {}
            '"' => {
                let mut end = text.len();
                while let Some((at, inside)) = characters.next() {
                    match inside {
                        '\\' => {
                            characters.next();
                        }
                        '"' => {
                            end = at + 1;
                            break;
                        }
                        _ => {}
                    }
                }
                atoms.push(start..end);
            }
            _ => {
                let mut end = text.len();
                while let Some(&(at, next)) = characters.peek() {
                    if matches!(next, '(' | ')' | ' ' | '\t' | '"') {
                        end = at;
                        break;
                    }
                    characters.next();
                }
                atoms.push(start..end);
            }
        }
    }
    atoms
}

/// Whether `refusal`, said as a message, a chain and by `Debug`, holds no
/// part of `secret`.
fn says_none_of(secret: &str, refusal: &dyn std::error::Error) -> Result<(), TestCaseError> {
    for said in [
        refusal.to_string(),
        atomos_error::said(refusal),
        format!("{refusal:?}"),
    ] {
        prop_assert!(
            part_said(secret, &said).is_none(),
            "a refusal says the secret: {said}"
        );
    }
    Ok(())
}

/// A secret, and the lines a drawn declaration holds: mostly the secret.
fn secret_lines() -> impl Strategy<Value = (String, Lines)> {
    secret().prop_map(|secret| {
        let held = line(&secret);
        let lines = prop_oneof![1 => line_texts(), 3 => Just(held)].boxed();
        (secret, lines)
    })
}

/// An effect of every kind whose every line is one of `lines`.
fn effects_of(lines: Lines) -> BoxedStrategy<Effect> {
    let bodies: BoxedStrategy<Structured> = structured(lines.clone()).boxed();
    prop_oneof![
        (names(), any::<[u8; 32]>())
            .prop_map(|(machine, image)| Effect::Publish { machine, image }),
        (
            lines.clone(),
            prop::sample::select(vec![Method::Get, Method::Post, Method::Delete]),
            prop::option::of(bodies),
            prop::option::of(lines),
            prop_oneof![
                Just(Authentication::None),
                names().prop_map(Authentication::Bearer),
                names().prop_map(Authentication::Basic),
            ],
        )
            .prop_map(|(summary, method, body, idempotency, authentication)| {
                Effect::Request(Request {
                    summary,
                    method,
                    url: HttpsUrl::read("https://a/b")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    body,
                    expected: Status::new(200)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    idempotency,
                    authentication,
                })
            }),
    ]
    .boxed()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-RESOURCE-85. Technique: property -- every kind of
    /// resource drawn with a secret in its lines, it and its catalogue's
    /// line spoiled at each of its atoms in turn, every way a reader
    /// refuses. Oracle: atomos-testkit's `withheld` -- no part of the
    /// secret said; and each spoiling of the syntax or the one spelling
    /// refused wherever it stands.
    #[test]
    fn a_refused_declaration_says_no_part_of_the_secret_it_holds(
        (secret, resource) in secret_lines().prop_flat_map(|(secret, lines)| {
            (Just(secret), drawn_resources_of(&lines))
        }),
        spoiling in prop::sample::select(Spoiling::EVERY.to_vec()),
        place in any::<prop::sample::Index>(),
    ) {
        let term = spoiling.spoiled(&resource.canonical(), place, &secret);
        match Resource::read(&term) {
            Err(refusal) => says_none_of(&secret, &refusal)?,
            Ok(_) => prop_assert!(!spoiling.always_refused(), "{term} is read"),
        }
        let line = format!("{}\t({secret}/b)", resource.canonical());
        let spoiled = spoiling.spoiled(&line, place, &secret);
        let catalogue = format!("atomos-catalogue\ndeclarations 1\n{spoiled}\n");
        match Catalogue::read(&catalogue) {
            Err(refusal) => says_none_of(&secret, &refusal)?,
            Ok(_) => prop_assert!(!spoiling.always_refused(), "{spoiled} is read"),
        }
    }

    /// Verifies: REQ-RESOURCE-85. Technique: property -- every kind of
    /// effect drawn with a secret in its lines (a publication has none: the
    /// spoiling alone puts the secret in it), spoiled at each of its atoms
    /// in turn. Oracle: atomos-testkit's `withheld`, and each spoiling of
    /// the syntax or the one spelling refused wherever it stands.
    #[test]
    fn a_refused_effect_says_no_part_of_the_secret_it_holds(
        (secret, effect) in secret_lines().prop_flat_map(|(secret, lines)| {
            (Just(secret), effects_of(lines))
        }),
        spoiling in prop::sample::select(Spoiling::EVERY.to_vec()),
        place in any::<prop::sample::Index>(),
    ) {
        let spoiled = spoiling.spoiled(&effect.canonical(), place, &secret);
        match Effect::read(&spoiled) {
            Err(refusal) => says_none_of(&secret, &refusal)?,
            Ok(_) => prop_assert!(!spoiling.always_refused(), "{spoiled} is read"),
        }
    }
    /// Verifies: REQ-RESOURCE-85. Technique: property -- every kind of
    /// resource drawn with a secret in its lines, realised and keyed as a
    /// set of another kind; two values of one parameter's key and of one
    /// module's options, the secret one of them; a blocked module beside
    /// the secret's options. Oracle: atomos-testkit's `withheld`, and each
    /// refusal the one provoked: the set's kind mixed, a file's one value
    /// of a key, a blocking no line says.
    #[test]
    fn a_refused_realisation_says_no_part_of_the_secret_it_holds(
        (secret, resource) in secret_lines().prop_flat_map(|(secret, lines)| {
            (Just(secret), drawn_resources_of(&lines))
        }),
    ) {
        let realisers = Realisers::built();
        let of = instance("a");
        let other = if resource.kind() == ResourceKind::Sysctl {
            ResourceKind::KernelModule
        } else {
            ResourceKind::Sysctl
        };
        let alone = std::slice::from_ref(&resource);
        let Err(refusal @ Refusal::Mixed { .. }) =
            realisers.realise_set(&of, other, alone, &mut Nothing)
        else {
            return Err(TestCaseError::fail("a set of another kind is not refused as mixed"));
        };
        says_none_of(&secret, &refusal)?;
        let Err(refusal @ Unkeyed::Mixed { .. }) =
            key::set(&of, other, alone, &FactsRead::new(), &mut Nothing)
        else {
            return Err(TestCaseError::fail("a set of another kind is not keyed as mixed"));
        };
        says_none_of(&secret, &refusal)?;
        for (kind, set) in [
            (
                ResourceKind::Sysctl,
                [parameter("kernel.sysrq", &secret), parameter("kernel.sysrq", "1")],
            ),
            (
                ResourceKind::KernelModule,
                [
                    module("zfs", Setting::Options(line(&secret))),
                    module("zfs", Setting::Options(line("a=1"))),
                ],
            ),
            (
                ResourceKind::KernelModule,
                [
                    module("zfs", Setting::Options(line(&secret))),
                    module("bonding", Setting::Block),
                ],
            ),
        ] {
            let Err(refusal @ Refusal::Unmet(_)) =
                realisers.realise_set(&of, kind, &set, &mut Nothing)
            else {
                return Err(TestCaseError::fail("a set no file says is not refused as unmet"));
            };
            says_none_of(&secret, &refusal)?;
        }
    }
}
