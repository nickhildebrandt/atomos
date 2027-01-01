// SPDX-License-Identifier: Apache-2.0

//! The base policy every image holds, before any program's part
//! (D-20261229-2247; [decision 0451] items 2 and 3; lsmchoice §6, §9): what
//! the kernel defines and the policy must name -- its classes and
//! permissions ([`classes`]), its initial security identifiers
//! ([`identifiers`]) --, what object managers in user space ask beside
//! ([`object_managers`]), the policy capabilities with their reasons
//! ([`capabilities`]), how the files of each file system atomos mounts are
//! labelled ([`file_systems`]), and the one user, the roles and the levels
//! every context is written with ([`users`], [`categories`]). Hand-written
//! after Bottlerocket's base in size, with no reference policy and none of
//! its macros: a Rust function is the macro, and each statement is printed
//! under the item of the base it is there for.
//!
//! Part 1 of 3 (04-selinuxbase1): the domains of systemd and its services
//! (05-selinuxbase2) and the policy compiled into every image and loaded
//! by PID 1 (06-selinuxbase3) follow; the categories' constraints are
//! 06-cilmls'. Until then the base compiles in the oracle's guest alone,
//! and no image ships it.
//!
//! [decision 0451]: ../../../../docs/decisions/0451-selinux-is-atomos-s-mandatory-access-control.md

pub mod capabilities;
pub mod categories;
pub mod classes;
pub mod file_systems;
pub mod identifiers;
pub mod object_managers;
pub mod users;

use atomos_selinux_policy::{
    Capability, Categories, Context, FileSystemPath, Invalid, Level, Name, NameList, NameSet,
    Phrase, Policy, Range, Reason, Statement,
};

use self::{
    classes::Class, file_systems::FileSystem, identifiers::Identifier, object_managers::Asked,
};

/// The base policy, each statement under the item of the base it is there
/// for.
///
/// # Errors
///
/// None the tests leave possible: every name, phrase and list it is made
/// of is a constant the model takes, as the base's golden holds
/// ([`Invalid`] would name the one it refused).
pub fn policy() -> Result<Policy, Invalid> {
    written(&TABLES)
}

/// What the base is written from: the words its statements are written
/// with, and each part's table.
#[derive(Debug, Clone, Copy)]
struct Tables<'a> {
    /// The words, the reasons of the parts no row gives among them.
    words: &'a Words<'a>,
    /// The kernel's commons, each with its permissions.
    commons: &'a [(&'a str, &'a [&'a str])],
    /// The kernel's classes, in its order.
    classes: &'a [Class],
    /// What object managers in user space ask beside.
    asked: &'a [Asked],
    /// The kernel's initial security identifiers, in its order.
    identifiers: &'a [Identifier],
    /// The policy capabilities turned on, each with its reason.
    capabilities: &'a [(Capability, &'a str)],
    /// The file systems atomos mounts.
    file_systems: &'a [FileSystem],
}

/// The base's own tables.
const TABLES: Tables<'static> = Tables {
    words: &WORDS,
    commons: &classes::COMMONS,
    classes: &classes::CLASSES,
    asked: &object_managers::ASKED,
    identifiers: &identifiers::IDENTIFIERS,
    capabilities: &capabilities::TURNED_ON,
    file_systems: &file_systems::FILE_SYSTEMS,
};

/// The words the base's statements are written with, as text, and the
/// reasons of the parts that no row of a table gives.
#[derive(Debug, Clone, Copy)]
struct Words<'a> {
    /// The reason of the kernel's classes and permissions.
    of_classes: &'a str,
    /// The reason of the initial identifiers' order.
    of_identifiers: &'a str,
    /// The reason of the user and the roles.
    of_users: &'a str,
    /// The reason of the categories' skeleton.
    of_categories: &'a str,
    /// The one user.
    user: &'a str,
    /// The processes' role.
    processes: &'a str,
    /// The objects' role.
    objects: &'a str,
    /// The one sensitivity.
    sensitivity: &'a str,
    /// How many categories there are.
    count: usize,
    /// The class and the permission of a file's lying on a file system.
    lying: (&'a str, &'a str),
    /// The type of a file that carries no label.
    unlabelled: &'a str,
    /// The root's type and the type of its upper layer.
    root_s: (&'a str, &'a str),
    /// The path a file system labelled by path is labelled at whole.
    root: &'a str,
}

/// The base's own words.
const WORDS: Words<'static> = Words {
    of_classes: classes::WHY,
    of_identifiers: identifiers::WHY,
    of_users: users::WHY,
    of_categories: categories::WHY,
    user: users::USER,
    processes: users::PROCESSES,
    objects: users::OBJECTS,
    sensitivity: categories::SENSITIVITY,
    count: categories::COUNT,
    lying: file_systems::LYING,
    unlabelled: file_systems::UNLABELLED_FILE,
    root_s: file_systems::ROOT_S_UPPER,
    root: file_systems::ROOT,
};

/// The words of [`Words`], each made the model's value once, so that no
/// part makes one again.
#[derive(Debug, Clone)]
struct Vocabulary {
    /// The reason of the kernel's classes and permissions.
    of_classes: Reason,
    /// The reason of the initial identifiers' order.
    of_identifiers: Reason,
    /// The reason of the user and the roles.
    of_users: Reason,
    /// The reason of the categories' skeleton.
    of_categories: Reason,
    /// The one user.
    user: Name,
    /// The processes' role.
    processes: Name,
    /// The objects' role.
    objects: Name,
    /// The one sensitivity.
    sensitivity: Name,
    /// The sensitivities' order: the one alone.
    sensitivities: NameList,
    /// The categories' order.
    categories: NameList,
    /// Every category, the first to the last.
    every_category: Categories,
    /// The level every context of the base is written at: the one
    /// sensitivity alone, no category.
    lowest: Level,
    /// The class of a file's lying on a file system.
    file_system_class: Name,
    /// Its one permission.
    associate: NameSet,
    /// The type of a file that carries no label.
    unlabelled: Name,
    /// The root's type.
    root_type: Name,
    /// The type of the root's upper layer.
    upper: Name,
    /// The path a file system labelled by path is labelled at whole.
    root: FileSystemPath,
}

impl Vocabulary {
    /// The words `words`, each made the model's value.
    fn new(words: &Words<'_>) -> Result<Self, Invalid> {
        let (sensitivity, sensitivities) = name(words.sensitivity).and_then(|sensitivity| {
            NameList::new([sensitivity.clone()]).map(|order| (sensitivity, order))
        })?;
        let (categories, every_category) = (0..words.count)
            .map(|number| name(&categories::category(number)))
            .collect::<Result<Vec<_>, _>>()
            .and_then(NameList::new)
            .and_then(|order| categories::run(&order).map(|run| (order, run)))?;
        Ok(Self {
            of_classes: item(words.of_classes)?,
            of_identifiers: item(words.of_identifiers)?,
            of_users: item(words.of_users)?,
            of_categories: item(words.of_categories)?,
            user: name(words.user)?,
            processes: name(words.processes)?,
            objects: name(words.objects)?,
            lowest: Level {
                sensitivity: sensitivity.clone(),
                categories: None,
            },
            sensitivity,
            sensitivities,
            categories,
            every_category,
            file_system_class: name(words.lying.0)?,
            associate: name(words.lying.1).and_then(|associate| NameSet::new([associate]))?,
            unlabelled: name(words.unlabelled)?,
            root_type: name(words.root_s.0)?,
            upper: name(words.root_s.1)?,
            root: FileSystemPath::new(words.root)?,
        })
    }
}

/// The base written from `tables`.
fn written(tables: &Tables<'_>) -> Result<Policy, Invalid> {
    let words = Vocabulary::new(tables.words)?;
    let mut policy = Policy::new();
    classes::added(
        &mut policy,
        &words,
        (tables.commons, tables.classes),
        tables.asked,
    )?;
    identifiers::added(&mut policy, &words, tables.identifiers)?;
    capabilities::added(&mut policy, tables.capabilities)?;
    file_systems::added(&mut policy, &words, tables.file_systems)?;
    users::added(&mut policy, &words);
    categories::added(&mut policy, &words);
    Ok(policy)
}

/// The reason of an item of the base: `the base: ` and `item`.
fn item(item: &str) -> Result<Reason, Invalid> {
    Phrase::new(item).map(Reason::Base)
}

/// The name `text`.
fn name(text: &str) -> Result<Name, Invalid> {
    Name::new(text)
}

/// The type `kind`, declared under `reason` with the role `role` holding
/// it -- the objects' role `object_r` too, which CIL, unlike the kernel's
/// policy language, has associated with each type a context names
/// (`secilc` 3.12.2 refuses a context whose role holds no type) -- and the
/// context of the one user, that role and that type, at the lowest level
/// alone.
fn declared(
    policy: &mut Policy,
    reason: &Reason,
    (role, kind): (&Name, &Name),
    words: &Vocabulary,
) -> Context {
    policy.insert(reason.clone(), Statement::Type(kind.clone()));
    policy.insert(
        reason.clone(),
        Statement::RoleType {
            role: role.clone(),
            kind: kind.clone(),
        },
    );
    Context {
        user: words.user.clone(),
        role: role.clone(),
        kind: kind.clone(),
        range: Range {
            low: words.lowest.clone(),
            high: words.lowest.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use atomos_selinux_policy::{Capability, Invalid};

    use super::classes::Class;
    use super::file_systems::{FileSystem, Labelled};
    use super::identifiers::Identifier;
    use super::{TABLES, Tables, Vocabulary, WORDS, Words, written};

    /// The refusal of `words`, if any.
    fn refused_of_the_words(words: &Words<'_>) -> Option<Invalid> {
        Vocabulary::new(words).err()
    }

    /// The model's refusal of a phrase holding `character`.
    const fn phrase_holding(character: char) -> Invalid {
        Invalid::TextCharacter {
            what: "a phrase",
            character,
        }
    }

    /// The model's refusal of the name `name`, which holds `character`.
    fn name_holding(name: &str, character: char) -> Invalid {
        Invalid::NameCharacter {
            name: name.to_owned(),
            character,
        }
    }

    /// Verifies: M4.327 (the base's reasons are phrases the model takes,
    /// and one it refuses is refused as itself). Technique: error guessing
    /// -- each reason of the words refused, each by another refusal.
    /// Oracle: specification -- `atomos-selinux-policy`'s refusal of it.
    #[test]
    fn each_reason_the_model_refuses_is_refused_by_the_words() {
        let cases = [
            (
                Words {
                    of_classes: "",
                    ..WORDS
                },
                Invalid::EmptyText("a phrase"),
            ),
            (
                Words {
                    of_identifiers: " the order",
                    ..WORDS
                },
                Invalid::PhraseBlank(" the order".to_owned()),
            ),
            (
                Words {
                    of_users: "the\tusers",
                    ..WORDS
                },
                phrase_holding('\t'),
            ),
            (
                Words {
                    of_categories: "the \"split\"",
                    ..WORDS
                },
                phrase_holding('"'),
            ),
        ];
        for (words, refusal) in cases {
            assert_eq!(refused_of_the_words(&words), Some(refusal));
        }
    }

    /// Verifies: M4.327 (the words of the base's contexts are names the
    /// model takes, and one it refuses is refused as itself). Technique:
    /// error guessing -- the user, each role and the sensitivity refused,
    /// and no category at all. Oracle: specification --
    /// `atomos-selinux-policy`'s refusal of it.
    #[test]
    fn each_word_of_a_context_the_model_refuses_is_refused_by_the_words() {
        let cases = [
            (
                Words {
                    user: "system u",
                    ..WORDS
                },
                name_holding("system u", ' '),
            ),
            (
                Words {
                    user: "or",
                    ..WORDS
                },
                Invalid::ReservedName("or".to_owned()),
            ),
            (
                Words {
                    processes: "",
                    ..WORDS
                },
                Invalid::EmptyName,
            ),
            (
                Words {
                    objects: "self",
                    ..WORDS
                },
                Invalid::ReservedName("self".to_owned()),
            ),
            (
                Words {
                    sensitivity: "0s",
                    ..WORDS
                },
                Invalid::NameStart("0s".to_owned()),
            ),
            (Words { count: 0, ..WORDS }, Invalid::EmptySet),
        ];
        for (words, refusal) in cases {
            assert_eq!(refused_of_the_words(&words), Some(refusal));
        }
    }

    /// Verifies: M4.327 (the words of the file systems' statements are
    /// names and a path the model takes, and one it refuses is refused as
    /// itself). Technique: error guessing -- the class and the permission
    /// of lying, the unlabelled file's type, the root's two types and the
    /// path refused. Oracle: specification -- `atomos-selinux-policy`'s
    /// refusal of it.
    #[test]
    fn each_word_of_a_file_system_the_model_refuses_is_refused_by_the_words() {
        let long = "t".repeat(2048);
        let cases = [
            (
                Words {
                    lying: ("1filesystem", "associate"),
                    ..WORDS
                },
                Invalid::NameStart("1filesystem".to_owned()),
            ),
            (
                Words {
                    lying: ("filesystem", "associ@te"),
                    ..WORDS
                },
                name_holding("associ@te", '@'),
            ),
            (
                Words {
                    unlabelled: "file.t",
                    ..WORDS
                },
                name_holding("file.t", '.'),
            ),
            (
                Words {
                    root_s: ("_overlay", "tmpfs_t"),
                    ..WORDS
                },
                Invalid::NameStart("_overlay".to_owned()),
            ),
            (
                Words {
                    root_s: ("overlay_t", &long),
                    ..WORDS
                },
                Invalid::NameLength(2048),
            ),
            (
                Words {
                    root: "root",
                    ..WORDS
                },
                Invalid::Relative("root".to_owned()),
            ),
        ];
        for (words, refusal) in cases {
            assert_eq!(refused_of_the_words(&words), Some(refusal));
        }
    }

    /// Verifies: M4.327 (a part that refuses a name refuses the whole
    /// base). Technique: error guessing -- the words and then each part's
    /// table given one refused name. Oracle: specification -- that name's
    /// refusal, as the part's own test holds it.
    #[test]
    fn a_part_that_refuses_a_name_refuses_the_base() {
        let words = Words {
            user: "1user",
            ..WORDS
        };
        let start = |name: &str| Invalid::NameStart(name.to_owned());
        let cases: [(Tables<'_>, Invalid); 5] = [
            (
                Tables {
                    words: &words,
                    ..TABLES
                },
                start("1user"),
            ),
            (
                Tables {
                    classes: &[Class {
                        name: "2class",
                        common: None,
                        permissions: &[],
                    }],
                    ..TABLES
                },
                start("2class"),
            ),
            (
                Tables {
                    identifiers: &[Identifier {
                        name: "3kernel",
                        context: None,
                        why: "",
                    }],
                    ..TABLES
                },
                start("3kernel"),
            ),
            (
                Tables {
                    capabilities: &[(Capability::MemfdClass, "memfd_class: \"\"")],
                    ..TABLES
                },
                phrase_holding('"'),
            ),
            (
                Tables {
                    file_systems: &[FileSystem {
                        name: "proc",
                        labelled: Labelled::Path,
                        kind: "4proc_t",
                        made: false,
                        why: "the processes",
                    }],
                    ..TABLES
                },
                start("4proc_t"),
            ),
        ];
        for (tables, refusal) in cases {
            assert_eq!(written(&tables).err(), Some(refusal));
        }
        assert!(written(&TABLES).is_ok());
    }
}
