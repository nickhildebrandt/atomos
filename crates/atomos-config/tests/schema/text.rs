// SPDX-License-Identifier: Apache-2.0

//! The fields of text: a private key or a token written among the words of
//! a description, a title, a duty or a reason is refused at its line by its
//! kind, and nothing of it is said.

use atomos_config::error::{Error, Invalid};
use atomos_config::project;
use atomos_config::schema::text::TextField;
use atomos_testkit::withheld::{Pasted, pasted};

use crate::common::projects::{FILE, on, project_of};

/// How a secret is written into a field: on its line, or as a block of
/// lines, as a file holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// On the field's line, in double quotes.
    Line,
    /// A literal block, `|`, its lines below the field's.
    Block,
}

/// Each secret of the one partition, with the ways it is written: a key
/// on one line and as a block, a token among words on one line.
fn secrets() -> Vec<(Pasted, Vec<Way>)> {
    pasted()
        .into_iter()
        .map(|secret| {
            let ways = if secret.block {
                vec![Way::Line, Way::Block]
            } else {
                vec![Way::Line]
            };
            (secret, ways)
        })
        .collect()
}

/// Where a field of text is written: a project's blocks and the machine's
/// file with `value` written into the field, and the file and line of the
/// field.
struct Placed {
    blocks: String,
    machine: String,
    file: &'static str,
    line: u64,
}

/// `lines` written as the value of the key `key` at `indent`: on its line
/// in double quotes, joined by spaces, or as a literal block below it.
fn valued(indent: usize, key: &str, lines: &[String], written: Way) -> String {
    let at = " ".repeat(indent);
    match written {
        Way::Line => format!("{at}{key}: {:?}\n", lines.join(" ")),
        Way::Block => {
            let block: Vec<String> = lines.iter().map(|line| format!("{at}  {line}\n")).collect();
            format!("{at}{key}: |\n{}", block.concat())
        }
    }
}

/// `field`, and the other place it is written where it has two, with
/// `lines` written into it.
fn placed(field: TextField, lines: &[String], written: Way) -> Vec<Placed> {
    let project = |blocks: String, line| Placed {
        blocks,
        machine: String::new(),
        file: project::FILE,
        line,
    };
    let machine = |machine: String, line| Placed {
        blocks: String::new(),
        machine,
        file: FILE,
        line,
    };
    match field {
        TextField::Description => vec![
            machine(valued(0, "description", lines, written), 1),
            project(valued(0, "description", lines, written), 1),
        ],
        TextField::Organisation => vec![project(valued(0, "organisation", lines, written), 1)],
        TextField::Title => vec![project(valued(0, "title", lines, written), 1)],
        TextField::Duty => vec![project(
            format!(
                "emergency_contacts:\n  - phone: \"+49 30 1234567\"\n{}",
                valued(4, "duty", lines, written)
            ),
            3,
        )],
        TextField::RoleDescription => vec![project(
            format!(
                "roles:\n  - name: household\n{}",
                valued(4, "description", lines, written)
            ),
            3,
        )],
        TextField::Acknowledgement => vec![
            machine(
                format!(
                    "acknowledge:\n  - warning: data-without-backup\n{}",
                    valued(4, "because", lines, written)
                ),
                3,
            ),
            project(
                format!(
                    "acknowledge:\n  - warning: unlock-key-without-escrow\n{}",
                    valued(4, "because", lines, written)
                ),
                3,
            ),
        ],
        TextField::Allowance => vec![project(
            format!(
                "allowances:\n  - name: example.org\n{}",
                valued(4, "because", lines, written)
            ),
            3,
        )],
        // Its reason is signed with the use it confirms: the recovery's own
        // tests write it (`schema::recovery`).
        TextField::Confirmation => Vec::new(),
    }
}

/// What reading `placed` says: its refusal, as the error and as a person
/// sees it, every line read from the files' texts.
fn refused_where(placed: &Placed) -> Option<(Invalid, String)> {
    let error = on(&placed.blocks, &placed.machine).err()?;
    let project_text = project_of(&placed.blocks);
    let source = |file: &str| {
        if file == project::FILE {
            Some(project_text.clone())
        } else {
            Some(placed.machine.clone())
        }
    };
    let mut said = format!("{}\n", atomos_error::said(&error));
    for diagnostic in error.diagnostics() {
        said.push_str(&diagnostic.rendered(&source).laid_out(None).join("\n"));
        said.push('\n');
    }
    match error {
        Error::Invalid(invalid) => Some((*invalid, said)),
        other => panic!("refused otherwise:\n{}", atomos_error::said(&other)),
    }
}

/// Verifies: REQ-CONFIG-734. Technique: partition -- every field of text,
/// every form of a key on one line and as a block, every form of a token
/// among words. Oracle: specification -- refused at the field's line,
/// its kind named and nothing of it -- and differential: two secrets of
/// one kind and one length that differ in every byte of their bodies draw
/// byte-identical refusals, header, line, `found:` and help.
#[test]
fn a_secret_in_a_field_of_text_is_refused_at_its_line_by_its_kind_and_never_said() {
    let mut fields = 0;
    for field in TextField::ALL {
        for (secret, ways) in secrets() {
            for written in ways {
                let pairs = placed(field, &secret.lines, written)
                    .into_iter()
                    .zip(placed(field, &secret.twin, written));
                for (one, two) in pairs {
                    fields += 1;
                    let case = format!(
                        "{} {written:?} in {} of {}",
                        secret.kind,
                        field.word(),
                        one.file
                    );
                    let (invalid, said) =
                        refused_where(&one).unwrap_or_else(|| panic!("taken: {case}"));
                    assert_eq!(invalid.field, field.word(), "{case}");
                    assert_eq!(invalid.path, one.file, "{case}");
                    assert_eq!(invalid.location.line, one.line, "{case}");
                    assert_eq!(invalid.found, secret.kind, "{case}");
                    assert!(invalid.problem.starts_with("this holds a "), "{case}");
                    assert_eq!(invalid.expected, field.expected(), "{case}");
                    assert!(!said.contains(&secret.part), "{case}:\n{said}");
                    let (_, other_said) =
                        refused_where(&two).unwrap_or_else(|| panic!("taken: {case}"));
                    assert_eq!(said, other_said, "{case}");
                }
            }
        }
    }
    // Every field written but the recovery's confirmation, whose test is its
    // own: nine places, three keys two ways and seven tokens.
    assert_eq!(fields, 9 * (3 * 2 + 7));
}

/// Verifies: REQ-CONFIG-734. Technique: example of each kind. Oracle:
/// specification -- a private key's refusal says the key is in the file,
/// to be made anew, and a token's that it is to be revoked; neither points
/// anywhere in the project to keep it.
#[test]
fn a_key_s_refusal_says_to_make_a_new_pair_and_a_token_s_to_revoke_it() {
    let every = pasted();
    let key = &every[0].lines;
    let (invalid, _) =
        refused_where(&placed(TextField::Title, key, Way::Line).remove(0)).expect("refused");
    assert_eq!(invalid.problem, "this holds a private key");
    assert_eq!(
        invalid.remedy,
        "the key is now in this file: treat it as compromised and make a new pair; your shell's \
         history may hold it too"
    );
    let token = &every[3].lines;
    let (invalid, _) =
        refused_where(&placed(TextField::Title, token, Way::Line).remove(0)).expect("refused");
    assert_eq!(invalid.problem, "this holds a token");
    assert_eq!(
        invalid.remedy,
        "the token is now in this file: revoke it where it was issued and make a new one; your \
         shell's history may hold it too"
    );
}

/// Verifies: REQ-CONFIG-734. Technique: partition of words that name a
/// secret and hold none, in every field of text. Oracle: specification --
/// the judgements' own rule: the words, a prefix alone and a public key
/// are no secret, and nothing refuses them as one.
#[test]
fn a_field_that_names_a_private_key_or_a_token_and_holds_none_is_taken() {
    for words in [
        "Keeps the private key of the signing token safe",
        "The GitHub token and the AWS access key live in the vault",
        "Prefixes like ghp_ and AKIA are no token alone",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUseAnywhereReal",
    ] {
        for field in TextField::ALL {
            for place in placed(field, &[words.to_owned()], Way::Line) {
                // An acknowledgement of a finding the test's machine does
                // not raise may be refused for that: never for a secret.
                if let Err(error) = on(&place.blocks, &place.machine) {
                    assert!(
                        !atomos_error::said(&error).contains("this holds a"),
                        "{words:?} in {}: {}",
                        field.word(),
                        atomos_error::said(&error)
                    );
                }
                if !matches!(field, TextField::Acknowledgement) {
                    assert!(
                        on(&place.blocks, &place.machine).is_ok(),
                        "{words:?} in {}",
                        field.word()
                    );
                }
            }
        }
    }
}
