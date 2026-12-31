// SPDX-License-Identifier: Apache-2.0

//! The emergency sheet and the cold-start card, from the outside (roadmap
//! M18.28): the papers' file of PDF written before the recovery key's words
//! are shown, holding none of them, its print recorded and said outdated
//! where the project no longer is what it says, and a renamed project
//! recovered with the same paper. Apart from the rest of `atomos admin`'s
//! tests so that each file stays within CONTRIBUTING.md 5d rule 10's 3,000
//! lines.

use std::path::Path;

use crate::common::founding::{admits, files_of, founded, project_with};
use crate::common::{self, PHRASE, Workspace, opened, run, run_as, says_whole};
use crate::{key_of, opens, printed_words, recovered, recovery_scope};

/// The lines of the papers' file `at`, read back by the one reader of
/// PDF, page after page.
fn papers_at(at: &Path) -> Vec<String> {
    use atomos_pdf_write::reopen::Reopen as _;

    let bytes = std::fs::read(at).expect("written");
    let document = atomos_pdf_write::reopen::OWN
        .open(bytes.into())
        .expect("a file of PDF");
    atomos_pdf_write::text::lines(&document)
        .expect("pages of text")
        .concat()
}

/// The strings of the document information of the papers' file `at` --
/// its `/Title`, `/Creator`, `/Producer` and dates, what a reader shows of
/// the file beside its pages -- read through the trailer's `/Info` by the
/// one reader of PDF, as text: a string that begins with the byte order
/// mark as UTF-16BE, any other as the bytes of `PDFDocEncoding`, which agree
/// with ASCII (ISO 32000-2 section 7.9.2.2).
fn information_of(at: &Path) -> Vec<String> {
    use atomos_pdf_write::object::{Object, Reference, read_indirect};
    use atomos_pdf_write::reopen::Reopen as _;

    let bytes = std::fs::read(at).expect("written");
    let document = atomos_pdf_write::reopen::OWN
        .open(bytes.into())
        .expect("a file of PDF");
    let info = document
        .cross_reference()
        .trailer()
        .expect("a trailer")
        .reference(b"Info")
        .expect("the document information");
    let info =
        read_indirect(document.cross_reference(), Reference::new(info.number)).expect("it reads");
    info.dictionary()
        .expect("a dictionary")
        .entries()
        .filter_map(|(_, value)| match value {
            Object::String(string) => Some(string.as_bytes().to_vec()),
            _ => None,
        })
        .map(|bytes| match bytes.strip_prefix(&[0xFE, 0xFF]) {
            Some(utf16) => String::from_utf16_lossy(
                &utf16
                    .chunks(2)
                    .map(|pair| u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))
                    .collect::<Vec<_>>(),
            ),
            None => bytes.iter().copied().map(char::from).collect(),
        })
        .collect()
}

/// That the papers' file `sheet` is a file of PDF that holds none of the
/// `words` shown -- no two of them side by side, as words of English stand
/// alone in any prose: not in the text of its pages, not in its document
/// information (deflated in an object stream, so read through the reader),
/// and not in the file's bytes as they lie on the disk; and its nine rows
/// of three numbered boxes are empty, between the project and the
/// cold-start card.
fn holds_no_word(sheet: &Path, words: &str) {
    let written = std::fs::read(sheet).expect("written");
    assert!(written.starts_with(b"%PDF-"));
    let lines = papers_at(sheet);
    let text = lines.join(" ");
    let information = information_of(sheet);
    assert!(
        information
            .iter()
            .any(|said| said == "Emergency sheet of office"),
        "its title is read: {information:?}"
    );
    let words: Vec<&str> = words.split(' ').collect();
    for pair in words.windows(2) {
        let pair = pair.join(" ");
        assert!(!text.contains(&pair), "{pair:?} on the sheet: {text}");
        assert!(
            information.iter().all(|said| !said.contains(&pair)),
            "{pair:?} in the document information: {information:?}"
        );
        assert!(
            !written
                .windows(pair.len())
                .any(|bytes| bytes == pair.as_bytes()),
            "{pair:?} in the file's bytes"
        );
    }
    for said in [
        "Emergency sheet of office",
        "Name: office",
        "PROJECT RECOVERY KEY: opens office's machines and backups",
        "When everything was off: the cold-start card",
    ] {
        assert!(lines.iter().any(|line| line == said), "{said:?}: {lines:?}");
    }
    let rows: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("_________"))
        .collect();
    assert_eq!(rows.len(), 9, "{lines:?}");
    for row in rows {
        assert!(
            row.split_whitespace()
                .all(|cell| cell == "_________" || cell.bytes().all(|byte| byte.is_ascii_digit())),
            "{lines:?}"
        );
    }
}

/// Verifies: REQ-STATUS-39, REQ-STATUS-40. Technique: scenario. Oracle: specification.
#[test]
fn the_emergency_sheet_is_written_first_for_any_printer_holds_no_word_and_is_recorded() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = project_with("recovery-blank-sheet", "");
    founded(&at);
    let sheet = at.join("sheet.pdf");
    let sheet_text = sheet.display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--blank-sheet-output",
            &sheet_text,
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Emergency sheet written")
            && says_whole(&said, "now, on any printer, on A4 or Letter")
            && said.contains("Recovery key made"),
        "{said}"
    );
    // Written before the words are shown, so that they go onto it.
    assert!(
        said.find("Emergency sheet written") < said.find(common::recovery::SHOWN),
        "{said}"
    );
    let words = common::recovery::shown_words(&said).expect("the words shown");
    let made = key_of(&at, &words);
    assert!(opens(&at, made.key()));
    holds_no_word(&sheet, &words);
    let written = std::fs::read(&sheet).expect("written");
    let permissions = std::fs::metadata(&sheet)
        .expect("there")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(permissions, 0o644, "any printer may print it");
    // The print is recorded, signed by the administrator who printed it,
    // and the sheet says the project as it is: nothing said of it.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.contains("  printed:\n    - on: ")
            && project.contains("      by: ada\n")
            && project.contains("      name: office\n"),
        "{project}"
    );
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("emergency-sheet-outdated"), "{said}");
    // Her key renewed, the print is signed again by the new one: nothing
    // said of it still.
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("emergency-sheet-outdated"), "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    // The project renamed, the sheet names it no more: said by every
    // command that reads a machine.
    let renamed = project.replacen("name: office\n", "name: moved\n", 1);
    assert_ne!(renamed, project);
    std::fs::write(at.join("atomos.project.yaml"), &renamed).expect("renamed");
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(
        ok && said.contains("warning[emergency-sheet-outdated]")
            && says_whole(&said, "says the name office, and the project is moved"),
        "{said}"
    );
    std::fs::write(at.join("atomos.project.yaml"), &project).expect("put back");
    // Never over a file that is there: refused before anything is asked or
    // made, the sheet and every file as they were.
    let before = files_of(&at);
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--blank-sheet-output",
            &sheet_text,
        ],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("is there already") && !said.contains("Emergency sheet written"),
        "{said}"
    );
    assert_eq!(files_of(&at), before, "{said}");
    assert_eq!(std::fs::read(&sheet).expect("still there"), written);
}

/// Verifies: REQ-STATUS-40. Technique: scenario. Oracle: specification.
#[test]
fn a_print_edited_by_hand_is_not_signed_again_by_a_renewal() {
    // Oracle: decision 0060 as amended 2026-12-31: a renewal signs again
    // only the prints its printer's old key signed; one edited by hand in
    // their name stays not taken, and said -- no paper says what it does.
    let at = project_with("recovery-sheet-edited", "");
    founded(&at);
    let sheet = at.join("sheet.pdf").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--blank-sheet-output", &sheet],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    // The project renamed, and ada's print edited by hand to say so.
    let file = at.join("atomos.project.yaml");
    let project = std::fs::read_to_string(&file).expect("the project");
    let edited = project
        .replacen("name: office\n", "name: moved\n", 1)
        .replace("      name: office\n", "      name: moved\n");
    assert_eq!(edited.matches("name: moved\n").count(), 2, "{edited}");
    std::fs::write(&file, &edited).expect("edited");
    let not_taken = |said: &str| {
        said.contains("warning[emergency-sheet-outdated]")
            && says_whole(said, "by ada is not taken")
    };
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && not_taken(&said), "{said}");
    // Her key renewed: the edited print is not certified by the new key.
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && not_taken(&said), "{said}");
}

/// The prints of the emergency sheet the project at `at` records: the
/// lines of `recovery.printed` as its file says them, joined by line
/// breaks.
fn prints_of(at: &Path) -> String {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    project
        .lines()
        .skip_while(|line| *line != "  printed:")
        .take_while(|line| *line == "  printed:" || line.starts_with("    "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Verifies: REQ-STATUS-40. Technique: scenario. Oracle: specification.
#[test]
fn another_administrator_s_renewal_leaves_a_print_as_its_printer_signed_it() {
    // Oracle: decision 0060 as amended 2026-12-31: a renewal signs again
    // what its own person signed, and nothing of another's -- ada's print
    // stays hers, under her key, and taken.
    let at = project_with("recovery-sheet-another", "");
    founded(&at);
    let bert = at.join("bert/id_atomos");
    common::asks(&at, &bert, "bert", PHRASE);
    admits(&at, &bert, "bert");
    let sheet = at.join("sheet.pdf").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--blank-sheet-output", &sheet],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let before = prints_of(&at);
    assert!(
        before.contains("      by: ada") && before.contains("SSH SIGNATURE"),
        "{before}"
    );
    let (ok, said) = run_as(&at, &bert, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
    assert_eq!(prints_of(&at), before);
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("emergency-sheet-outdated"), "{said}");
}

#[test]
fn a_project_renamed_after_its_recovery_key_was_made_is_recovered_with_the_same_paper() {
    let at = Workspace::new("recovery-renamed");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--people=4",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let words = printed_words(&said);
    let scope = recovery_scope(&at);
    // The project renamed: its recovery key is derived under the scope its
    // block records, not under its name.
    let file = at.join("atomos.project.yaml");
    let project = std::fs::read_to_string(&file).expect("the project");
    let renamed = project.replacen(&format!("name: {scope}\n"), "name: moved\n", 1);
    assert_ne!(renamed, project);
    std::fs::write(&file, &renamed).expect("renamed");
    assert_eq!(recovery_scope(&at), scope);
    // Ada's key is lost; bert asks, and the paper admits him.
    std::fs::remove_file(common::administrator_key(&at)).expect("lost");
    let bert = at.join("bert/id_atomos");
    common::asks(&at, &bert, "bert", PHRASE);
    let (ok, said) = recovered(&at, (&bert, "bert"), "--right=full", &words);
    assert!(
        ok && said.contains("Administrator admitted by the recovery key"),
        "{said}"
    );
    assert!(opens(&at, &opened(&bert)));
    // Replaced, the new key is derived under the name the project has now,
    // and its emergency sheet, written first, is titled for it.
    let sheet = at.join("sheet.pdf");
    let (ok, said) = run_as(
        &at,
        &bert,
        &[
            "key",
            "rotate",
            "recovery",
            "--blank-sheet-output",
            &sheet.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Emergency sheet written") && said.contains("Recovery key replaced"),
        "{said}"
    );
    assert_eq!(recovery_scope(&at), "moved");
    let written = papers_at(&sheet).concat();
    assert!(
        written.contains("opens moved's machines")
            && !written.contains(&format!("opens {scope}'s")),
        "{written}"
    );
}
