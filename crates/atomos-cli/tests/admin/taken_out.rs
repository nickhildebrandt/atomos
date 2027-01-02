// SPDX-License-Identifier: Apache-2.0

//! The record of the keys taken out on a computer, from the outside
//! (acceptnamed): taken away, it is said and no removal is forgotten, and a
//! key it keeps -- the recovery key a rotation replaced among them -- is
//! given the vault back only by its holder's name typed at a terminal.

use std::path::Path;

use crate::common::founding::{admits, founded, project_with};
use crate::common::{PHRASE, Workspace, asks, every_file, opened, run, run_as, says_whole};
use crate::{
    as_committed_in, built_to_its_init_as, committed, key_of, opens, reached_its_init, vaulted_gw,
};

/// Verifies: REQ-VAULT-368 and REQ-VAULT-373 as amended by acceptnamed --
/// the record of the keys taken out, taken away, is said and never read as
/// no key taken out -- and the independent reviews' finding 1 (the
/// coordinator's ruling, 2027-01-01 14:30; the interdiff's decision 1): the
/// revert after a deleted record. Technique: realuse-r35's story again, an
/// entry carl writes after the removal, the record on carl's computer taken
/// away before ada's revert arrives; the build, and the acceptance and the
/// restore a script would run, beside the vault in step and after the
/// revert, which lacks the entry, and the acceptance once ada reverts again
/// -- the interdiff review's whole story, ending refused. Oracle: the build
/// in step refused, stopping at the vault, naming the record taken away and
/// its ways out, and after the revert naming both commands; every
/// acceptance and restore under `--yes` or with nobody at a terminal
/// refused, asking first for the record's name -- after the revert the
/// acceptance naming ada, as the project's file names her key now -- and no
/// file written. Breakers: the record taken away read as no key, as cut 8
/// read it, or its sentence made a warning -- carl's build went on past the
/// vault (asserted as not reaching its init, in step and after the revert);
/// an acceptance in step, or a restore after the revert, that wrote the
/// record anew asking nothing (the block as first built, and as fix round 1
/// left the restore) -- ada's revert laid again was given the vault back
/// under `--yes vault accept`.
#[test]
fn a_record_of_the_keys_taken_out_taken_away_is_said_and_no_removal_is_forgotten() {
    let ada_s = vaulted_gw("record-taken-away");
    let ada = founded(&ada_s);
    let carl = ada_s.join("carl/id_atomos");
    asks(&ada_s, &carl, "carl", PHRASE);
    admits(&ada_s, &carl, "carl");
    let before = committed(&ada_s);
    let carl_s = Workspace::new("record-taken-away-carl");
    as_committed_in(&carl_s, &before);
    let (ok, said) = run_as(&carl_s, &carl, &["admin", "remove", "ada"], &[PHRASE]);
    assert!(ok, "{said}");
    // An entry carl writes after: the revert lacks it, and is restorable.
    let arguments = ["vault", "set", "late", "--file", "-"];
    let (ok, said) = run_as(&carl_s, &carl, &arguments, &[PHRASE, "x"]);
    assert!(ok, "{said}");
    let record = carl_s.join("atomos.project.keys/atomos.project.vault.taken-out");
    std::fs::remove_file(&record).expect("taken away");
    let word = "which the word atomos.project.vault.taken-out typed at a terminal alone confirms";
    let fingerprint = opened(&ada).public().expect("public").fingerprint();
    let ada_named = format!(
        "is sealed to ada ({fingerprint}), whom the vault this computer wrote last is not \
         sealed to -- whether a write here took it out is not known, its record being lost: \
         accepting gives it the vault back, which each of the words \
         atomos.project.vault.taken-out and ada typed at a terminal alone confirms"
    );
    // Each refused, in its words, and nothing written.
    let refused = |arguments: &[&str], phrases: &[&str]| {
        let untouched = every_file(&carl_s);
        let (ok, said) = run_as(&carl_s, &carl, arguments, &[PHRASE]);
        assert!(!ok, "{arguments:?}: {said}");
        for phrase in phrases {
            assert!(says_whole(&said, phrase), "{arguments:?}, {phrase}: {said}");
        }
        assert!(
            every_file(&carl_s) == untouched,
            "{arguments:?}: nothing written"
        );
    };
    let lost = "atomos.project.vault.taken-out is lost, and accepting writes it anew";
    let restoring = "atomos.project.vault.taken-out is lost, and restoring writes it anew";
    let alone = "there is no terminal to ask at";
    let nobody = "--yes says nobody is there";
    // In step: the build says the record taken away and its ways out, and
    // the acceptance a script would run is refused.
    let said = built_to_its_init_as(&carl_s, &carl);
    assert!(!reached_its_init(&said), "refused at the vault: {said}");
    for words in [
        "atomos.project.vault.taken-out is not there, and this computer keeps the vault",
        "and nothing is written until the keys directory is put back from its backup, or \
         `atomos vault accept -p ",
    ] {
        assert!(says_whole(&said, words), "{words}: {said}");
    }
    refused(&["--yes", "vault", "accept"], &[nobody, lost, word]);
    refused(&["vault", "accept"], &[alone, word]);
    // ada's revert arrives: the build, the restore and the acceptance
    // refused, none writing the record anew unasked.
    as_committed_in(&carl_s, &before);
    let said = built_to_its_init_as(&carl_s, &carl);
    assert!(!reached_its_init(&said), "refused at the vault: {said}");
    for words in ["`atomos vault restore -p ", "`atomos vault accept -p "] {
        assert!(says_whole(&said, words), "{words}: {said}");
    }
    refused(&["--yes", "vault", "restore"], &[nobody, restoring, word]);
    refused(&["vault", "restore"], &[alone, restoring, word]);
    refused(&["vault", "accept"], &[alone, word]);
    // ada reverts again: the script's acceptance, last, is refused too.
    as_committed_in(&carl_s, &before);
    refused(&["--yes", "vault", "accept"], &[lost, &ada_named]);
}

/// Verifies: REQ-VAULT-368 and REQ-VAULT-372 for the recovery key, and
/// the restore of a vault put back from before its rotation (clarity round
/// 83, SI82-4 and SK83-2): a recovery key `atomos key rotate recovery`
/// replaces is taken out, and kept on the record. Technique: scenario -- a
/// project with one entry makes its recovery key and replaces it, and the
/// vault of before the rotation is laid back, twice. Oracle: the restore
/// puts back the vault the rotation wrote, byte for byte, which the
/// replaced key does not open; laid back again, the acceptance names the
/// replaced key as the recovery key, asks for the word `recovery`, and
/// with nobody at a terminal or under `--yes` writes nothing. Breaker: a
/// rotation that kept no row -- the vault of before accepted, sealed to
/// the replaced key, asking nothing.
#[test]
fn a_recovery_key_replaced_is_given_the_vault_back_only_by_the_word_recovery_typed() {
    let at = project_with("recovery-put-back", "");
    founded(&at);
    let (first, second) = (at.join("first.txt"), at.join("second.txt"));
    let made = |verb: &str, file: &Path| {
        let file = file.display().to_string();
        run(
            &at,
            &["key", verb, "recovery", "--recovery-key-file", &file],
            &[PHRASE],
        )
    };
    let (ok, said) = made("create", &first);
    assert!(ok, "{said}");
    let old = key_of(&at, &std::fs::read_to_string(&first).expect("the key"));
    let vault = at.join("atomos.project.vault");
    let of_before = std::fs::read(&vault).expect("the vault");
    let (ok, said) = made("rotate", &second);
    assert!(ok && said.contains("Recovery key replaced"), "{said}");
    let rotated = std::fs::read(&vault).expect("the vault");
    std::fs::write(&vault, &of_before).expect("laid back");
    let (ok, said) = run(&at, &["vault", "restore"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(
        std::fs::read(&vault).expect("the vault") == rotated,
        "put back whole"
    );
    assert!(!opens(&at, old.key()), "the replaced key opens nothing");
    std::fs::write(&vault, &of_before).expect("laid back again");
    let untouched = every_file(&at);
    let fingerprint = old.public().expect("public").fingerprint();
    let sealed = format!("is sealed to the recovery key ({fingerprint}), taken out here on ");
    let (ok, said) = run(&at, &["vault", "accept"], &[]);
    assert!(
        !ok && says_whole(&said, &sealed)
            && says_whole(
                &said,
                "which the word recovery typed at a terminal alone confirms"
            ),
        "{said}"
    );
    let (ok, said) = run(&at, &["--yes", "vault", "accept"], &[]);
    assert!(
        !ok && says_whole(&said, "--yes says nobody is there") && says_whole(&said, &sealed),
        "{said}"
    );
    assert!(every_file(&at) == untouched, "nothing accepted");
}
