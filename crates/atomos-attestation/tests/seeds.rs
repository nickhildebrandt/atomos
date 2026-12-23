// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_event_log`, held to what is written
//! now; `ATOMOS_BLESS=1 cargo test -p atomos-attestation --test seeds`
//! writes them again. Each is a log that reads, replays and predicts, so
//! that a run starts deep in the reader, and small, so that AFL's runs stay
//! fast: OVMF's log of a start under Secure Boot (`recorded.rs`'s 2011
//! start) cut to its events of PCRs 0, 4 and 7 but KEK's and db's, which
//! hold three certificates between them, and a log of PCR 7's policy and
//! an authority, written by the crate's writer.

mod common;

use std::path::Path;

use atomos_attestation::event_log::prediction::Components;
use atomos_attestation::event_log::{Kind, Log, read};
use atomos_image::signature_list::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE};

use common::{HeldToItself, Start, certificate};

/// OVMF's 2011 start cut to its events of PCRs 0, 4 and 7, but the two
/// that measure KEK and db.
fn cut_ovmf_start() -> Vec<u8> {
    let whole = read(include_bytes!("fixtures/ovmf/2011.log")).expect("OVMF's log");
    let mut cut = Log::new(whole.specification().clone()).expect("OVMF's banks");
    for event in whole.events() {
        let large = event.kind == Kind::VariableDriverConfiguration
            && atomos_attestation::event_log::variable::read(&event.data).is_ok_and(|held| {
                held.is(GLOBAL_VARIABLE, "KEK") || held.is(IMAGE_SECURITY_DATABASE, "db")
            });
        if [0, 4, 7].contains(&event.pcr) && !large {
            cut.push(event.clone()).expect("an event of OVMF's banks");
        }
    }
    cut.bytes()
}

/// `seeds` are the files of `target`'s corpus, or with `ATOMOS_BLESS=1`
/// become them.
fn kept(target: &str, seeds: &[(&str, Vec<u8>)]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let blessing = std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1");
    for (file, bytes) in seeds {
        let path = directory.join(file);
        if blessing {
            std::fs::create_dir_all(&directory).expect("the corpus made");
            std::fs::write(&path, bytes).expect("the seed written");
        }
        let kept = std::fs::read(&path).expect("the seed, which ATOMOS_BLESS=1 writes");
        assert!(
            &kept == bytes,
            "{} is other than the writer writes; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
    }
}

#[test]
fn the_event_log_reader_s_seeds_read_replay_and_predict() {
    let seeds = [
        ("ovmf-secure-boot.bin", cut_ovmf_start()),
        (
            "policy-and-authority.bin",
            Start::of(&certificate("project")).log().bytes(),
        ),
    ];
    for (file, bytes) in &seeds {
        let log =
            read(bytes).unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
        let pcrs = log
            .replay()
            .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
        assert_eq!(
            log.predicted(&[], Components::Unknown).ok(),
            pcrs.value(7),
            "{file}"
        );
    }
    for (file, bytes) in &seeds {
        assert!(bytes.len() < 4096, "{file} is {} bytes", bytes.len());
    }
    kept("read_event_log", &seeds);
}
