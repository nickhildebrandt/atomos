// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_event_log`, held to what is written
//! now; `ATOMOS_BLESS=1 cargo test -p atomos-attestation --test seeds`
//! writes them again. Each is a log that reads, replays and predicts, so
//! that a run starts deep in the reader, and small, so that AFL's runs stay
//! fast: OVMF's log of a start under Secure Boot (`recorded.rs`'s 2011
//! start) cut to its events of PCRs 0, 4 and 7 but KEK's and db's, which
//! hold three certificates between them, and a log of PCR 7's policy and
//! an authority, written by the crate's writer. And three forged logs,
//! whose digests replay and whose types lie (`prediction.rs`): `SecureBoot`
//! relabelled a type whose digest is not of its data, an action relabelled
//! an authority where `SecureBoot` is 0, and the option ROM's driver and
//! the loader relabelled -- each a refusal for the target to start from.
//! And the policy's log after a Startup Locality event of locality 3, as a
//! PC's firmware begins its log where the TPM was started from locality 3
//! (the test laptop's does): the one seed with a Startup Locality event.

mod common;

use std::path::Path;

use atomos_attestation::event_log::prediction::{Components, Error};
use atomos_attestation::event_log::replay::STARTUP_LOCALITY;
use atomos_attestation::event_log::{Kind, Log, read};
use atomos_image::signature_list::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE};

use common::{HeldToItself, Start, certificate, event, log, no_action, relabelled};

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

/// The start without Secure Boot of `prediction.rs`, and an action's text
/// relabelled an authority after it.
fn authority_without_secure_boot() -> Vec<u8> {
    let off = Start {
        secure_boot: 0,
        authorities: Vec::new(),
        ..Start::of(&certificate("project"))
    };
    let mut events = off.log().events().to_vec();
    events.push(event(
        7,
        Kind::VariableAuthority,
        b"Exit Boot Services Invocation",
    ));
    log(events).bytes()
}

/// The start of `prediction.rs` after a Startup Locality event of
/// locality 3 (PFP section 10.4.5.3), its first event.
fn after_startup_locality() -> Vec<u8> {
    let start = Start::of(&certificate("project")).log();
    let mut events = vec![no_action(&[&STARTUP_LOCALITY[..], &[3]].concat())];
    events.extend(start.events().iter().cloned());
    log(events).bytes()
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
    let start = Start::of(&certificate("project")).log();
    let events = start.events();
    let seeds = [
        ("ovmf-secure-boot.bin", cut_ovmf_start(), None),
        ("policy-and-authority.bin", start.bytes(), None),
        (
            "relabelled-secure-boot.bin",
            relabelled(events, 1, Kind::SpdmDevicePolicy, Some(b"anything")).bytes(),
            Some(Error::Unbelieved { event: 1 }),
        ),
        (
            "authority-without-secure-boot.bin",
            authority_without_secure_boot(),
            Some(Error::SecureBootUnproven { event: 16 }),
        ),
        (
            "relabelled-option-rom.bin",
            relabelled(events, 6, Kind::PlatformFirmwareBlob, Some(&[0; 16])).bytes(),
            None,
        ),
        ("startup-locality.bin", after_startup_locality(), None),
    ];
    for (file, bytes, refusal) in &seeds {
        let log =
            read(bytes).unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
        let pcrs = log
            .replay()
            .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
        let pcr_7 = pcrs.value(7).expect("PCR 7 is the firmware's");
        assert_eq!(
            log.predicted(&[], Components::Unknown),
            refusal.map_or(Ok(pcr_7), Err),
            "{file}"
        );
    }
    for (file, bytes, _) in &seeds {
        assert!(bytes.len() < 4096, "{file} is {} bytes", bytes.len());
    }
    let seeds: Vec<(&str, Vec<u8>)> = seeds
        .into_iter()
        .map(|(file, bytes, _)| (file, bytes))
        .collect();
    kept("read_event_log", &seeds);
}
