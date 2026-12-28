// SPDX-License-Identifier: Apache-2.0

//! The device signer asked as the test's own units ask it (roadmap M4.69,
//! decision 0065 as amended 2026-12-23), each answer a line on the console
//! the QEMU claims `signer::*` read. The test's stand-in for Setup's
//! installation unit, which alone the signer makes keys for
//! (`atomos_signer::admission::INSTALLATION`), has the journal's anchor
//! key made and a boot's start signed in the moment (`early`), and the
//! attestation key made (`attesting`); a unit admitted to check the anchor
//! key and sign asks once the moment has ended (`late`); and a unit the
//! image admits to nothing asks to make a key (`stranger`). A unit admitted
//! to quote alone is refused the attestation key's making, then has PCR 7
//! and 11 quoted by the key the installation made, over qualifying data of
//! its own (`attest`), and says the quote, and what the machine measured --
//! the firmware's event log, systemd's log of its measurements and the two
//! PCRs as the kernel reads them -- for the claim to replay and hold the
//! quote to (roadmap M18.4's key half). A unit admitted to sign the brake
//! log's checkpoints hands the signer two keys `tpm2_create` made outside
//! it to the checkpoint key's template, one that can leave the TPM and one
//! that cannot (`exporter`): the first is to be refused at load, the
//! second to sign.
//!
//! Each key a mode makes is kept in a file for the mode that uses it, as a
//! caller keeps its kept key; of each the signer made, its public area is
//! said; the boot is the one systemd hands on ([`atomos_signer::BOOT`],
//! `%b`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::public_key::{self, Curve as KeyCurve};
use atomos_signer::client;
use atomos_signer::message;
use atomos_signer::protocol::{Answer, BootStart, CheckpointHead, Curve, Pcrs, Request};

/// What each line this says begins with.
const SAID: &str = "SIGNER";

/// The public half of the epoch's key a test's boot start names: what the
/// signer signs is its own message around it, whatever it is.
const EPOCH_KEY: &[u8] = b"the test's epoch";

/// The PCRs `attest` has quoted: the Secure Boot state, and the image's
/// phases.
const QUOTED: [u8; 2] = [7, 11];

/// Where the kernel hands on the firmware's event log.
const EVENTS: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";

/// Where systemd logs every measurement it makes into a PCR, one record of
/// the TCG's canonical event log's JSON each, from the initrd on: what PCR
/// 11 holds beyond the stub's events in the firmware's log.
const MEASURES: &str = "/run/log/systemd/tpm2-measure.log";

/// How many bytes of a log one line carries: a firmware's log runs to tens
/// of KiB, and journald, which the console's lines pass through, splits a
/// line longer than its `LineMax`, 48 KiB by default (journald.conf(5)); in
/// hexadecimal a part is 8 KiB of text.
const PART: usize = 4096;

/// The two keys `exporter` hands the signer, as `tpm2_create` wrote them
/// in its directory -- each `<name>.public` and `<name>.private`: one made
/// to the checkpoint key's template but able to leave the TPM, and one
/// made to the template.
const EXPORTED: [&str; 2] = ["exportable", "fixed"];

/// Where the kernel reads a PCR of the SHA-256 bank, its number appended.
const PCR: &str = "/sys/class/tpm/tpm0/pcr-sha256/";

/// How the signer is asked: in the moment, after it -- each with the file
/// the key is kept in --, for the attestation key made and kept, for a
/// quote by it, with the directory of two keys made outside the signer, or
/// by a unit admitted to nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `early KEPT`.
    Early(PathBuf),
    /// `attesting KEPT`.
    Attesting(PathBuf),
    /// `late KEPT`.
    Late(PathBuf),
    /// `attest KEPT`.
    Attest(PathBuf),
    /// `exporter DIRECTORY`.
    Exporter(PathBuf),
    /// `stranger`.
    Stranger,
}

impl Mode {
    /// Its command's word, which each line it says names.
    fn word(&self) -> &'static str {
        match self {
            Self::Early(_) => "early",
            Self::Attesting(_) => "attesting",
            Self::Late(_) => "late",
            Self::Attest(_) => "attest",
            Self::Exporter(_) => "exporter",
            Self::Stranger => "stranger",
        }
    }
}

/// `ask-signer early|attesting|late|attest KEPT`, `ask-signer exporter
/// DIRECTORY` or `ask-signer stranger`: the signer at its socket asked as
/// `mode` says, its answers said; 0 where each answer is the one the mode
/// expects.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn ask(mode: &Mode) -> ExitCode {
    let boot = std::env::var(atomos_signer::BOOT).ok();
    let asker = |request: &Request| client::ask(Path::new(atomos_signer::SOCKET), request);
    let (lines, came) = asked(mode, boot.as_deref(), asker);
    for line in lines {
        println!("{SAID} {} {line}", mode.word());
    }
    ExitCode::from(u8::from(!came))
}

/// The lines `mode` says, asking by `asker`, and whether every answer was
/// the one expected.
fn asked(
    mode: &Mode,
    boot: Option<&str>,
    mut asker: impl FnMut(&Request) -> Result<Answer, client::Error>,
) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let came = match mode {
        Mode::Early(kept) => early(kept, boot, &mut asker, &mut lines),
        Mode::Attesting(kept) => attesting(kept, &mut asker, &mut lines),
        Mode::Late(kept) => late(kept, boot, &mut asker, &mut lines),
        // Its own lines, over fresh qualifying data and what the machine
        // measured.
        Mode::Attest(kept) => {
            return attested(kept, asker, qualifying(), |path| std::fs::read(path));
        }
        Mode::Exporter(directory) => exporter(directory, &mut asker, &mut lines),
        Mode::Stranger => stranger(&mut asker, &mut lines),
    };
    match came {
        Ok(()) => (lines, true),
        Err(why) => {
            lines.push(format!("failed: {why}"));
            (lines, false)
        }
    }
}

/// Fresh qualifying data: 32 bytes no earlier quote was asked over.
fn qualifying() -> Result<[u8; 32], String> {
    atomos_cryptography::random::public_array().map_err(|why| atomos_error::said(&why))
}

/// The lines `attest` says, asking by `asker` over `qualifying` with the
/// attestation key `kept` holds, and reading it and the machine's
/// measurements by `read`; and whether the key's making was refused and
/// the quote answered.
fn attested(
    kept: &Path,
    mut asker: impl FnMut(&Request) -> Result<Answer, client::Error>,
    qualifying: Result<[u8; 32], String>,
    read: impl Fn(&Path) -> Result<Vec<u8>, std::io::Error>,
) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    match attest(kept, &mut asker, qualifying, &read, &mut lines) {
        Ok(()) => (lines, true),
        Err(why) => {
            lines.push(format!("failed: {why}"));
            (lines, false)
        }
    }
}

/// The attestation key made for the installation and kept in `kept`, its
/// public area said.
fn attesting(
    kept: &Path,
    asker: &mut impl FnMut(&Request) -> Result<Answer, client::Error>,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let (key, area) = match answered(asker, &Request::CreateAttestation)? {
        Answer::Attesting { kept, area } => (kept, area),
        other => return Err(format!("no attestation key made: {other:?}")),
    };
    std::fs::write(kept, &key).map_err(|why| format!("{} not written: {why}", kept.display()))?;
    lines.push(format!("area {}", atomos_hexadecimal::encode(area)));
    Ok(())
}

/// The attestation key's making asked for and refused, as it is to every
/// unit but the installation; then PCR 7 and 11 quoted over `qualifying`
/// by the key `kept` holds, and each part said in hexadecimal: the
/// qualifying data, the quote and its signature, then the firmware's event
/// log and systemd's log of its measurements -- each its length, then its
/// parts of [`PART`] bytes, numbered -- and the two PCRs, each read by
/// `read`.
fn attest(
    kept: &Path,
    asker: &mut impl FnMut(&Request) -> Result<Answer, client::Error>,
    qualifying: Result<[u8; 32], String>,
    read: &impl Fn(&Path) -> Result<Vec<u8>, std::io::Error>,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let qualifying = qualifying?;
    match answered(asker, &Request::CreateAttestation)? {
        Answer::Refused(why) => lines.push(format!("create refused: {why}")),
        other => {
            return Err(format!(
                "a key made for a unit other than the installation: {other:?}"
            ));
        }
    }
    let kept = read(kept).map_err(|why| format!("{} not read: {why}", kept.display()))?;
    let request = Request::Quote {
        kept,
        pcrs: Pcrs::of(&QUOTED).map_err(|why| why.to_string())?,
        qualifying: qualifying.to_vec(),
    };
    let (attested, signature) = match answered(asker, &request)? {
        Answer::Quoted {
            attested,
            signature,
        } => (attested, signature),
        other => return Err(format!("not quoted: {other:?}")),
    };
    lines.push(format!(
        "qualifying {}",
        atomos_hexadecimal::encode(qualifying)
    ));
    lines.push(format!("attested {}", atomos_hexadecimal::encode(attested)));
    lines.push(format!(
        "signature {}",
        atomos_hexadecimal::encode(signature)
    ));
    let measured =
        |path: &str| read(Path::new(path)).map_err(|why| format!("{path} not read: {why}"));
    in_parts("events", &measured(EVENTS)?, lines);
    in_parts("measures", &measured(MEASURES)?, lines);
    for pcr in QUOTED {
        let value = measured(&format!("{PCR}{pcr}"))?;
        lines.push(format!(
            "pcr {pcr} {}",
            String::from_utf8_lossy(&value).trim()
        ));
    }
    Ok(())
}

/// `bytes` said as `name`: its length, then its parts of [`PART`] bytes in
/// hexadecimal, numbered from nought.
fn in_parts(name: &str, bytes: &[u8], lines: &mut Vec<String>) {
    lines.push(format!("{name}-length {}", bytes.len()));
    for (part, bytes) in bytes.chunks(PART).enumerate() {
        lines.push(format!(
            "{name} {part} {}",
            atomos_hexadecimal::encode(bytes)
        ));
    }
}

/// In the moment: the anchor key made and kept in `kept`, its public area
/// said, and this boot's start signed by it, the signature held to the
/// public half it answered.
fn early(
    kept: &Path,
    boot: Option<&str>,
    asker: &mut impl FnMut(&Request) -> Result<Answer, client::Error>,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let start = this_boot(boot)?;
    let (key, public) = match answered(asker, &Request::CreateJournalAnchor)? {
        Answer::Created { kept, public } => (kept, public),
        other => return Err(format!("no key made: {other:?}")),
    };
    std::fs::write(kept, &key).map_err(|why| format!("{} not written: {why}", kept.display()))?;
    lines.push(format!("created: {:?}", public.curve));
    lines.push(format!(
        "area {}",
        atomos_hexadecimal::encode(public_area(&key)?)
    ));
    let request = Request::SignBootStart {
        kept: key,
        start: start.clone(),
    };
    let signature = match answered(asker, &request)? {
        Answer::Signed(signature) => signature,
        other => return Err(format!("not signed: {other:?}")),
    };
    let message = message::boot_start(&start).map_err(|why| why.to_string())?;
    let curve = match public.curve {
        Curve::P256 => KeyCurve::P256,
        Curve::P384 => KeyCurve::P384,
    };
    if !public_key::ecdsa_verified(curve, &public.spki, &message, &signature)
        .map_err(|why| why.to_string())?
    {
        return Err("signed, and the signature is not the key's".to_owned());
    }
    lines.push("signed in the moment: the signature is the key's".to_owned());
    Ok(())
}

/// After the moment: the key `kept` holds checked, and this boot's start
/// refused by the TPM, which no longer finds the moment's PCRs.
fn late(
    kept: &Path,
    boot: Option<&str>,
    asker: &mut impl FnMut(&Request) -> Result<Answer, client::Error>,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let start = this_boot(boot)?;
    let key = std::fs::read(kept).map_err(|why| format!("{} not read: {why}", kept.display()))?;
    match answered(asker, &Request::CheckJournalAnchor { kept: key.clone() })? {
        Answer::Checked(public) => lines.push(format!("checked: {:?}", public.curve)),
        other => return Err(format!("not checked: {other:?}")),
    }
    match answered(asker, &Request::SignBootStart { kept: key, start })? {
        Answer::Refused(why) => {
            lines.push(format!("refused after the moment: {why}"));
            Ok(())
        }
        other => Err(format!("answered after the moment: {other:?}")),
    }
}

/// The public area of the kept key `kept`: its first half, a `TPM2B_PUBLIC`
/// -- its length, two bytes big-endian, and its bytes.
fn public_area(kept: &[u8]) -> Result<&[u8], String> {
    kept.split_first_chunk::<2>()
        .and_then(|(length, _)| kept.get(..2 + usize::from(u16::from_be_bytes(*length))))
        .ok_or_else(|| {
            format!(
                "the kept key has no public area: {}",
                atomos_hexadecimal::encode(kept)
            )
        })
}

/// The two keys `tpm2_create` wrote in `directory` ([`EXPORTED`]), each
/// handed the signer to sign a brake log's checkpoint: the one that can
/// leave the TPM refused, and the one made to the checkpoint key's
/// template signing.
fn exporter(
    directory: &Path,
    asker: &mut impl FnMut(&Request) -> Result<Answer, client::Error>,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let [exportable, fixed] = EXPORTED.map(|name| {
        let half = |suffix: &str| {
            let path = directory.join(format!("{name}.{suffix}"));
            std::fs::read(&path).map_err(|why| format!("{} not read: {why}", path.display()))
        };
        Ok::<_, String>([half("public")?, half("private")?].concat())
    });
    let checkpoint = CheckpointHead {
        size: 1,
        root: [1; 32],
        anchored: None,
        pruned: None,
    };
    let request = |kept: Vec<u8>| Request::SignCheckpoint { kept, checkpoint };
    match answered(asker, &request(exportable?))? {
        Answer::Refused(why) => lines.push(format!("exportable refused: {why}")),
        other => {
            return Err(format!(
                "answered with a key that can leave the TPM: {other:?}"
            ));
        }
    }
    match answered(asker, &request(fixed?))? {
        Answer::Signed(_) => lines.push("fixed signed".to_owned()),
        other => {
            return Err(format!(
                "not signed with the key that cannot leave it: {other:?}"
            ));
        }
    }
    Ok(())
}

/// A unit the image admits to nothing, refused.
fn stranger(
    asker: &mut impl FnMut(&Request) -> Result<Answer, client::Error>,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    match answered(asker, &Request::CreateJournalAnchor)? {
        Answer::Refused(why) => {
            lines.push(format!("refused: {why}"));
            Ok(())
        }
        other => Err(format!("answered a unit admitted to nothing: {other:?}")),
    }
}

/// The answer to `request`, or why there is none.
fn answered(
    asker: &mut impl FnMut(&Request) -> Result<Answer, client::Error>,
    request: &Request,
) -> Result<Answer, String> {
    asker(request).map_err(|why| atomos_error::said(&why))
}

/// The start of the boot `boot` names, as systemd says it (`%b`).
fn this_boot(boot: Option<&str>) -> Result<BootStart, String> {
    let boot = boot.ok_or_else(|| format!("no boot handed on in {}", atomos_signer::BOOT))?;
    let bytes = atomos_hexadecimal::decode_either_case::<[u8; 16]>(boot.replace('-', ""))
        .ok()
        .ok_or_else(|| format!("{boot:?} is no boot's identifier"))?;
    Ok(BootStart {
        boot: bytes,
        count: 1,
        epoch_key: EPOCH_KEY.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_signer::client;
    use atomos_signer::protocol::{Answer, CheckpointHead, Curve, KeyPublic, Pcrs, Request};

    use super::{Mode, asked, attested};

    /// The boot of every case: as systemd says one.
    const BOOT: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

    /// A kept key as the signer answers one: its public area of two bytes,
    /// then its private part of one, each after its length.
    const KEPT: [u8; 7] = [0, 2, 0xaa, 0xbb, 0, 1, 0xcc];

    /// A P-256 key's public half, as the signer answers it -- a key made for
    /// this test once, its private half thrown away.
    const SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200046a24d59a028341ca505b62930\
                        902a3d38b94be77df9df7cc011a3cca26c628c4fad71d3ce0dc8347b9b12d46b5ae6c55d28ba69\
                        8d9c48f07b5101452064843dd";

    /// That key's signature, DER, of the message of [`BOOT`]'s start: count
    /// one, the test's epoch key -- made by Python's `cryptography` 43.
    const SIGNATURE: &str = "3045022100b6d3274a467304152cefb111ce89fcda9a0dd9277c74e8089c28f455c4f0e59d02\
                             202ba7136af810129f02faf1572c71facc97b7efa5296d529e8246b4835cdef14a";

    /// The key's public half, as the signer answers it.
    fn public() -> KeyPublic {
        KeyPublic {
            curve: Curve::P256,
            spki: atomos_hexadecimal::decode_either_case::<Vec<u8>>(SPKI).expect("hexadecimal"),
            name: vec![0, 11],
        }
    }

    /// Its signature of [`BOOT`]'s start.
    fn signature() -> Vec<u8> {
        atomos_hexadecimal::decode_either_case::<Vec<u8>>(SIGNATURE).expect("hexadecimal")
    }

    /// What a signer of the test's was asked, in order.
    type Requests = std::rc::Rc<std::cell::RefCell<Vec<Request>>>;

    /// The answers of a signer that answers each request by `answer`, and
    /// the requests it was asked.
    fn signer(
        mut answer: impl FnMut(&Request) -> Answer,
    ) -> (
        impl FnMut(&Request) -> Result<Answer, client::Error>,
        Requests,
    ) {
        let asked = Requests::default();
        let kept = std::rc::Rc::clone(&asked);
        (
            move |request: &Request| {
                kept.borrow_mut().push(request.clone());
                Ok(answer(request))
            },
            asked,
        )
    }

    /// Verifies: REQ-TPM-15. Technique: scenario. Oracle: specification.
    #[test]
    fn early_makes_the_key_keeps_it_and_holds_the_boot_s_signature_to_it() {
        let directory = atomos_testkit::shallow::directory("testd").expect("a directory");
        let kept = directory.path().join("kept");
        let (asker, requests) = signer(move |request| match request {
            Request::CreateJournalAnchor => Answer::Created {
                kept: KEPT.to_vec(),
                public: public(),
            },
            Request::SignBootStart { .. } => Answer::Signed(signature()),
            _ => Answer::Refused("unasked".to_owned()),
        });
        let (lines, came) = asked(&Mode::Early(kept.clone()), Some(BOOT), asker);
        assert!(came, "{lines:?}");
        assert_eq!(
            lines,
            [
                "created: P256",
                "area 0002aabb",
                "signed in the moment: the signature is the key's"
            ]
        );
        assert_eq!(std::fs::read(&kept).expect("kept"), KEPT);
        let Request::SignBootStart { kept, start } = &requests.borrow()[1] else {
            panic!("{requests:?}");
        };
        assert_eq!(
            (kept.as_slice(), start.boot, start.count),
            (&KEPT[..], [0x5a; 16], 1)
        );
    }

    /// Verifies: REQ-TPM-15. Technique: fault-injection. Oracle: specification.
    #[test]
    fn early_fails_where_a_signature_is_not_the_key_s_or_an_answer_not_the_one_asked() {
        let directory = atomos_testkit::shallow::directory("testd").expect("a directory");
        let kept = directory.path().join("kept");
        // The key's signature, of another boot's start.
        let mut another = signature();
        let last = another.len() - 1;
        another[last] ^= 1;
        let (asker, _) = signer(move |request| match request {
            Request::CreateJournalAnchor => Answer::Created {
                kept: KEPT.to_vec(),
                public: public(),
            },
            _ => Answer::Signed(another.clone()),
        });
        let (lines, came) = asked(&Mode::Early(kept.clone()), Some(BOOT), asker);
        assert!(!came);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("failed: signed, and the signature is not the key's")
        );
        for (answer, said) in [
            (
                Answer::Refused("no".to_owned()),
                "failed: no key made: Refused(\"no\")",
            ),
            (Answer::Signed(vec![1]), "failed: no key made: Signed([1])"),
        ] {
            let (asker, _) = signer(move |_| answer.clone());
            let (lines, came) = asked(&Mode::Early(kept.clone()), Some(BOOT), asker);
            assert!(!came);
            assert_eq!(lines, [said]);
        }
        let (asker, _) = signer(move |request| match request {
            Request::CreateJournalAnchor => Answer::Created {
                kept: KEPT.to_vec(),
                public: public(),
            },
            _ => Answer::Refused("the TPM refused".to_owned()),
        });
        let (lines, _) = asked(&Mode::Early(kept.clone()), Some(BOOT), asker);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("failed: not signed: Refused(\"the TPM refused\")")
        );
        // A key answered as P-384 whose half is a P-256 key's: held to the
        // curve it was answered on, the signature is not taken.
        let (asker, _) = signer(move |request| match request {
            Request::CreateJournalAnchor => Answer::Created {
                kept: KEPT.to_vec(),
                public: KeyPublic {
                    curve: Curve::P384,
                    ..public()
                },
            },
            _ => Answer::Signed(signature()),
        });
        let (lines, came) = asked(&Mode::Early(kept.clone()), Some(BOOT), asker);
        assert!(!came, "{lines:?}");
        assert!(
            lines
                .last()
                .is_some_and(|line| line.starts_with("failed: ")),
            "{lines:?}"
        );
        // A kept key that cannot be written, and a signature that is no
        // signature at all.
        let (asker, _) = signer(move |_| Answer::Created {
            kept: KEPT.to_vec(),
            public: public(),
        });
        let (lines, _) = asked(
            &Mode::Early(directory.path().to_path_buf()),
            Some(BOOT),
            asker,
        );
        assert!(lines[0].contains("not written"), "{lines:?}");
        // A kept key whose public area is cut short: no area to say.
        let (asker, _) = signer(move |_| Answer::Created {
            kept: vec![0, 9, 1],
            public: public(),
        });
        let (lines, came) = asked(&Mode::Early(kept.clone()), Some(BOOT), asker);
        assert!(!came);
        assert_eq!(
            lines,
            [
                "created: P256",
                "failed: the kept key has no public area: 000901"
            ]
        );
        let (asker, _) = signer(move |request| match request {
            Request::CreateJournalAnchor => Answer::Created {
                kept: KEPT.to_vec(),
                public: public(),
            },
            _ => Answer::Signed(vec![0x30]),
        });
        let (lines, came) = asked(&Mode::Early(kept.clone()), Some(BOOT), asker);
        assert!(!came, "{lines:?}");
    }

    /// Verifies: REQ-TPM-16. Technique: scenario, fault-injection. Oracle:
    /// specification.
    #[test]
    fn late_checks_the_kept_key_and_expects_the_tpm_s_refusal() {
        let directory = atomos_testkit::shallow::directory("testd").expect("a directory");
        let kept = directory.path().join("kept");
        std::fs::write(&kept, b"kept").expect("written");
        let (asker, requests) = signer(move |request| match request {
            Request::CheckJournalAnchor { .. } => Answer::Checked(public()),
            _ => Answer::Refused("the TPM refused: a policy check failed".to_owned()),
        });
        let (lines, came) = asked(&Mode::Late(kept.clone()), Some(BOOT), asker);
        assert!(came, "{lines:?}");
        assert_eq!(
            lines,
            [
                "checked: P256",
                "refused after the moment: the TPM refused: a policy check failed"
            ]
        );
        assert_eq!(
            requests.borrow()[0],
            Request::CheckJournalAnchor {
                kept: b"kept".to_vec()
            }
        );
        // Signed after the moment, or not checked: no claim holds.
        let (asker, _) = signer(move |request| match request {
            Request::CheckJournalAnchor { .. } => Answer::Checked(public()),
            _ => Answer::Signed(vec![1]),
        });
        let (lines, came) = asked(&Mode::Late(kept.clone()), Some(BOOT), asker);
        assert!(!came);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("failed: answered after the moment: Signed([1])")
        );
        let (asker, _) = signer(|_| Answer::Refused("no".to_owned()));
        let (lines, _) = asked(&Mode::Late(kept.clone()), Some(BOOT), asker);
        assert_eq!(lines, ["failed: not checked: Refused(\"no\")"]);
        let (asker, _) = signer(|_| Answer::Refused("no".to_owned()));
        let (lines, _) = asked(
            &Mode::Late(directory.path().join("none")),
            Some(BOOT),
            asker,
        );
        assert!(lines[0].contains("not read"), "{lines:?}");
    }

    /// Verifies: REQ-TPM-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_stranger_expects_to_be_refused_and_fails_where_it_is_answered() {
        let (asker, _) = signer(|_| Answer::Refused("not admitted".to_owned()));
        let (lines, came) = asked(&Mode::Stranger, None, asker);
        assert!(came);
        assert_eq!(lines, ["refused: not admitted"]);
        let (asker, _) = signer(|_| Answer::Checked(public()));
        let (lines, came) = asked(&Mode::Stranger, None, asker);
        assert!(!came);
        assert!(lines[0].starts_with("failed: answered a unit admitted to nothing"));
    }

    /// Verifies: REQ-TPM-8. Technique: boundary-value. Oracle: specification.
    #[test]
    fn a_boot_not_handed_on_or_no_boot_s_identifier_and_a_signer_not_there_fail_said() {
        let directory = atomos_testkit::shallow::directory("testd").expect("a directory");
        let kept = directory.path().join("kept");
        let never = |_: &Request| -> Result<Answer, client::Error> { panic!("asked") };
        for (boot, said) in [
            (None, "failed: no boot handed on in ATOMOS_BOOT"),
            (Some("5a5a"), "failed: \"5a5a\" is no boot's identifier"),
            (
                Some("not hex"),
                "failed: \"not hex\" is no boot's identifier",
            ),
        ] {
            assert_eq!(asked(&Mode::Early(kept.clone()), boot, never).0, [said]);
            assert_eq!(asked(&Mode::Late(kept.clone()), boot, never).0, [said]);
        }
        // With dashes, as the kernel says it, the same boot.
        let (asker, requests) = signer(|_| Answer::Refused("no".to_owned()));
        asked(
            &Mode::Early(kept.clone()),
            Some("5a5a5a5a-5a5a-5a5a-5a5a-5a5a5a5a5a5a"),
            asker,
        );
        assert_eq!(requests.borrow().len(), 1);
        let unasked = |_: &Request| -> Result<Answer, client::Error> {
            Err(client::Error::Unasked(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            )))
        };
        let (lines, came) = asked(&Mode::Stranger, None, unasked);
        assert!(!came);
        assert!(
            lines[0].starts_with("failed: the signer could not be asked"),
            "{lines:?}"
        );
    }

    /// Where `attest` is told the attestation key is kept.
    const ATTESTING: &str = "/run/kept";

    /// What the machine measured, as `attest` reads it: the event log's
    /// bytes, one more than a line's part, systemd's log of its
    /// measurements, each PCR as the kernel says it, a line of
    /// hexadecimal; and the kept attestation key.
    fn measured(path: &Path) -> Result<Vec<u8>, std::io::Error> {
        match path.to_str() {
            Some("/sys/kernel/security/tpm0/binary_bios_measurements") => {
                Ok(vec![0xab; super::PART + 1])
            }
            Some("/run/log/systemd/tpm2-measure.log") => Ok(vec![0xcd; 3]),
            Some("/sys/class/tpm/tpm0/pcr-sha256/7") => Ok(b"07\n".to_vec()),
            Some("/sys/class/tpm/tpm0/pcr-sha256/11") => Ok(b"0b\n".to_vec()),
            Some(ATTESTING) => Ok(b"kept".to_vec()),
            _ => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        }
    }

    /// The signer's answers to a unit admitted to quote alone: the key's
    /// making refused, and the quote.
    fn attesting(request: &Request) -> Answer {
        match request {
            Request::CreateAttestation => Answer::Refused(
                "a.service asked for attestation.create, and is not admitted to it: refused"
                    .to_owned(),
            ),
            Request::Quote { .. } => Answer::Quoted {
                attested: vec![3],
                signature: vec![4],
            },
            _ => Answer::Refused("unasked".to_owned()),
        }
    }

    /// Verifies: REQ-TPM-31, REQ-TPM-33. Technique: scenario. Oracle:
    /// specification.
    #[test]
    fn attesting_makes_the_key_keeps_it_and_says_its_area() {
        let directory = atomos_testkit::shallow::directory("testd").expect("a directory");
        let kept = directory.path().join("attesting");
        let (asker, requests) = signer(|_| Answer::Attesting {
            kept: b"kept".to_vec(),
            area: vec![1, 2],
        });
        let (lines, came) = asked(&Mode::Attesting(kept.clone()), None, asker);
        assert!(came, "{lines:?}");
        assert_eq!(lines, ["area 0102"]);
        assert_eq!(std::fs::read(&kept).expect("kept"), b"kept");
        assert_eq!(*requests.borrow(), [Request::CreateAttestation]);
        let (asker, _) = signer(|_| Answer::Refused("no".to_owned()));
        let (lines, came) = asked(&Mode::Attesting(kept.clone()), None, asker);
        assert!(!came);
        assert_eq!(lines, ["failed: no attestation key made: Refused(\"no\")"]);
        let (asker, _) = signer(|_| Answer::Attesting {
            kept: b"kept".to_vec(),
            area: vec![1, 2],
        });
        let (lines, came) = asked(
            &Mode::Attesting(directory.path().to_path_buf()),
            None,
            asker,
        );
        assert!(!came);
        assert!(lines[0].contains("not written"), "{lines:?}");
    }

    /// Verifies: REQ-TPM-31, REQ-TPM-33. Technique: scenario. Oracle:
    /// specification.
    #[test]
    fn attest_is_refused_the_key_s_making_quotes_pcr_7_and_11_and_says_what_was_measured() {
        let (asker, requests) = signer(attesting);
        let (lines, came) = attested(Path::new(ATTESTING), asker, Ok([9; 32]), measured);
        assert!(came, "{lines:?}");
        assert_eq!(
            lines,
            [
                "create refused: a.service asked for attestation.create, and is not admitted to \
                 it: refused"
                    .to_owned(),
                format!("qualifying {}", "09".repeat(32)),
                "attested 03".to_owned(),
                "signature 04".to_owned(),
                format!("events-length {}", super::PART + 1),
                format!("events 0 {}", "ab".repeat(super::PART)),
                "events 1 ab".to_owned(),
                "measures-length 3".to_owned(),
                "measures 0 cdcdcd".to_owned(),
                "pcr 7 07".to_owned(),
                "pcr 11 0b".to_owned(),
            ]
        );
        assert_eq!(
            *requests.borrow(),
            [
                Request::CreateAttestation,
                Request::Quote {
                    kept: b"kept".to_vec(),
                    pcrs: Pcrs::of(&[7, 11]).expect("a selection"),
                    qualifying: vec![9; 32],
                }
            ]
        );
    }

    /// Verifies: REQ-TPM-31, REQ-TPM-33. Technique: fault-injection.
    /// Oracle: specification.
    #[test]
    fn attest_fails_said_where_a_step_does_not_come_to_what_it_asks() {
        let failed = |lines: Vec<String>, came: bool| {
            assert!(!came, "{lines:?}");
            lines.last().cloned().unwrap_or_default()
        };
        let kept = Path::new(ATTESTING);
        let (asker, _) = signer(attesting);
        let (lines, came) = attested(kept, asker, Err("no random bytes".to_owned()), measured);
        assert_eq!(failed(lines, came), "failed: no random bytes");
        // The key made for a unit other than the installation.
        let (asker, _) = signer(|_| Answer::Attesting {
            kept: b"kept".to_vec(),
            area: vec![1],
        });
        let (lines, came) = attested(kept, asker, Ok([1; 32]), measured);
        assert_eq!(
            failed(lines, came),
            "failed: a key made for a unit other than the installation: Attesting { kept: \
             [107, 101, 112, 116], area: [1] }"
        );
        let (asker, _) = signer(|request| match request {
            Request::CreateAttestation => attesting(request),
            _ => Answer::Refused("the TPM refused".to_owned()),
        });
        let (lines, came) = attested(kept, asker, Ok([1; 32]), measured);
        assert_eq!(
            failed(lines, came),
            "failed: not quoted: Refused(\"the TPM refused\")"
        );
        for (unread, said) in [
            ("/run/kept", "failed: /run/kept not read: "),
            (
                "/sys/kernel/security/tpm0/binary_bios_measurements",
                "failed: /sys/kernel/security/tpm0/binary_bios_measurements not read: ",
            ),
            (
                "/run/log/systemd/tpm2-measure.log",
                "failed: /run/log/systemd/tpm2-measure.log not read: ",
            ),
            (
                "/sys/class/tpm/tpm0/pcr-sha256/11",
                "failed: /sys/class/tpm/tpm0/pcr-sha256/11 not read: ",
            ),
        ] {
            let (asker, _) = signer(attesting);
            let (lines, came) = attested(kept, asker, Ok([1; 32]), |path: &Path| {
                if path == Path::new(unread) {
                    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                } else {
                    measured(path)
                }
            });
            let failed = failed(lines, came);
            assert!(failed.starts_with(said), "{failed}");
        }
        let unasked = |_: &Request| -> Result<Answer, client::Error> {
            Err(client::Error::Unasked(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            )))
        };
        let (lines, came) = attested(kept, unasked, Ok([1; 32]), measured);
        assert!(
            failed(lines, came).starts_with("failed: the signer could not be asked"),
            "attest"
        );
    }

    /// The two keys `exporter` reads, written in `directory` as
    /// `tpm2_create` writes them: each half a file.
    fn exported(directory: &Path) {
        for (name, public, private) in [("exportable", [1], [2]), ("fixed", [3], [4])] {
            std::fs::write(directory.join(format!("{name}.public")), public).expect("written");
            std::fs::write(directory.join(format!("{name}.private")), private).expect("written");
        }
    }

    /// Verifies: REQ-TPM-32. Technique: scenario. Oracle: specification.
    #[test]
    fn exporter_expects_the_exportable_key_refused_and_the_fixed_one_signing() {
        let directory = atomos_testkit::shallow::directory("testd").expect("a directory");
        exported(directory.path());
        let (asker, requests) = signer(|request| match request {
            Request::SignCheckpoint { kept, .. } if kept == &[1, 2] => Answer::Refused(
                "the key is not the brake log's checkpoint key: its attributes are 0x00040460"
                    .to_owned(),
            ),
            _ => Answer::Signed(vec![5]),
        });
        let (lines, came) = asked(&Mode::Exporter(directory.path().to_path_buf()), None, asker);
        assert!(came, "{lines:?}");
        assert_eq!(
            lines,
            [
                "exportable refused: the key is not the brake log's checkpoint key: its \
                 attributes are 0x00040460",
                "fixed signed"
            ]
        );
        let checkpoint = CheckpointHead {
            size: 1,
            root: [1; 32],
            anchored: None,
            pruned: None,
        };
        assert_eq!(
            *requests.borrow(),
            [
                Request::SignCheckpoint {
                    kept: vec![1, 2],
                    checkpoint
                },
                Request::SignCheckpoint {
                    kept: vec![3, 4],
                    checkpoint
                }
            ]
        );
    }

    /// Verifies: REQ-TPM-32. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn exporter_fails_said_where_a_key_is_answered_otherwise_or_not_there() {
        let directory = atomos_testkit::shallow::directory("testd").expect("a directory");
        exported(directory.path());
        let (asker, _) = signer(|_| Answer::Signed(vec![5]));
        let (lines, came) = asked(&Mode::Exporter(directory.path().to_path_buf()), None, asker);
        assert!(!came);
        assert_eq!(
            lines,
            ["failed: answered with a key that can leave the TPM: Signed([5])"]
        );
        let (asker, _) = signer(|_| Answer::Refused("no".to_owned()));
        let (lines, came) = asked(&Mode::Exporter(directory.path().to_path_buf()), None, asker);
        assert!(!came);
        assert_eq!(
            lines,
            [
                "exportable refused: no",
                "failed: not signed with the key that cannot leave it: Refused(\"no\")"
            ]
        );
        for missing in ["exportable.public", "fixed.private"] {
            std::fs::remove_file(directory.path().join(missing)).expect("removed");
            let (asker, _) = signer(|_| Answer::Refused("no".to_owned()));
            let (lines, came) = asked(&Mode::Exporter(directory.path().to_path_buf()), None, asker);
            assert!(!came);
            let said = format!(
                "failed: {} not read: ",
                directory.path().join(missing).display()
            );
            assert!(
                lines.last().is_some_and(|line| line.starts_with(&said)),
                "{lines:?}"
            );
            exported(directory.path());
        }
    }
}
