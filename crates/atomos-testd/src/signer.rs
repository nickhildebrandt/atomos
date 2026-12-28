// SPDX-License-Identifier: Apache-2.0

//! The device signer asked as the test's own units ask it (roadmap M4.69,
//! decision 0065 as amended 2026-12-23), each answer a line on the console
//! the QEMU claims `signer::*` read: a unit admitted to make the journal's
//! anchor key and sign a boot's start asks in the moment (`early`), one
//! admitted to check the key and sign asks once the moment has ended
//! (`late`), and a unit the image admits to nothing asks to make a key
//! (`stranger`).
//!
//! The key `early` makes is kept in a file for `late`, as a caller keeps
//! its kept key; the boot is the one systemd hands on
//! ([`atomos_signer::BOOT`], `%b`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::public_key::{self, Curve as KeyCurve};
use atomos_signer::client;
use atomos_signer::message;
use atomos_signer::protocol::{Answer, BootStart, Curve, Request};

/// What each line this says begins with.
const SAID: &str = "SIGNER";

/// The public half of the epoch's key a test's boot start names: what the
/// signer signs is its own message around it, whatever it is.
const EPOCH_KEY: &[u8] = b"the test's epoch";

/// How the signer is asked: in the moment, after it -- each with the file
/// the key is kept in -- or by a unit admitted to nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `early KEPT`.
    Early(PathBuf),
    /// `late KEPT`.
    Late(PathBuf),
    /// `stranger`.
    Stranger,
}

impl Mode {
    /// Its command's word, which each line it says names.
    fn word(&self) -> &'static str {
        match self {
            Self::Early(_) => "early",
            Self::Late(_) => "late",
            Self::Stranger => "stranger",
        }
    }
}

/// `ask-signer early KEPT`, `ask-signer late KEPT` or `ask-signer
/// stranger`: the signer at its socket asked as `mode` says, its answers
/// said; 0 where each answer is the one the mode expects.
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
        Mode::Late(kept) => late(kept, boot, &mut asker, &mut lines),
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

/// In the moment: the anchor key made and kept in `kept`, and this boot's
/// start signed by it, the signature held to the public half it answered.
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
    let bytes = hex::decode(boot.replace('-', ""))
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .ok_or_else(|| format!("{boot:?} is no boot's identifier"))?;
    Ok(BootStart {
        boot: bytes,
        count: 1,
        epoch_key: EPOCH_KEY.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use atomos_signer::client;
    use atomos_signer::protocol::{Answer, Curve, KeyPublic, Request};

    use super::{Mode, asked};

    /// The boot of every case: as systemd says one.
    const BOOT: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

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
            spki: hex::decode(SPKI).expect("hexadecimal"),
            name: vec![0, 11],
        }
    }

    /// Its signature of [`BOOT`]'s start.
    fn signature() -> Vec<u8> {
        hex::decode(SIGNATURE).expect("hexadecimal")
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
                kept: b"kept".to_vec(),
                public: public(),
            },
            Request::SignBootStart { .. } => Answer::Signed(signature()),
            Request::CheckJournalAnchor { .. } => Answer::Refused("unasked".to_owned()),
        });
        let (lines, came) = asked(&Mode::Early(kept.clone()), Some(BOOT), asker);
        assert!(came, "{lines:?}");
        assert_eq!(
            lines,
            [
                "created: P256",
                "signed in the moment: the signature is the key's"
            ]
        );
        assert_eq!(std::fs::read(&kept).expect("kept"), b"kept");
        let Request::SignBootStart { kept, start } = &requests.borrow()[1] else {
            panic!("{requests:?}");
        };
        assert_eq!(
            (kept.as_slice(), start.boot, start.count),
            (&b"kept"[..], [0x5a; 16], 1)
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
                kept: b"kept".to_vec(),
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
                kept: b"kept".to_vec(),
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
                kept: b"kept".to_vec(),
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
            kept: b"kept".to_vec(),
            public: public(),
        });
        let (lines, _) = asked(
            &Mode::Early(directory.path().to_path_buf()),
            Some(BOOT),
            asker,
        );
        assert!(lines[0].contains("not written"), "{lines:?}");
        let (asker, _) = signer(move |request| match request {
            Request::CreateJournalAnchor => Answer::Created {
                kept: b"kept".to_vec(),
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
}
