// SPDX-License-Identifier: Apache-2.0

//! `tpm-parameters`: the key sizes the machine's TPM takes, and whether it
//! makes and signs with a key of each RSA size it takes -- claim L5 of
//! research ms-own-keys (section 6.2), which learns whether a Management
//! Plane on a machine of this class can hold its Secure Boot leaf in its
//! TPM (RSA-4096, or RSA-3072 for a recorded key set: crypto-policy 3.6)
//! or keeps it sealed to the TPM instead (section 3.3; roadmap M9.67).
//!
//! Each size is asked by `TPM2_TestParms` -- RSA of 2048, 3072 and 4096
//! bits with RSASSA over SHA-256, ECDSA on NIST P-256 and P-384 -- and an
//! RSA size no TPM has, 1000 bits, which must be refused: a TPM that takes
//! it says yes to everything, and its answers say nothing. Each RSA size
//! taken is then made: a signing key in the null hierarchy, timed, which
//! signs a digest and checks its own signature, and is flushed. RSA-2048 is
//! what the claim holds the TPM to: every machine's PCR policy keys are of
//! that size (Q-202); the larger sizes are recorded, not required.
//!
//! Nothing outlives the run: the null hierarchy's objects, flushed; no
//! failure an authorization could count.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use crate::command::Settings;
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::tpm::commands::{
    NIST_P256, NIST_P384, NULL_HIERARCHY, create_primary, ecc_asked, flushed, rsa_asked, sign,
    signing_key, test_parameters, verify_signature,
};
use crate::tpm::{DEVICE, Error};

/// The claim's word.
pub const CLAIM: &str = "tpm-parameters";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["M9.67", "Q-489", "Q-202", "0263"];

/// The RSA sizes asked, the one every machine needs first.
pub const RSA_SIZES: [u16; 3] = [2048, 3072, 4096];

/// The RSA size no TPM has, which a TPM's `TPM2_TestParms` must refuse.
pub const NO_SIZE: u16 = 1000;

/// The ECC curves asked, by their measure's name.
const CURVES: [(&str, u16); 2] = [("ecc-p256", NIST_P256), ("ecc-p384", NIST_P384)];

/// What the TPM answered of one RSA size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Size {
    /// `TPM2_TestParms` refused it, with this code.
    Refused(u32),
    /// Taken, and a key asked for in this time: made, signing and its
    /// signature holding, or the command and code that refused making,
    /// signing or checking.
    Made {
        /// How long the TPM took to make the key.
        took: Duration,
        /// Where signing or checking was refused: the command and the code.
        refused: Option<(&'static str, u32)>,
    },
}

/// What the claim found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Each RSA size of [`RSA_SIZES`] with what the TPM answered.
    pub sizes: Vec<(u16, Size)>,
    /// Each curve with whether it is taken.
    pub curves: Vec<(&'static str, bool)>,
    /// Whether the size no TPM has was taken.
    pub no_size_taken: bool,
}

/// Whether the TPM takes `parameters`: `Ok(None)` where it does, the code
/// where it refuses.
fn taken(
    device: &mut (impl Read + Write + ?Sized),
    parameters: &[u8],
) -> Result<Option<u32>, Error> {
    match test_parameters(device, parameters) {
        Ok(()) => Ok(None),
        Err(Error::Refused { code, .. }) => Ok(Some(code)),
        Err(error) => Err(error),
    }
}

/// A key of `bits` made, its signature made and checked, and flushed.
fn made(device: &mut (impl Read + Write + ?Sized), bits: u16) -> Result<Size, Error> {
    let label = format!("atomos tpm-parameters {bits}");
    // Worked out before the key is made, so that nothing the TPM holds is
    // left behind where the kernel cannot be asked.
    let digest = crate::tpm::sha256(label.as_bytes())?;
    let started = Instant::now();
    let key = match create_primary(device, NULL_HIERARCHY, &signing_key(bits, label.as_bytes())) {
        Ok(key) => key,
        Err(Error::Refused { command, code }) => {
            return Ok(Size::Made {
                took: started.elapsed(),
                refused: Some((command, code)),
            });
        }
        Err(error) => return Err(error),
    };
    let took = started.elapsed();
    let signed = sign(device, key.handle, &digest)
        .and_then(|signature| verify_signature(device, key.handle, &digest, &signature));
    flushed(device, key.handle)?;
    let refused = match signed {
        Ok(_) => None,
        Err(Error::Refused { command, code }) => Some((command, code)),
        Err(error) => return Err(error),
    };
    Ok(Size::Made { took, refused })
}

/// What the TPM `device` answered.
fn found(device: &mut (impl Read + Write + ?Sized)) -> Result<Found, Error> {
    let no_size_taken = taken(device, &rsa_asked(NO_SIZE))?.is_none();
    let mut sizes = Vec::new();
    for bits in RSA_SIZES {
        let size = match taken(device, &rsa_asked(bits))? {
            Some(code) => Size::Refused(code),
            None => made(device, bits)?,
        };
        sizes.push((bits, size));
    }
    let mut curves = Vec::new();
    for (word, curve) in CURVES {
        curves.push((word, taken(device, &ecc_asked(curve))?.is_none()));
    }
    Ok(Found {
        sizes,
        curves,
        no_size_taken,
    })
}

/// The record of what the claim found.
#[must_use]
pub fn judged(found: &Found) -> Record {
    let mut evidence = Vec::new();
    let mut measures = Vec::new();
    let mut largest = 0;
    let mut required = false;
    for (bits, size) in &found.sizes {
        let (resident, said) = match size {
            Size::Refused(code) => (
                false,
                format!("refused by TPM2_TestParms with code {code:#x}"),
            ),
            Size::Made {
                took,
                refused: None,
            } => {
                measures.push(Measure::new(
                    &format!("rsa-{bits}-made"),
                    i64::try_from(took.as_millis()).unwrap_or(i64::MAX),
                    Unit::Milliseconds,
                ));
                (
                    true,
                    format!(
                        "taken; a key made in {} ms, which signed and whose signature held",
                        took.as_millis()
                    ),
                )
            }
            Size::Made {
                took,
                refused: Some((command, code)),
            } => (
                false,
                format!(
                    "taken; a key made in {} ms, but {command} refused with code {code:#x}",
                    took.as_millis()
                ),
            ),
        };
        if resident {
            largest = largest.max(*bits);
            required |= *bits == RSA_SIZES[0];
        }
        measures.push(Measure::new(
            &format!("rsa-{bits}"),
            i64::from(resident),
            Unit::Count,
        ));
        evidence.push(format!("RSA {bits} bits: {said}"));
    }
    for (word, taken) in &found.curves {
        measures.push(Measure::new(word, i64::from(*taken), Unit::Count));
        evidence.push(format!(
            "{word}: {}",
            if *taken { "taken" } else { "refused" }
        ));
    }
    measures.insert(
        0,
        Measure::new("largest-rsa", i64::from(largest), Unit::Count),
    );
    let verdict = if found.no_size_taken {
        evidence.push(format!(
            "TPM2_TestParms took RSA of {NO_SIZE} bits, a size no TPM has: its answers say nothing"
        ));
        Verdict::Invalid
    } else if required {
        evidence.push(format!(
            "RSA of {NO_SIZE} bits refused, as every TPM refuses it; RSA-2048, every machine's PCR policy key, is made and signs here"
        ));
        Verdict::Held
    } else {
        evidence.push("RSA-2048 is not made and signed with: no PCR policy key of decision 0065 can live in this TPM".to_owned());
        Verdict::Failed
    };
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim asked of the TPM `device`.
#[must_use]
pub fn asked(device: &mut (impl Read + Write + ?Sized)) -> Record {
    match found(device) {
        Ok(found) => judged(&found),
        Err(error) => unanswered(
            match error {
                Error::Refused { .. } => Verdict::Failed,
                _ => Verdict::Invalid,
            },
            format!(
                "the TPM was not asked to the end: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// A record of nothing asked, with `verdict` and why.
fn unanswered(verdict: Verdict, why: String) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: vec![Measure::new("largest-rsa", 0, Unit::Count)],
        evidence: vec![why],
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Record {
    match crate::tpm::open(&machine.path(DEVICE)) {
        Ok(mut device) => asked(&mut *device),
        Err(error) => unanswered(
            Verdict::Unmet,
            format!("no TPM to ask at {DEVICE}: {}", atomos_error::said(&error)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Found, NO_SIZE, Size, asked, judged, run};
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::record::{Record, Verdict};
    use crate::tpm::commands::rsa_asked;
    use crate::tpm::tests::simulated::{self, Simulated};

    fn measure(record: &Record, name: &str) -> i64 {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map_or_else(
                || panic!("no measure {name}: {record:?}"),
                |measure| measure.value,
            )
    }

    fn said(record: &Record, words: &[&str]) -> bool {
        record
            .evidence
            .iter()
            .any(|line| words.iter().all(|word| line.contains(word)))
    }

    #[test]
    fn a_tpm_of_rsa_2048_and_3072_and_p_256_holds_and_records_its_largest_size() {
        // Partition of the sizes: taken and made (2048, 3072), refused
        // (4096); the curves taken (P-256) and refused (P-384); the size no
        // TPM has refused. Oracle: TPM 2.0 Part 3's TPM2_TestParms, and the
        // claim's rule that RSA-2048 is required and the rest recorded.
        let mut tpm = Simulated::new(&[]);
        let record = asked(&mut tpm);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.measures[0].name, "largest-rsa");
        assert_eq!(measure(&record, "largest-rsa"), 3072);
        assert_eq!(measure(&record, "rsa-2048"), 1);
        assert_eq!(measure(&record, "rsa-3072"), 1);
        assert_eq!(measure(&record, "rsa-4096"), 0);
        assert_eq!(measure(&record, "ecc-p256"), 1);
        assert_eq!(measure(&record, "ecc-p384"), 0);
        assert!(measure(&record, "rsa-3072-made") >= 0);
        assert!(
            said(&record, &["RSA 4096 bits", "refused by TPM2_TestParms"]),
            "{record:?}"
        );
        assert!(
            said(
                &record,
                &["RSA 2048 bits", "signed and whose signature held"]
            ),
            "{record:?}"
        );
        assert_eq!(tpm.loaded(), 0);
    }

    #[test]
    fn a_tpm_that_takes_a_size_no_tpm_has_says_nothing() {
        // Breaker of the oracle itself: TestParms that says yes to RSA-1000.
        let mut tpm = Simulated::new(&[]);
        tpm.supported.push(rsa_asked(NO_SIZE));
        let record = asked(&mut tpm);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(said(&record, &["a size no TPM has"]), "{record:?}");
    }

    #[test]
    fn a_tpm_without_rsa_2048_fails() {
        // Breaker: RSA-2048 refused, every PCR policy key impossible.
        let mut tpm = Simulated::new(&[]);
        tpm.supported = vec![rsa_asked(3072)];
        let record = asked(&mut tpm);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "largest-rsa"), 3072);
    }

    #[test]
    fn a_size_taken_whose_key_is_not_made_or_does_not_sign_is_not_resident() {
        // Partition of a taken size's making: CreatePrimary refused, Sign
        // refused; each recorded with its command, neither resident, so the
        // claim fails without RSA-2048.
        for (refused, command) in [(0x131, "TPM2_CreatePrimary"), (0x15d, "TPM2_Sign")] {
            let mut tpm = Simulated::new(&[]);
            tpm.refusing = vec![refused];
            let record = asked(&mut tpm);
            assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
            assert!(
                said(&record, &["RSA 2048 bits", command, "0x101"]),
                "{record:?}"
            );
            assert_eq!(measure(&record, "rsa-2048"), 0);
            assert_eq!(tpm.loaded(), 0);
        }
    }

    #[test]
    fn a_tpm_that_refuses_testparms_itself_or_cannot_be_reached_is_said() {
        // TestParms refused with another code than a size's is still the
        // TPM's answer of that size; a channel that answers nothing leaves
        // the claim invalid; a refusal while a key is flushed fails it.
        let mut tpm = Simulated::new(&[]);
        tpm.refusing = vec![0x18a];
        let record = asked(&mut tpm);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        let mut flushing = Simulated::new(&[]);
        flushing.refusing = vec![0x165];
        let record = asked(&mut flushing);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            said(&record, &["not asked to the end", "TPM2_FlushContext"]),
            "{record:?}"
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        let device = machine.path(crate::tpm::DEVICE);
        std::fs::create_dir_all(device.parent().expect("a parent")).expect("a directory");
        std::fs::write(&device, b"").expect("a device of nothing");
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(simulated::FAILURE, 0x101);
    }

    #[test]
    fn a_tpm_gone_while_a_key_is_made_or_signs_leaves_the_claim_invalid_and_nothing_loaded() {
        // Fault injection: CreatePrimary, then Sign, answered with nothing --
        // no refusal, so no answer of the TPM's to judge; the key made before
        // the silent Sign is flushed all the same.
        for (silent, command) in [(0x131, "TPM2_CreatePrimary"), (0x15d, "TPM2_Sign")] {
            let mut tpm = Simulated::new(&[]);
            tpm.silent = vec![silent];
            let record = asked(&mut tpm);
            assert_eq!(record.verdict, Verdict::Invalid, "{command}: {record:?}");
            assert!(
                said(&record, &["not asked to the end", "before its header"]),
                "{command}: {record:?}"
            );
            assert_eq!(tpm.loaded(), 0, "{command}");
        }
    }

    #[test]
    fn a_tpm_that_could_not_answer_leaves_the_claim_invalid_never_a_size_refused() {
        // Fault injection: TestParms, CreatePrimary, then Sign answered with
        // TPM_RC_YIELDED -- a warning says the TPM could not, not that it
        // has no such key; were it counted, RSA-2048 would be "refused" and
        // the claim fail against Q-489's key choice.
        for (yielding, command) in [
            (0x18a, "TPM2_TestParms"),
            (0x131, "TPM2_CreatePrimary"),
            (0x15d, "TPM2_Sign"),
        ] {
            let mut tpm = Simulated::new(&[]);
            tpm.yielding = vec![yielding];
            let record = asked(&mut tpm);
            assert_eq!(record.verdict, Verdict::Invalid, "{command}: {record:?}");
            assert!(
                said(&record, &["not asked to the end", command, "0x908"]),
                "{command}: {record:?}"
            );
            assert_eq!(tpm.loaded(), 0, "{command}");
        }
    }

    #[test]
    fn a_checked_signature_refused_is_recorded_with_its_command() {
        // The judgement of a key made whose signature did not hold.
        let found = Found {
            sizes: vec![(
                2048,
                Size::Made {
                    took: Duration::from_millis(9),
                    refused: Some(("TPM2_VerifySignature", 0x2db)),
                },
            )],
            curves: Vec::new(),
            no_size_taken: false,
        };
        let record = judged(&found);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            said(&record, &["made in 9 ms", "TPM2_VerifySignature", "0x2db"]),
            "{record:?}"
        );
    }
}
