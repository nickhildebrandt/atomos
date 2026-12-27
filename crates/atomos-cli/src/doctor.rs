// SPDX-License-Identifier: Apache-2.0

//! `atomos doctor`: this machine's hardware, as its kernel and its
//! processor say it, held to what an image needs (Q-318, M3.21, M8.12,
//! decision 0099).
//!
//! The comparison is the one the installer makes before it writes and a
//! machine's updater before it writes a version
//! ([`atomos_hardware::judged`]): what one of them refuses, the doctor says
//! is missing. Below the minimum it exits with [`SHORT`], the code roadmap
//! M3.42 gives a subject that is wrong; below the recommended level alone
//! each shortfall is a held finding of the catalogue's
//! `below-recommended-*`, said with the configuration's reason where it
//! acknowledged it, as the build's record carries those
//! ([`atomos_config::requirements::Acknowledged`]) -- said as the installer
//! says them. Secure Boot the firmware has and does not enforce is an
//! error of its own, whatever the image: a machine whose firmware starts
//! anything it is given is not the one atomos runs on. Without an image it
//! says what the machine has and nothing else it is held to.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Error};
use atomos_config::requirements::Acknowledged;
use atomos_config::warnings::Said;
use atomos_hardware::capability::Capability;
use atomos_hardware::inventory::Inventory;
use atomos_hardware::judged::{self, Judgement, Shortfall};
use atomos_hardware::requirements::{Bound, Requirements};
use atomos_hardware::sysfs::SecureBoot;
use atomos_output::envelope::{self, Finding};
use atomos_output::{Output, Summary};

use crate::command_line::arguments::DoctorArguments;

/// What `atomos doctor` exits with when the machine falls short of the
/// image's minimum, or its firmware does not enforce Secure Boot: what is
/// wrong with the subject, as roadmap M3.42 gives every command, distinct
/// from hardware that could not be read (1).
pub(crate) const SHORT: u8 = 4;

/// `atomos doctor`, with what it is told: what it exits with.
///
/// # Errors
///
/// An image whose record says nothing of its requirements, or hardware that
/// does not read.
pub(crate) fn command(arguments: &DoctorArguments, output: &Output) -> Result<ExitCode, Error> {
    examined(
        arguments,
        (Path::new("/"), atomos_hardware::cpuid::capabilities()),
        output,
    )
}

/// What the doctor finds of a machine: what it has, what the image needs
/// where one is named, with what its record acknowledges of the hardware,
/// how the machine is judged against it, and each shortfall of the
/// recommended level as it is said.
#[derive(Debug)]
struct Found {
    inventory: Inventory,
    image: Option<(Requirements, Acknowledged)>,
    judgement: Judgement,
    said: Vec<Said>,
}

/// What the doctor finds, as `arguments` ask, of the machine whose root is
/// `root` and whose processor has `processor`.
///
/// # Errors
///
/// As [`command`].
fn found(
    arguments: &DoctorArguments,
    (root, processor): (&Path, BTreeSet<Capability>),
) -> Result<Found, Error> {
    let image = arguments
        .image
        .as_deref()
        .map(|built| Ok::<_, anyhow::Error>((required(built)?, acknowledged(built)?)))
        .transpose()?;
    let inventory = Inventory::of(root, processor).context("reading this machine's hardware")?;
    let (judgement, said) =
        image
            .as_ref()
            .map_or_else(Default::default, |(requirements, acknowledged)| {
                let judgement = judged::judged(requirements, &inventory);
                let said = atomos_config::requirements::said(acknowledged, &judgement);
                (judgement, said)
            });
    Ok(Found {
        inventory,
        image,
        judgement,
        said,
    })
}

/// [`command`] on the machine `machine` is, a root and what its processor
/// has: what it finds said, and what it exits with.
fn examined(
    arguments: &DoctorArguments,
    machine: (&Path, BTreeSet<Capability>),
    output: &Output,
) -> Result<ExitCode, Error> {
    let found = found(arguments, machine)?;
    let requirements = found.image.as_ref().map(|(requirements, _)| requirements);
    if arguments.json {
        atomos_output::answer(&answered(&found)?);
    } else {
        output.summary(&table("This machine", &found.inventory.rows()));
        match requirements {
            Some(requirements) => {
                output.summary(&table(crate::build::NEEDS, &requirements.rows()));
            }
            None => output.note(
                "no image is named, so the machine is held to nothing but Secure Boot: `--image` \
                 names the build whose record says what it needs",
            ),
        }
    }
    crate::reading::warned(output, &found.said);
    let unenforced = unenforced(found.inventory.secure_boot);
    if let Some(why) = unenforced {
        output.finding(&atomos_config::warnings::SECURE_BOOT_NOT_ENFORCED, why);
    }
    let refuses = found.judgement.refuses();
    if refuses {
        for shortfall in found.judgement.below(Bound::Minimum) {
            output.finding(
                &atomos_config::warnings::BELOW_IMAGE_MINIMUM,
                &shortfall.to_string(),
            );
        }
        output.note(&format!(
            "the machine falls short of the image's minimum, which the installer and every \
             update refuse: it exits with {SHORT}"
        ));
    }
    if refuses || unenforced.is_some() {
        return Ok(ExitCode::from(SHORT));
    }
    Ok(ExitCode::SUCCESS)
}

/// What is wrong with Secure Boot in the state `state`: nothing where the
/// firmware enforces it, or has none -- which the image's minimum, where
/// one is named, says is short.
fn unenforced(state: SecureBoot) -> Option<&'static str> {
    match state {
        SecureBoot::On | SecureBoot::Absent => None,
        SecureBoot::Off => Some(
            "Secure Boot is off: the firmware starts whatever it is given, with whatever command \
             line a boot entry hands it, and nothing holds the machine to atomos's signed images \
             -- turn it on in the firmware's setup",
        ),
        SecureBoot::SetupMode => Some(
            "Secure Boot is in setup mode: the firmware holds no platform key, starts whatever it \
             is given, and lets anybody enrol their own keys -- enrol the project's (`atomos \
             install` says how), or leave setup mode in the firmware's setup",
        ),
    }
}

/// The record the build at `built` -- its UKI, as `atomos install --image`
/// and `atomos publish` take it -- wrote beside it.
fn record(built: &Path) -> Result<(std::path::PathBuf, String), Error> {
    let at = built.with_extension("manifest.json");
    let record =
        std::fs::read_to_string(&at).with_context(|| format!("reading {}", at.display()))?;
    Ok((at, record))
}

/// What the build at `built` needs of a machine, as the record beside it
/// says: the one reading of it the installer, the publication and the
/// doctor share.
///
/// # Errors
///
/// A record that does not read, or one that says nothing of what the image
/// needs: a build of another atomos.
pub(crate) fn required(built: &Path) -> Result<Requirements, Error> {
    let (at, record) = record(built)?;
    atomos_engine::manifest::requirements(&record).with_context(|| {
        format!(
            "{} says nothing of what the image needs of a machine's hardware: build the \
             machine again with this atomos",
            at.display()
        )
    })
}

/// How the build at `built` says a machine below its recommended level is
/// told so, as the record beside it carries it.
///
/// # Errors
///
/// A record that does not read, or one that does not say.
pub(crate) fn acknowledged(built: &Path) -> Result<Acknowledged, Error> {
    let (at, record) = record(built)?;
    atomos_engine::manifest::acknowledged(&record).with_context(|| {
        format!(
            "{} says nothing of what the configuration acknowledges of the hardware: build the \
             machine again with this atomos",
            at.display()
        )
    })
}

/// What the build at `built` needs of a machine, as the record beside it
/// says it ([`required`], [`acknowledged`]): what an installation holds a
/// machine to (decision 0099), the image's own word rather than the
/// configuration's as it is now.
///
/// # Errors
///
/// A record that does not read, or one that says neither.
pub(crate) fn needs(built: &Path) -> Result<atomos_installer::installation::Needs, Error> {
    let reasons = acknowledged(built)?.reasons;
    Ok(atomos_installer::installation::Needs {
        requirements: required(built)?,
        acknowledged: atomos_hardware::judged::Dimension::ALL
            .into_iter()
            .filter(|dimension| reasons.contains_key(&dimension.finding()))
            .collect(),
    })
}

/// A summary of `rows`, a dimension a row, under `title`.
fn table(title: &str, rows: &[[String; 2]]) -> Summary {
    let mut summary = Summary::new(title);
    for row in rows {
        summary.row(row.clone());
    }
    summary
}

/// What the doctor found: what the machine has, what the image needs where
/// one is named (`null` where none is), and every shortfall.
#[derive(serde::Serialize)]
struct Examined<'a> {
    machine: &'a Inventory,
    requirements: Option<&'a Requirements>,
    shortfalls: &'a [Shortfall],
}

/// The answer `--json` writes of what the doctor `found`, in the one
/// envelope of every answer (roadmap M3.19): what it found as its result,
/// and what it said beside it as its findings, each with the
/// configuration's reason where it acknowledged it.
///
/// # Errors
///
/// Where the answer does not serialise: said, never an empty answer.
fn answered(found: &Found) -> Result<String, Error> {
    let findings: Vec<Finding<'_>> = found
        .said
        .iter()
        .map(|said| Finding {
            entry: said.warning.entry,
            subject: said.warning.subject.as_deref(),
            severity: said.warning.severity,
            text: &said.warning.text,
            because: said.because.as_deref(),
        })
        .collect();
    let result = Examined {
        machine: &found.inventory,
        requirements: found.image.as_ref().map(|(requirements, _)| requirements),
        shortfalls: &found.judgement.shortfalls,
    };
    envelope::written(&result, &findings).context("writing the answer as JSON")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_config::requirements::Acknowledged;
    use atomos_hardware::capability::Capability;
    use atomos_hardware::requirements::{Level, Requirements};
    use atomos_hardware::sysfs::SecureBoot;

    use super::{SHORT, answered, examined, found, required, unenforced};
    use crate::command_line::arguments::DoctorArguments;

    const GIB: u64 = 1 << 30;

    /// The EFI variables of Secure Boot, under a root.
    const SECURE_BOOT: [&str; 2] = [
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        "sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c",
    ];

    /// A machine's kernel as it says the machine's hardware, under `root`:
    /// `blocks` of memory of 128 MiB, one processor, UEFI enforcing Secure
    /// Boot, a TPM 2.0 and a disk of 64 GiB.
    pub(crate) fn a_machine(root: &Path, blocks: u32) {
        let put = |path: &str, contents: &[u8]| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, contents).expect("written");
        };
        put("sys/devices/system/cpu/online", b"0\n");
        put("sys/devices/system/memory/block_size_bytes", b"8000000\n");
        for block in 0..blocks {
            put(
                &format!("sys/devices/system/memory/memory{block}/online"),
                b"1\n",
            );
        }
        put("sys/class/tpm/tpm0/tpm_version_major", b"2\n");
        secure_boot(root, SecureBoot::On);
        put("sys/block/vda/device/vendor", b"0x1af4\n");
        put("sys/block/vda/size", b"134217728\n");
        put("sys/block/vda/removable", b"0\n");
        atomos_testkit::disks::plain_queue(root, "sys/block/vda");
    }

    /// The firmware under `root` with Secure Boot in `state`, as its two
    /// variables say it: four bytes of attributes and one of data each.
    pub(crate) fn secure_boot(root: &Path, state: SecureBoot) {
        let (enforced, setup) = match state {
            SecureBoot::Absent => (None, None),
            SecureBoot::SetupMode => (Some(0), Some(1)),
            SecureBoot::Off => (Some(0), Some(0)),
            SecureBoot::On => (Some(1), Some(0)),
        };
        for (variable, data) in SECURE_BOOT.into_iter().zip([enforced, setup]) {
            let at = root.join(variable);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            match data {
                Some(data) => std::fs::write(at, [6, 0, 0, 0, data]).expect("written"),
                None => {
                    let _ = std::fs::remove_file(at);
                }
            }
        }
    }

    /// What a processor of x86-64-v3 with AES-NI has.
    pub(crate) fn processor() -> BTreeSet<Capability> {
        [Capability::MicroarchitectureLevel, Capability::Aes].into()
    }

    /// A build at `uki` whose record says `requirements`, and the reasons
    /// its configuration acknowledged the hardware's findings with,
    /// `acknowledged`: as a build writes it
    /// ([`crate::slot::tests::a_record`]), and where either is none, that
    /// part taken out of it.
    fn a_build(
        uki: &Path,
        requirements: Option<&Requirements>,
        acknowledged: Option<&Acknowledged>,
    ) {
        let begun = crate::slot::tests::a_record_of("machine");
        let record = atomos_engine::manifest::Manifest {
            requirements: requirements.cloned().unwrap_or_default(),
            hardware_warnings: acknowledged
                .cloned()
                .unwrap_or(begun.hardware_warnings.clone()),
            ..begun
        };
        let mut record: serde_json::Value = serde_json::from_str(&record.json()).expect("JSON");
        for (field, said) in [
            ("requirements", requirements.is_some()),
            ("hardware_warnings", acknowledged.is_some()),
        ] {
            if !said && let Some(fields) = record.as_object_mut() {
                fields.remove(field);
            }
        }
        std::fs::write(uki.with_extension("manifest.json"), record.to_string()).expect("record");
    }

    fn needing(memory: u64, recommended_cores: u32) -> Requirements {
        Requirements::new(
            &Level {
                boot: GIB / 4,
                memory,
                cores: 1,
                capabilities: [Capability::MicroarchitectureLevel].into(),
                ..Level::default()
            },
            &Level {
                cores: recommended_cores,
                ..Level::default()
            },
        )
    }

    /// The configuration's acknowledgements of the hardware's findings: the
    /// processors' one, or none.
    fn acknowledging(acknowledged: bool) -> Acknowledged {
        Acknowledged {
            reasons: if acknowledged {
                [(
                    "below-recommended-processors".to_owned(),
                    "a gateway of a household".to_owned(),
                )]
                .into()
            } else {
                std::collections::BTreeMap::new()
            },
        }
    }

    fn told(image: Option<PathBuf>, json: bool) -> DoctorArguments {
        DoctorArguments { image, json }
    }

    #[test]
    fn a_machine_that_carries_the_image_passes_and_one_below_it_exits_short() {
        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().join("root");
        a_machine(&root, 16);
        let machine = || (root.as_path(), processor());
        let uki = directory.path().join("machine.efi");
        let output = atomos_output::Output::new(false);
        a_build(&uki, Some(&needing(GIB, 1)), Some(&acknowledging(false)));
        let code = examined(&told(Some(uki.clone()), false), machine(), &output).expect("examined");
        assert_eq!(code, ExitCode::SUCCESS);
        // Twice the memory it has: short of the minimum.
        a_build(
            &uki,
            Some(&needing(4 * GIB, 8)),
            Some(&acknowledging(false)),
        );
        let code = examined(&told(Some(uki.clone()), true), machine(), &output).expect("examined");
        assert_eq!(code, ExitCode::from(SHORT));
        // No image: what it has, held to nothing but Secure Boot.
        let code = examined(&told(None, false), machine(), &output).expect("examined");
        assert_eq!(code, ExitCode::SUCCESS);
        // Below the recommended level alone: held, said, and it passes --
        // the installer is the one that refuses to write it.
        a_build(&uki, Some(&needing(GIB, 8)), Some(&acknowledging(false)));
        let code = examined(&told(Some(uki), false), machine(), &output).expect("examined");
        assert_eq!(code, ExitCode::SUCCESS);
        // Secure Boot the firmware has and does not enforce: short, whatever
        // the image; and one without it, judged by the image alone.
        for (state, code) in [
            (SecureBoot::Off, ExitCode::from(SHORT)),
            (SecureBoot::SetupMode, ExitCode::from(SHORT)),
            (SecureBoot::Absent, ExitCode::SUCCESS),
        ] {
            secure_boot(&root, state);
            let examined = examined(&told(None, false), machine(), &output).expect("examined");
            assert_eq!(examined, code, "{state}");
        }
    }

    #[test]
    fn secure_boot_not_enforced_is_said_with_what_to_do() {
        assert_eq!(unenforced(SecureBoot::On), None);
        assert_eq!(unenforced(SecureBoot::Absent), None);
        let off = unenforced(SecureBoot::Off).expect("off");
        assert!(
            off.starts_with("Secure Boot is off") && off.ends_with("in the firmware's setup"),
            "{off}"
        );
        let setup = unenforced(SecureBoot::SetupMode).expect("setup mode");
        assert!(setup.contains("enrol the project's"), "{setup}");
    }

    #[test]
    fn a_record_without_requirements_or_acknowledgements_and_hardware_that_does_not_read_are_errors()
     {
        let directory = tempfile::tempdir().expect("directory");
        let uki = directory.path().join("machine.efi");
        let why = atomos_error::said(required(&uki).expect_err("no record").as_ref());
        assert!(why.starts_with("reading "), "{why}");
        a_build(&uki, None, None);
        let why = atomos_error::said(required(&uki).expect_err("no requirements").as_ref());
        assert!(
            why.ends_with("build the machine again with this atomos"),
            "{why}"
        );
        let root = directory.path().join("root");
        a_machine(&root, 16);
        a_build(&uki, Some(&needing(GIB, 1)), None);
        let why =
            found(&told(Some(uki), false), (&root, processor())).expect_err("no acknowledgements");
        assert!(
            atomos_error::said(why.as_ref())
                .contains("says nothing of what the configuration acknowledges of the hardware"),
            "{why}"
        );
        let output = atomos_output::Output::new(false);
        let error = examined(
            &told(None, false),
            (&directory.path().join("nothing"), processor()),
            &output,
        )
        .expect_err("no hardware");
        assert_eq!(error.to_string(), "reading this machine's hardware");
    }

    #[test]
    fn the_answer_carries_the_machine_the_requirements_every_shortfall_and_each_reason() {
        // Requirement: doctor's `--json` answer is the one envelope, its
        // warnings findings in the catalogue's one shape (roadmap M3.19,
        // decision 0154). Technique: partition -- acknowledged, not, and
        // no image named. Oracle: the envelope's specification.
        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().join("root");
        a_machine(&root, 8);
        let uki = directory.path().join("machine.efi");
        // A gibibyte against two at the minimum; one processor against four
        // recommended, which the configuration acknowledges.
        a_build(&uki, Some(&needing(2 * GIB, 4)), Some(&acknowledging(true)));
        let examined = found(&told(Some(uki.clone()), true), (&root, processor())).expect("found");
        assert_eq!(examined.said.len(), 1);
        assert_eq!(
            examined.said[0].because.as_deref(),
            Some("a gateway of a household")
        );
        assert_eq!(
            examined.said[0].warning.entry.kind,
            atomos_catalogue::Kind::Held
        );
        let text = answered(&examined).expect("written");
        let answer: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert!(answer.get("version").is_none(), "no version before 1.0");
        assert_eq!(answer["result"]["machine"]["cores"], 1);
        assert_eq!(answer["result"]["machine"]["secure_boot"], "on");
        assert_eq!(
            answer["result"]["requirements"]["minimum"]["memory"],
            2 * GIB
        );
        let shortfalls = answer["result"]["shortfalls"]
            .as_array()
            .expect("shortfalls");
        assert_eq!(shortfalls.len(), 2, "{text}");
        assert_eq!(shortfalls[0]["dimension"], "memory");
        assert_eq!(shortfalls[0]["bound"], "minimum");
        let finding = &answer["findings"][0];
        assert_eq!(finding["id"], "below-recommended-processors");
        assert_eq!(finding["kind"], "held until acknowledged");
        assert_eq!(finding["text"], examined.said[0].warning.text);
        assert_eq!(finding["because"], "a gateway of a household");
        // Its severity as the risk analysis weighed it, absent where it did
        // not: a missing member reads as null.
        assert_eq!(
            finding["severity"],
            examined.said[0]
                .warning
                .severity
                .map_or(serde_json::Value::Null, |severity| severity.word().into())
        );
        assert!(text.ends_with("}\n"));
        // Unacknowledged: no reason carried.
        a_build(
            &uki,
            Some(&needing(2 * GIB, 4)),
            Some(&acknowledging(false)),
        );
        let examined = found(&told(Some(uki), true), (&root, processor())).expect("found");
        let text = answered(&examined).expect("written");
        let answer: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(
            answer["findings"][0]["id"], "below-recommended-processors",
            "{text}"
        );
        assert!(answer["findings"][0].get("because").is_none(), "{text}");
        // No image: nothing needed, nothing short.
        let none = answered(&found(&told(None, true), (&root, processor())).expect("found"))
            .expect("written");
        assert!(none.contains("\"requirements\": null"), "{none}");
        assert!(none.contains("\"shortfalls\": []"), "{none}");
    }
}
