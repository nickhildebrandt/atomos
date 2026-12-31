// SPDX-License-Identifier: Apache-2.0

//! What a real machine carries for its hardware.
//!
//! **The devices' firmware**, on every real machine: what the kernel step
//! laid from linux-firmware's release and SOF's for the drivers its image
//! carries, whatever their licence (D-20261229-1147-10;
//! [`crate::proprietary`]) -- each file of it named with its SHA-256 in the
//! record the step writes beside it ([`FIRMWARE_RECORD`]): one closure,
//! laid and claimed from the same list, never a second one (roadmap
//! M24.15). **The processor's microcode**, for
//! both vendors -- nearly every update is a published vulnerability -- on
//! every real machine: among the record's files, Intel's and AMD's. Neither
//! on a virtual machine: the kernel loads no microcode under a hypervisor,
//! and virtual hardware needs no blobs: a `vm` target carries no firmware,
//! whatever hardware category it names (Q-466). The revision the processor runs is claimed on every
//! machine, whoever applied it: it is what somebody compares against a
//! vendor's advisory.
//!
//! ## What the revision claim can and cannot say
//!
//! The owner asked for a claim that reads the microcode revision out of
//! `/proc/cpuinfo`, and it is here: the kernel reports the revision the
//! processor is running, which is the number somebody compares against a
//! vendor advisory. What it cannot say on its own is that *our* update was the
//! one applied — in a virtual machine the hypervisor decides the revision and
//! refuses updates from the guest, so the test machine reports whatever it was
//! given. That the update reaches the kernel early is proved where it can be:
//! the delivery step's own test finds both files at the start of the initrd.

use super::{Breaker, Check, Expectation, FIRMWARE_RECORD, Level, Origin, Why, quoted};
use crate::schema::Config;

/// Where the microcode of each vendor is laid, as the record names its
/// files: what the delivery reads into the initramfs
/// (`atomos_engine::deliver`).
const MICROCODE: [(&str, &str); 2] = [
    ("intel", "/usr/lib/firmware/intel-ucode/"),
    ("amd", "/usr/lib/firmware/amd-ucode/microcode_amd"),
];

/// A breaker that takes the record's lines holding `needle` away -- or,
/// with none, spoils its first line -- and puts the record back.
fn off_the_record(needle: Option<&str>) -> Breaker {
    let script = needle.map_or_else(|| "1s/^/0/".to_owned(), |needle| format!("\\|{needle}|d"));
    Breaker::Commands {
        breaks: format!(
            "cp -p {FIRMWARE_RECORD} /run/atomos-broken-firmware && sed -i {} {FIRMWARE_RECORD}",
            quoted(&script)
        ),
        mends: format!("mv /run/atomos-broken-firmware {FIRMWARE_RECORD}"),
        outcome: atomos_test_world::answer::Outcome::Otherwise,
    }
}

/// The revision on every machine -- and on a real machine the firmware and
/// the microcode.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = vec![Expectation {
        breaker: Breaker::Unbreakable(
            Why::Hardware,
            "the kernel's own report of what the processor runs, which nothing on a running \
                 machine changes",
        ),
        id: "base:microcode/revision".to_owned(),
        // What the kernel reports: adopted, in the sense that it is what
        // the processor runs; whether it is our update is said above.
        level: Level::Two,
        origin: Origin::defaulted("base"),
        check: Check::FileContains {
            path: "/proc/cpuinfo".to_owned(),
            // The field and the start of a hexadecimal number, so that a
            // kernel that stopped reporting the revision is a failure.
            needle: "microcode\t: 0x".to_owned(),
        },
    }];
    if !super::firmware_laid(config) {
        return out;
    }
    // Every file the record names is there, as it was laid: `sha256sum`
    // reads the record and checks each, and refuses one line that is not
    // of its form.
    out.push(Expectation {
        breaker: off_the_record(None),
        id: "base:firmware".to_owned(),
        level: Level::Two,
        origin: Origin::placed("target", &config.target),
        check: Check::CommandSucceeds {
            argv: [
                "sha256sum",
                "--check",
                "--strict",
                "--quiet",
                FIRMWARE_RECORD,
            ]
            .map(str::to_owned)
            .to_vec(),
        },
    });
    if crate::proprietary::microcode_and_firmware(config) {
        out.extend(MICROCODE.map(|(vendor, laid)| {
            let needle = format!("  {laid}");
            Expectation {
                breaker: off_the_record(Some(laid)),
                id: format!("base:microcode/{vendor}"),
                level: Level::Two,
                origin: Origin::defaulted("base"),
                check: Check::FileContains {
                    path: FIRMWARE_RECORD.to_owned(),
                    needle,
                },
            }
        }));
    }
    out
}

/// That the machine runs with the ID `atomos-init` kept on the ESP it booted
/// from (Q-149).
pub(super) fn machine_id(config: &Config) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "boot:machine_id_kept".to_owned(),
        // What the machine's own init did, read back from the running machine.
        level: Level::Three,
        origin: Origin::placed("target", &config.target),
        check: Check::MachineIdKept,
    }
}
