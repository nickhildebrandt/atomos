// SPDX-License-Identifier: Apache-2.0

//! The TPM's record of the latest time the machine vouches for, as the
//! steerer reads and writes it ([`atomos_time::vouched::InTheTpm`]), held
//! to a software TPM (`swtpm`) whose storage parent is kept as systemd
//! keeps one: missing until atomos Setup lays it, unwritten once laid,
//! then holding what was written, and nought once forgotten; and a TPM
//! that does not answer said, nothing written.

use atomos_cryptography::tpm::{Device, Tpm};
use atomos_cryptography::tpm_policy::nv::NvIndex;
use atomos_testkit::tpm::Emulator;
use atomos_time::vouched::{self, Anchor, InTheTpm};
use atomos_tpm::nv;
use atomos_tpm::parent;

/// Verifies: REQ-TIME-266, REQ-TIME-267, REQ-TIME-268. Technique:
/// state-transition. Oracle: reference (the TPM's own NV commands, as
/// swtpm answers them).
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_record_is_read_written_and_forgotten_in_the_tpm() {
    let directory = atomos_testkit::shallow::directory("time-vouched").expect("a directory");
    let emulator = Emulator::started(directory.path());
    emulator.with_parent("ecc256:aes128cfb", directory.path());
    let device = Device::Emulator {
        port: emulator.port(),
    };
    let mut record = InTheTpm(device);
    // Not laid: missing, said by the reader; nothing forgotten.
    assert_eq!(
        record.read(),
        Err(atomos_tpm::Error::Missing(NvIndex::Vouched))
    );
    assert!(vouched::forget(&mut record).is_err());
    // Laid as atomos Setup lays it: unwritten.
    {
        let mut tpm = Tpm::open(device).expect("the TPM answers");
        let parent = parent::take(&mut tpm).expect("a parent");
        nv::define(&mut tpm, &parent, NvIndex::Vouched, &[]).expect("defined");
    }
    assert_eq!(record.read().expect("read"), None);
    // Written, and read back; written again, later.
    record.write(1_798_761_600).expect("written");
    assert_eq!(record.read().expect("read"), Some(1_798_761_600));
    record.write(1_798_848_000).expect("written");
    assert_eq!(record.read().expect("read"), Some(1_798_848_000));
    // Forgotten: what it held said, nought written.
    assert_eq!(
        vouched::forget(&mut record).expect("forgotten"),
        Some(1_798_848_000)
    );
    assert_eq!(record.read().expect("read"), Some(0));
    // A TPM that does not answer: said, nothing written.
    drop(emulator);
    let mut gone = InTheTpm(device);
    assert!(gone.read().is_err());
    assert!(gone.write(1_798_934_400).is_err());
}
