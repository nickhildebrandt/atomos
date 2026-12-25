// SPDX-License-Identifier: Apache-2.0

//! A TPM's answers, as the hardware test harness's one TPM layer reads them
//! for its claims of the TPM (`unlock-policy`, `tpm-parameters`; roadmap
//! M9.81) and for its capture's questions of what the TPM is -- its
//! endorsement keys and its fixed properties (decision 0263's capture; §7:
//! every parser boundary): the input is what the TPM answers every command
//! the harness asks, and each command's reader takes it -- to its handles
//! and parameters, or refused, never a panic. What a reader hands on is no
//! longer than what was answered.

use atomos_hardware_harness::tpm::commands::{
    Created, LOCKOUT_COUNTER, NULL_HIERARCHY, OWNER, create, create_primary, load, load_external,
    policy_digest, policy_session, property, sign, signing_key, storage_key, unseal,
    verify_signature,
};
use atomos_hardware_harness::tpm::identity::{endorsement_keys, fixed_properties};
use atomos_hardware_harness::tpm::{answered, exchanged};

/// A TPM that answers every command with the input.
struct Answering<'a> {
    answer: &'a [u8],
    left: &'a [u8],
}

impl std::io::Write for Answering<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.left = self.answer;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl std::io::Read for Answering<'_> {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let count = self.left.len().min(into.len());
        into[..count].copy_from_slice(&self.left[..count]);
        self.left = &self.left[count..];
        Ok(count)
    }
}

/// One run: the input as the answer of every command the claims ask.
fn exercise(data: &[u8]) {
    for handles in 0..3 {
        if let Ok(answer) = answered(data, "fuzzed", handles) {
            assert!(answer.parameters.len() + 4 * answer.handles.len() <= data.len());
        }
    }
    let mut tpm = Answering {
        answer: data,
        left: data,
    };
    if let Ok(response) = exchanged(&mut tpm, &[0]) {
        assert!(response.len() <= data.len());
    }
    let created = Created {
        private: vec![0, 0],
        public: storage_key(),
    };
    if let Ok(object) = create_primary(&mut tpm, NULL_HIERARCHY, &signing_key(2048, b"k")) {
        assert!(object.public.len() + object.name.len() <= data.len());
    }
    if let Ok(made) = create(&mut tpm, 0x8000_0001, &storage_key(), b"x") {
        assert!(made.public.len() <= data.len());
    }
    if let Ok(object) = load(&mut tpm, 0x8000_0001, &created) {
        assert!(object.name.len() <= data.len());
    }
    if let Ok(object) = load_external(&mut tpm, &storage_key(), OWNER) {
        assert!(object.name.len() <= data.len());
    }
    if let Ok(signature) = sign(&mut tpm, 0x8000_0001, &[0; 32]) {
        assert!(signature.len() <= data.len());
    }
    if let Ok(ticket) = verify_signature(&mut tpm, 0x8000_0001, &[0; 32], &[]) {
        assert!(ticket.len() <= data.len());
    }
    let _ = policy_session(&mut tpm, &[0; 32]);
    if let Ok(digest) = policy_digest(&mut tpm, 0x0300_0001) {
        assert!(digest.len() <= data.len());
    }
    if let Ok(sealed) = unseal(&mut tpm, 0x8000_0001, 0x0300_0001) {
        assert!(sealed.len() <= data.len());
    }
    let _ = property(&mut tpm, LOCKOUT_COUNTER);
    if let Ok(properties) = fixed_properties(&mut tpm) {
        assert!(8 * properties.values.len() <= data.len());
        assert!(properties.answer.len() <= data.len());
    }
    if let Ok(keys) = endorsement_keys(&mut tpm) {
        assert!(keys.iter().all(|key| key.len() <= data.len()));
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_tpm_answers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
