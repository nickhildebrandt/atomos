// SPDX-License-Identifier: Apache-2.0

//! A software TPM a test asks as a program of atomos asks the machine's,
//! and the image's PCR-policy key a test signs a moment with (decision 0065):
//! `swtpm` on the loopback address -- the TPM Software Stack's swtpm TCTI
//! reaches an emulator over TCP alone, its control channel on the port after
//! the commands' --, `tpm2-tools` to give it a state, OpenSSL to make and
//! sign with a key of the run's own. The programs are the test's oracles'
//! (§3): a test that starts one runs in the mechanism stage.

use std::path::{Path, PathBuf};
use std::process::Output;

/// The two storage parents a machine may keep at the TCG's storage root
/// key handle: systemd's template (ECC P-256, `systemd-tpm2-setup`) and the
/// TCG's, which Windows persists (RSA-2048).
pub const PARENTS: [&str; 2] = ["ecc256:aes128cfb", "rsa2048:aes128cfb"];

/// A storage key's attributes, as both templates make them.
pub const STORAGE: &str =
    "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt|noda";

/// The TCG's storage root key handle.
const STORAGE_ROOT_KEY: &str = "0x81000001";

/// A software TPM of a test's own, served on the loopback address.
#[derive(Debug)]
pub struct Emulator {
    /// The emulator's process.
    process: crate::run::Kept,
    /// Its state's directory.
    state: PathBuf,
    /// The port its commands are sent to; its control channel is the next.
    port: u16,
}

impl Emulator {
    /// A TPM started afresh in `directory`, as a firmware starts one.
    ///
    /// # Panics
    ///
    /// Where `swtpm` does not start, or does not listen within
    /// [`crate::timeout::Timeout::Start`].
    #[must_use]
    pub fn started(directory: &Path) -> Self {
        let state = directory.join("state");
        std::fs::create_dir_all(&state).expect("a directory");
        Self::on(state)
    }

    /// The TPM whose state is in `state` started -- after a power loss,
    /// where it ran before: no `TPM2_Shutdown` was sent.
    ///
    /// # Panics
    ///
    /// As [`Self::started`].
    #[must_use]
    pub fn on(state: PathBuf) -> Self {
        // The commands' port is the one proven its own; the control
        // channel's is the next, and one taken there ends the emulator,
        // which is started again on another.
        let (process, port) = crate::listening::started(
            crate::listening::Transport::Tcp,
            |port| served_on(&state, port),
            crate::run::Kept::id,
        )
        .expect("swtpm listens");
        Self {
            process,
            state,
            port,
        }
    }

    /// The port its commands are sent to.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Its address, as `tpm2-tools` and systemd are told it.
    #[must_use]
    pub fn tcti(&self) -> String {
        format!("swtpm:host=127.0.0.1,port={}", self.port)
    }

    /// `tpm2-tools`' `program` run with `arguments` against this TPM, which
    /// must succeed.
    ///
    /// # Panics
    ///
    /// Where it does not.
    pub fn tool(&self, program: &str, arguments: &[&str]) {
        let _printed = self.asked(program, arguments);
    }

    /// What `tpm2-tools`' `program` printed, asked with `arguments` of this
    /// TPM, which must succeed.
    ///
    /// # Panics
    ///
    /// Where it does not.
    #[must_use]
    pub fn asked(&self, program: &str, arguments: &[&str]) -> Output {
        let out = crate::run::command(program)
            .env("TPM2TOOLS_TCTI", self.tcti())
            .args(arguments)
            .output()
            .expect("tpm2-tools run");
        assert!(out.status.success(), "{program} {arguments:?}: {out:?}");
        out
    }

    /// `pcr` extended with the SHA-256 of `event`, as a measurement is.
    pub fn extend(&self, pcr: u8, event: &[u8]) {
        self.tool(
            "tpm2_pcrextend",
            &[&format!(
                "{pcr}:sha256={}",
                hex::encode(atomos_cryptography::digest::standard(
                    atomos_cryptography::digest::Standard::TcgPcClientEvent,
                    event
                ))
            )],
        );
    }

    /// A storage key of `template` made and kept at the TCG's storage root
    /// key handle, as systemd's units or Windows keep one.
    pub fn with_parent(&self, template: &str, directory: &Path) {
        let context = directory.join("parent.ctx").display().to_string();
        self.tool(
            "tpm2_createprimary",
            &["-C", "o", "-G", template, "-a", STORAGE, "-c", &context],
        );
        self.tool(
            "tpm2_evictcontrol",
            &["-C", "o", "-c", &context, STORAGE_ROOT_KEY],
        );
        self.tool("tpm2_flushcontext", &["-t"]);
    }

    /// The emulator ended as power is lost -- no `TPM2_Shutdown` -- and its
    /// state's directory, to be started [`Self::on`] again.
    #[must_use]
    pub fn lost_power(mut self) -> PathBuf {
        self.ended();
        std::mem::take(&mut self.state)
    }

    /// The emulator ended, and waited for.
    fn ended(&mut self) {
        self.process.stop();
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        self.ended();
    }
}

/// What `openssl` printed, run with `arguments`, which must succeed.
fn openssl(arguments: &[&str]) -> Vec<u8> {
    let out = crate::run::command("openssl")
        .args(arguments)
        .output()
        .expect("openssl runs");
    assert!(out.status.success(), "openssl {arguments:?}: {out:?}");
    out.stdout
}

/// Whether OpenSSL's own verifier, the reference, takes `signature` (DER)
/// as an ECDSA signature of `message` over `digest` (`sha256`, `sha384`)
/// by `key`, a `SubjectPublicKeyInfo` in DER -- each laid in `directory`.
///
/// # Panics
///
/// Where `directory` cannot be written.
#[must_use]
pub fn verified_by_openssl(
    key: &[u8],
    digest: &str,
    message: &[u8],
    signature: &[u8],
    directory: &Path,
) -> bool {
    let at = |name: &str, bytes: &[u8]| {
        let path = directory.join(name);
        std::fs::write(&path, bytes).expect("written");
        path.display().to_string()
    };
    let (key, message, signature) = (
        at("verified.der", key),
        at("verified.message", message),
        at("verified.signature", signature),
    );
    crate::run::command("openssl")
        .args([
            "dgst",
            &format!("-{digest}"),
            "-verify",
            &key,
            "-keyform",
            "DER",
        ])
        .args(["-signature", &signature, &message])
        .output()
        .expect("openssl runs")
        .status
        .success()
}

/// An image's PCR-policy key, made for the run by OpenSSL: RSA-2048 with
/// the exponent 65537, as decision 0065 has it.
#[derive(Debug)]
pub struct PolicyKey {
    /// The private key's file, PEM.
    private: PathBuf,
    /// The public half's file, PEM: what `.pcrpkey` carries.
    public: PathBuf,
}

impl PolicyKey {
    /// A key made in `directory` under `name`.
    #[must_use]
    pub fn made(directory: &Path, name: &str) -> Self {
        let private = directory.join(format!("{name}.pem"));
        let public = directory.join(format!("{name}.pub.pem"));
        let (private_path, public_path) =
            (private.display().to_string(), public.display().to_string());
        let _private = openssl(&[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            &private_path,
        ]);
        let _public = openssl(&[
            "pkey",
            "-in",
            &private_path,
            "-pubout",
            "-out",
            &public_path,
        ]);
        Self { private, public }
    }

    /// The public half's file.
    #[must_use]
    pub fn public(&self) -> &Path {
        &self.public
    }

    /// `approved`, a policy digest, signed as the build signs PCR 11's --
    /// RSASSA-PKCS1-v1_5 over SHA-256 of it -- and written as systemd-measure
    /// writes it, under `fingerprint`, the key's as `.pcrsig` names it.
    ///
    /// # Panics
    ///
    /// Where `directory` cannot be written, or OpenSSL does not sign.
    #[must_use]
    pub fn signed(&self, approved: &[u8; 32], fingerprint: &[u8; 32], directory: &Path) -> Vec<u8> {
        self.signed_under(approved, b"", fingerprint, directory)
    }

    /// `approved` signed under the policy reference `reference`: over
    /// SHA-256 of the policy followed by the reference (TPM 2.0 Part 3,
    /// §23.16's `aHash`) -- what [`Self::signed`] makes for the empty one --,
    /// written as [`Self::signed`] writes it.
    ///
    /// # Panics
    ///
    /// As [`Self::signed`].
    #[must_use]
    pub fn signed_under(
        &self,
        approved: &[u8; 32],
        reference: &[u8],
        fingerprint: &[u8; 32],
        directory: &Path,
    ) -> Vec<u8> {
        let policy = directory.join("approved");
        std::fs::write(&policy, [approved.as_slice(), reference].concat()).expect("written");
        let signature = openssl(&[
            "dgst",
            "-sha256",
            "-sign",
            &self.private.display().to_string(),
            &policy.display().to_string(),
        ]);
        format!(
            "{{\"sha256\":[{{\"pcrs\":[11],\"pkfp\":\"{}\",\"pol\":\"{}\",\"sig\":\"{}\"}}]}}",
            hex::encode(fingerprint),
            hex::encode(approved),
            atomos_cryptography::base64::encode(&signature)
        )
        .into_bytes()
    }
}

/// `swtpm` started with its state in `state`, its commands at `port` and
/// its control channel at the next port, where `tpm2-tools` and the TPM
/// stack look for it; refused, `swtpm` never started, where `port` has no
/// next.
fn served_on(state: &Path, port: u16) -> Result<crate::run::Kept, std::io::Error> {
    let control = port.checked_add(1).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no port after it")
    })?;
    crate::run::Kept::started(
        "/usr/bin/swtpm",
        [
            "socket".to_owned(),
            "--tpm2".to_owned(),
            "--flags".to_owned(),
            "not-need-init,startup-clear".to_owned(),
            format!("--tpmstate=dir={}", state.display()),
            format!("--server=type=tcp,port={port},bindaddr=127.0.0.1"),
            format!("--ctrl=type=tcp,port={control},bindaddr=127.0.0.1"),
        ],
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::served_on;

    #[test]
    fn the_last_port_is_refused_for_want_of_a_control_channel_and_nothing_started() {
        // Requirement: the emulator's control channel is at the port after
        // its commands' (the TPM stack's swtpm TCTI). Technique: boundary,
        // the highest port. Oracle: specification.
        let refused = served_on(Path::new("/nonexistent"), u16::MAX).expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::AddrNotAvailable);
        assert_eq!(refused.to_string(), "no port after it");
    }
}
