// SPDX-License-Identifier: Apache-2.0

//! systemd credentials sealed every way systemd seals one, by systemd 257.13
//! itself (`data/credentials/make-fixtures.sh`): what PID 1's check of the
//! SSH host key and the vault's passphrase a machine keeps sealed on its ESP
//! is held to (`atomos_init_interface::sealed_key`, decisions 0065, 0258),
//! and what the booted machine's test plants on an ESP in its key's place.
//! Each holds the same line, which is no key, in base64 as `systemd-creds
//! encrypt` writes it.

/// The public key standing in for an image's PCR public key, as the file
/// systemd reads it holds it.
pub const POLICY_KEY: &[u8] = include_bytes!("../data/credentials/policy-key.pem");

/// Sealed as atomos's unit seals the host key: to the TPM by [`POLICY_KEY`]
/// for PCR 11, and to PCR 7 and PCR 12 by their values.
pub const SEALED: &[u8] = include_bytes!("../data/credentials/sealed.cred");

/// Sealed as atomos Setup stages the vault's passphrase (decision 0258): to
/// the TPM by [`POLICY_KEY`] for PCR 11, and to PCR 7 alone by its value.
pub const STAGED: &[u8] = include_bytes!("../data/credentials/staged.cred");

/// Sealed with systemd's null key, which anyone may seal with.
pub const NULL: &[u8] = include_bytes!("../data/credentials/null.cred");

/// Sealed with a host secret alone.
pub const HOST: &[u8] = include_bytes!("../data/credentials/host.cred");

/// Sealed to the TPM by PCR 7 and PCR 12 alone, with no signed policy.
pub const TPM2: &[u8] = include_bytes!("../data/credentials/tpm2.cred");

/// Sealed as [`SEALED`] is, beside a host secret.
pub const HOST_AND_TPM2_WITH_PUBLIC_KEY: &[u8] =
    include_bytes!("../data/credentials/host-tpm2-pk.cred");
