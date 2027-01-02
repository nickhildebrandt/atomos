// SPDX-License-Identifier: Apache-2.0

//! The login daemon of the atomos Desktop (roadmap M22.16): the small
//! privileged process between the greeter and PAM.
//!
//! The greeter, an unprivileged GTK 4 program in the compositor's greeter
//! mode, lists the machine's people and hands the daemon what a person
//! typed; the daemon runs PAM's transaction (`authentication`) for the
//! account with the answer in its normal form, counts every failed attempt
//! against that account in the project's password policy's throttle
//! (`atomos-password-policy`, decision 0270), and once the person is
//! authenticated asks systemd to start that person's session unit
//! (`session`). A session's lock screen asks the same daemon whether its
//! own person's password is right, and so does every other service of the
//! machine's through PAM (`verify`): the console's `login` and polkit's
//! helper; nobody else is answered (`caller`). The password the greeter
//! or a lock screen was answered for opens the person's store key with the
//! machine's TPM, which goes to the person's store (`store_key`, decision
//! 0316 point 4), each try at the TPM weighed by the machine's gate and the
//! person's own wait first (`offline`). The interface is Varlink,
//! `de.ts13.atomos.Login` (`protocol`).
//!
//! A library beside the program so that a fuzz target reads calls as the
//! daemon does (`read_login_call`) and drives its decisions without a
//! socket (`drive_login`, `server::Conversation`), and a test can serve the
//! daemon on a socket and a bus of its own with a PAM stack of its own. The
//! program is `main.rs`: its command line's tree (`command_line`), by which
//! it reads its words, and what each command does (`program`) are here.

#![forbid(unsafe_code)]

pub mod authentication;
pub mod caller;
pub mod command_line;
pub mod journal;
pub mod offline;
pub mod people;
pub mod places;
pub mod program;
pub mod protocol;
pub mod server;
pub mod session;
pub mod store_key;
pub mod verify;

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them -- PAM's library among
/// them (DQ-12), OpenSSL's libcrypto, whose SHA-256 the list of
/// compromised passwords is looked up by (decision 0270), and the TPM
/// Software Stack a person's store key is sealed through (decision 0316
/// point 4), with libssl, which the cryptography crate's TPM half links as
/// the keyring's does.
pub const LINKED: [&str; 8] = [
    "libc.so.6",
    "libcrypto.so.3",
    "libgcc_s.so.1",
    "libpam.so.0",
    "libssl.so.3",
    "libtss2-esys.so.0",
    "libtss2-mu.so.0",
    "libtss2-rc.so.0",
];
