// SPDX-License-Identifier: Apache-2.0

//! What reads as a secret: whether a text holds a private key -- the one
//! judgement of it ([`private_key()`]) --, whether it holds a token whose
//! form only a secret has ([`token()`]), and, behind the feature `scan`,
//! the secrets scan of one file (the `secrets` stage, decision 0059), its
//! list of the findings a test holds on purpose, and the one redaction of
//! evidence.
//!
//! ## Why it is a crate of its own
//!
//! Both sides of §5 ask whether a text holds a private key: the build's
//! audit of a finished image and the configuration's check of a public key
//! on the one side, the test daemon in the running image on the other, and
//! the test kit and the CI driver beside them. Four definitions of the
//! answer -- a whole line, the label anywhere in a value, the words anywhere
//! in a message, the words anywhere in a field -- let a key one place
//! refused through another, and none but the scan knew an age identity. A
//! leaf crate both sides may reach holds the one answer (§5d rule 28): pure,
//! no input or output, on `memchr` alone. The tokens' forms are one list
//! that the judgement of a token and the scan both read, each prefix
//! written as its plain alternatives, so that the configuration refuses a
//! token in a field of text by the forms the scan finds. The scan's other
//! expressions are `regex`'s, which only the driver and the test kit link,
//! so the scan is behind its feature and a program that asks either
//! question links none of it. The crate depends on no crate of atomos
//! (decision 0059).
//!
//! And it holds the words that name a secret in a field's name, by which no
//! derived `Debug` prints one (CONTRIBUTING §5d rule 48, [`names`]): the
//! lint stage's rule over Rust's fields, the Wayland generator and the
//! generator of protocols each read a name's words through its one matcher.
//!
//! ```
//! use atomos_secret_patterns::{Kind, private_key};
//!
//! // A certificate, then its key: what a web server reads as one bundle.
//! let begin = "-----BEGIN ";
//! let bundle = format!("{begin}CERTIFICATE-----\nMIIB\n{begin}EC PRIVATE KEY-----\nMHcC\n");
//! assert_eq!(private_key(bundle.as_bytes()), Some(Kind::Ec));
//! assert_eq!(Kind::Ec.to_string(), "an elliptic-curve private key (SEC 1)");
//! ```

#![forbid(unsafe_code)]

pub mod names;
mod private_key;
#[cfg(feature = "scan")]
mod scan;
mod token;

pub use private_key::{
    BEGINNING, Kind, armour_closed, armour_opened, private_key, private_key_in_file,
};
#[cfg(feature = "scan")]
pub use scan::{
    ALLOWED, Suspect, WITHHELD, allowed_rows, decoded, fingerprint_input, scan, withheld,
};
pub use token::{Form, token};
