// SPDX-License-Identifier: Apache-2.0

//! The project CA's certificates (roadmap M18.3; decisions 0346, Q-345,
//! Q-365): the profiles every certificate atomos makes is issued by, the
//! project domain and the name constraint it is, SPIFFE IDs in its trust
//! domain, and chain verification for a profile's handshake and names.
//!
//! `atomos-cryptography` encodes and verifies certificates -- it is the one
//! crate that links OpenSSL (decision 0261) -- and this crate says what a
//! certificate of each purpose is: a [`profile::Profile`] chosen by purpose
//! is the one way to the encoder (ci/owners.tsv), so that the vault's
//! internal CA, a receiver's pinned certificate, an administrator's
//! admission, a Secure Boot signer and the test world's certificates are
//! each made one way. The keys stay where they are kept: the vault's, a
//! machine's TPM's, an administrator's (Q-489); this crate keeps none.
//!
//! Its modules:
//!
//! - [`authority`]: the authorities that issue (Q-485) -- the project's
//!   root, each machine's issuing intermediate, a router pair's and a
//!   cluster's -- with what a vault keeps of each;
//! - [`domain`]: the project domain (Q-365) and its matcher;
//! - [`spiffe`]: SPIFFE IDs, of the project's trust domain;
//! - [`profile`]: the profiles and [`profile::issue`];
//! - [`organisation`]: an organisation's own authority, judged, and held to
//!   the project domain by an anchor of atomos's;
//! - [`verification`]: a chain held to its anchors, its handshake and its
//!   names.
//!
//! ```
//! use atomos_pki::domain::ProjectDomain;
//! use atomos_pki::spiffe::SpiffeId;
//!
//! let domain = ProjectDomain::read("Office.Example.com.")?;
//! assert_eq!(domain.as_str(), "office.example.com");
//! assert!(domain.permits("gw.lan.office.example.com"));
//! // Label by label, never by a text's suffix.
//! assert!(!domain.permits("xoffice.example.com"));
//!
//! let workload = SpiffeId::in_domain(&domain, "workload/vault")?;
//! assert_eq!(workload.as_str(), "spiffe://office.example.com/workload/vault");
//! assert_eq!(workload.path(), "/workload/vault");
//! let foreign = SpiffeId::read("spiffe://example.net/workload/vault")?;
//! assert!(foreign.of_workload(&domain).is_err(), "another trust domain's");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod authority;
pub mod domain;
pub mod organisation;
pub mod profile;
pub mod spiffe;
pub mod verification;
