// SPDX-License-Identifier: Apache-2.0

//! etcd's encryption at rest through Kubernetes' KMS v2 (roadmap M5.36,
//! decision 0384; the design is the cluster-secrets research, section 4.4):
//! the plugin's side of the three calls an API server makes, with no input
//! or output.
//!
//! An API server encrypts each object it writes to etcd with a data
//! encryption key it derives from a 32-byte seed, and asks its KMS plugin
//! once for every new seed to seal it (`Encrypt`); the sealed seed, the
//! plugin's key ID and the object's ciphertext are what etcd keeps, under
//! the prefix `k8s:enc:kms:v2:<provider>:`. To read an object back after
//! a start, the API server asks the plugin to open the seed (`Decrypt`),
//! and it polls the plugin's `Status` for the key ID it seals under now: a
//! new key ID makes it draw a new seed.
//!
//! atomos's plugin seals the seed with AES-256-GCM-SIV (RFC 8452, Q-236)
//! under a key derived of the cluster's key encryption key, a 32-byte key
//! of the project's vault, and binds the sealing to the key ID and the
//! cluster's name, so that a sealed seed moved to another cluster or
//! presented under another key ID does not open. A key ID names the cluster
//! and the generation of the key and carries bytes derived of the key under
//! a label of their own, so that two generations, two clusters or two keys
//! never share one ([`key::KeyId`]).
//!
//! - [`message`]: the six messages of `k8s.io/kms/apis/v2/api.proto` at
//!   Kubernetes v1.37.4, the release k3s `v1.37.4+k3s1` carries, read and
//!   written by hand on [`atomos_protobuf`]; the three methods' gRPC paths.
//! - [`key`]: the cluster's name, a key's generation, the key encryption
//!   key, and the key ID made of the three.
//! - [`plugin`]: the calls answered -- a request's bytes in, a response's
//!   bytes or a refusal out -- for the gRPC server that carries them.
//!
//! This crate holds one generation, the active one. The generations a
//! rotation stages and keeps for decryption alone, the storage version
//! migration and the service that serves the calls over its Unix socket are
//! the roadmap row's later parts (decision 0384, "What part 1 is").
//!
//! A seed sealed by `Encrypt` and opened again by `Decrypt`, under the
//! first generation of a cluster's key:
//!
//! ```
//! use atomos_kms::key::{Cluster, Generation, Kek};
//! use atomos_kms::message::{DecryptRequest, EncryptRequest, SEED};
//! use atomos_kms::plugin::Plugin;
//! use atomos_secret::{KEY, SecretBox};
//!
//! let kek = Kek::new(SecretBox::new(Box::new([7; KEY])));
//! let cluster = Cluster::new("lab").expect("a cluster's name");
//! let plugin = Plugin::new(cluster, Generation::FIRST, &kek).expect("a plugin");
//! let sealed = plugin
//!     .encrypt(&EncryptRequest {
//!         plaintext: atomos_secret::bytes(&[0x5e; SEED]),
//!         uid: String::new(),
//!     })
//!     .expect("sealed");
//! let opened = plugin
//!     .decrypt(&DecryptRequest {
//!         ciphertext: sealed.ciphertext,
//!         uid: String::new(),
//!         key_id: sealed.key_id,
//!         annotations: std::collections::BTreeMap::new(),
//!     })
//!     .expect("it opens");
//! assert_eq!(opened.plaintext.expose_secret().as_slice(), [0x5e; SEED]);
//! ```

#![forbid(unsafe_code)]

pub mod key;
pub mod message;
pub mod plugin;
