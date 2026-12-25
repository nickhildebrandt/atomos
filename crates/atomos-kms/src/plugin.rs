// SPDX-License-Identifier: Apache-2.0

//! The plugin's three calls answered, with no input or output: a request's
//! bytes and its method in, a response's bytes or a [`Refusal`] out -- what
//! the gRPC server that carries them calls, and the fuzz target
//! `read_kms_request` drives.
//!
//! - `Status` answers [`VERSION`], [`HEALTHY`] and the active key ID. A
//!   plugin is proved when it is made -- a seed sealed under its key and
//!   opened again, which also proves the OpenSSL linked has AES-256-GCM-SIV
//!   -- so a plugin that exists serves (CONTRIBUTING §14b: resolved once,
//!   at the start).
//! - `Encrypt` seals a seed of [`SEED`] bytes under the active key, bound
//!   to its purpose, its key ID and the cluster; a plaintext of any
//!   other length is refused, as no API server sends one.
//! - `Decrypt` opens a seed sealed under a key ID the plugin holds, bound
//!   the same way; a key ID it does not hold, annotations (atomos writes
//!   none) and a sealing that does not open are refused.
//!
//! A request's bytes hold a seed in plain text (an `Encrypt`'s); the plugin
//! takes it into a box of its own at once, and the transport that read the
//! bytes holds them in a buffer it wipes (decision 0384).

use atomos_cryptography::derive::Underived;
use atomos_cryptography::seal;
use atomos_secret::{Key, SecretBox};

use crate::key::{Cluster, Generation, Kek, KeyId};
#[cfg(doc)]
use crate::message::VERSION;
use crate::message::{
    DecryptRequest, DecryptResponse, EncryptRequest, EncryptResponse, HEALTHY, Method, SEED,
    StatusResponse, Unreadable, read_status_request,
};

/// What every sealing of a seed is bound to first: the purpose, so that a
/// sealing made under the same key for another purpose never opens as a
/// seed.
const PURPOSE: &[u8] = b"atomos kms v2 data encryption key seed";

/// Why a request was not answered.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// The request's bytes are no request of its method.
    #[error(transparent)]
    Unreadable(#[from] Unreadable),
    /// The plaintext to seal is not a seed's length.
    #[error(
        "the plaintext to encrypt is {length} bytes, where an API server's data encryption key \
         seed is {SEED}"
    )]
    SeedLength {
        /// Its length.
        length: usize,
    },
    /// The key ID is none the plugin holds.
    #[error("the key ID {key_id:?} is none this plugin holds; it holds {held}")]
    UnknownKeyId {
        /// The key ID asked for.
        key_id: String,
        /// The key ID it holds.
        held: KeyId,
    },
    /// The request carries annotations, which no response of atomos's
    /// carries.
    #[error("the decrypt request carries {count} annotation(s), where atomos's plugin writes none")]
    Annotated {
        /// How many.
        count: usize,
    },
    /// The sealed seed does not open: sealed under another key, bound to
    /// another key ID or cluster, or changed.
    #[error(
        "the ciphertext does not open under {key_id}: it was sealed under another key, for \
         another key ID or cluster, or changed"
    )]
    Unopened {
        /// The key ID it was to open under.
        key_id: KeyId,
    },
    /// The seed could not be sealed.
    #[error("the seed could not be sealed")]
    Unsealed(#[from] seal::Error),
}

/// Why no plugin was made of a key.
#[derive(Debug, thiserror::Error)]
pub enum Unmade {
    /// The key ID or the key that seals could not be derived of it.
    #[error("the key encryption key's uses could not be derived of it")]
    Underived(#[from] Underived),
    /// A seed sealed under the key derived of it did not seal or open again.
    #[error("a seed did not seal and open under the key derived of the key encryption key")]
    Unproved(#[from] Refusal),
}

/// The plugin of one cluster, holding its active key.
#[derive(Debug)]
pub struct Plugin {
    /// The cluster the key belongs to.
    cluster: Cluster,
    /// The key new seeds are sealed under: derived of the key encryption
    /// key for sealing alone.
    seal: Key,
    /// Its key ID.
    key_id: KeyId,
}

impl Plugin {
    /// The plugin of `cluster`, sealing under `kek`, its key of generation
    /// `generation`: its key ID and the key that seals derived of it, and a
    /// seed of zeros sealed and opened again under it.
    ///
    /// # Errors
    ///
    /// [`Unmade`] where a derivation failed, or the seed did not seal or
    /// open.
    pub fn new(cluster: Cluster, generation: Generation, kek: &Kek) -> Result<Self, Unmade> {
        let key_id = KeyId::of(&cluster, generation, kek)?;
        let seal = kek.sealing()?;
        let plugin = Self {
            cluster,
            seal,
            key_id,
        };
        let probe = EncryptRequest {
            plaintext: atomos_secret::bytes(&[0; SEED]),
            uid: String::new(),
        };
        let sealed = plugin.encrypt(&probe)?;
        let opening = DecryptRequest {
            ciphertext: sealed.ciphertext,
            key_id: sealed.key_id,
            ..DecryptRequest::default()
        };
        plugin.decrypt(&opening)?;
        Ok(plugin)
    }

    /// The key ID new seeds are sealed under.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// What a seed sealed under the active key ID is bound to:
    /// [`PURPOSE`], then the cluster's name and the key ID, each after its
    /// length as a 64-bit big-endian number, so that no two pairs give the
    /// same bytes.
    fn about(&self) -> Vec<u8> {
        let cluster = self.cluster.as_str().as_bytes();
        let key_id = self.key_id.as_str().as_bytes();
        let mut about = Vec::with_capacity(PURPOSE.len() + 16 + cluster.len() + key_id.len());
        about.extend_from_slice(PURPOSE);
        for part in [cluster, key_id] {
            // A length of a 64-bit machine's memory fits 64 bits.
            about.extend_from_slice(&(part.len() as u64).to_be_bytes());
            about.extend_from_slice(part);
        }
        about
    }

    /// What `Status` answers: healthy, sealing under the active key ID.
    #[must_use]
    pub fn status(&self) -> StatusResponse {
        StatusResponse {
            healthz: HEALTHY.to_owned(),
            key_id: self.key_id.to_string(),
        }
    }

    /// The seed `request` asks to be sealed, sealed under the active key.
    ///
    /// # Errors
    ///
    /// [`Refusal::SeedLength`] for a plaintext other than [`SEED`] bytes,
    /// and [`Refusal::Unsealed`] where the cipher refused.
    pub fn encrypt(&self, request: &EncryptRequest) -> Result<EncryptResponse, Refusal> {
        let seed = request.plaintext.expose_secret();
        if seed.len() != SEED {
            return Err(Refusal::SeedLength { length: seed.len() });
        }
        let ciphertext = seal::seal(&self.seal, seed, &self.about())?;
        Ok(EncryptResponse {
            ciphertext,
            key_id: self.key_id.to_string(),
        })
    }

    /// The seed `request` asks to be opened, opened.
    ///
    /// # Errors
    ///
    /// [`Refusal::UnknownKeyId`] for a key ID the plugin does not hold,
    /// [`Refusal::Annotated`] for a request with annotations, and
    /// [`Refusal::Unopened`] for a sealing that does not open.
    pub fn decrypt(&self, request: &DecryptRequest) -> Result<DecryptResponse, Refusal> {
        if request.key_id != self.key_id.as_str() {
            return Err(Refusal::UnknownKeyId {
                key_id: request.key_id.clone(),
                held: self.key_id.clone(),
            });
        }
        if !request.annotations.is_empty() {
            return Err(Refusal::Annotated {
                count: request.annotations.len(),
            });
        }
        let plaintext = seal::unseal(&self.seal, &request.ciphertext, &self.about()).map_err(
            |seal::Shut| Refusal::Unopened {
                key_id: self.key_id.clone(),
            },
        )?;
        Ok(DecryptResponse { plaintext })
    }

    /// The response to `method` called with `request`'s bytes, in a box of
    /// its own: a `Decrypt`'s holds the seed. The bytes of an `Encrypt`
    /// hold a seed too: the caller holds them in a buffer it wipes.
    ///
    /// # Errors
    ///
    /// [`Refusal`] where the bytes are no request of the method, or the
    /// method refuses it.
    pub fn answer(&self, method: Method, request: &[u8]) -> Result<SecretBox<Vec<u8>>, Refusal> {
        match method {
            Method::Status => {
                read_status_request(request)?;
                Ok(SecretBox::new(Box::new(self.status().written())))
            }
            Method::Encrypt => {
                let request = EncryptRequest::read(request)?;
                Ok(SecretBox::new(Box::new(self.encrypt(&request)?.written())))
            }
            Method::Decrypt => Ok(self.decrypt(&DecryptRequest::read(request)?)?.written()),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::seal;
    use atomos_secret::{KEY, SecretBox};

    use super::{PURPOSE, Plugin, Refusal, Unmade};
    use crate::key::{Cluster, Generation, Kek};
    use crate::message::{DecryptRequest, SEED};

    fn plugin() -> Plugin {
        let kek = Kek::new(SecretBox::new(Box::new([0x11; KEY])));
        Plugin::new(Cluster::new("ab").expect("a name"), Generation::FIRST, &kek).expect("a plugin")
    }

    /// Verifies: REQ-KMS-9. Technique: partition. Oracle: specification.
    /// The bytes a sealing is bound to, written out: the purpose, then the
    /// cluster's name and the key ID, each after its length in eight bytes,
    /// big-endian.
    #[test]
    fn a_sealing_is_bound_to_its_purpose_cluster_and_key_id_by_their_lengths() {
        let plugin = plugin();
        let key_id = plugin.key_id().as_str().as_bytes();
        assert_eq!(key_id.len(), 69, "ab.1. and 64 hexadecimal digits");
        let expected = [
            &b"atomos kms v2 data encryption key seed"[..],
            &[0, 0, 0, 0, 0, 0, 0, 2],
            b"ab",
            &[0, 0, 0, 0, 0, 0, 0, 69],
            key_id,
        ]
        .concat();
        assert_eq!(plugin.about(), expected);
    }

    /// Verifies: REQ-KMS-9. Technique: fault-injection. Oracle: specification.
    /// A sealing under the plugin's key bound to anything but its own
    /// binding -- no purpose, another purpose, the lengths left out -- does
    /// not open as a seed.
    #[test]
    fn a_sealing_bound_otherwise_does_not_open_as_a_seed() {
        let plugin = plugin();
        let about = plugin.about();
        let without_purpose = about[PURPOSE.len()..].to_vec();
        let other_purpose = [&b"atomos kms v2 something else"[..], &without_purpose].concat();
        let without_lengths = [
            PURPOSE,
            plugin.cluster.as_str().as_bytes(),
            plugin.key_id().as_str().as_bytes(),
        ]
        .concat();
        for binding in [without_purpose, other_purpose, without_lengths] {
            let sealed = seal::seal(&plugin.seal, &[3; SEED], &binding).expect("sealed");
            let asked = DecryptRequest {
                ciphertext: sealed,
                key_id: plugin.key_id().to_string(),
                ..DecryptRequest::default()
            };
            assert!(matches!(
                plugin.decrypt(&asked),
                Err(Refusal::Unopened { .. })
            ));
        }
        // Bound as the plugin binds, it opens.
        let sealed = seal::seal(&plugin.seal, &[3; SEED], &about).expect("sealed");
        let asked = DecryptRequest {
            ciphertext: sealed,
            key_id: plugin.key_id().to_string(),
            ..DecryptRequest::default()
        };
        let opened = plugin.decrypt(&asked).expect("opened");
        assert_eq!(opened.plaintext.expose_secret().as_slice(), [3; SEED]);
    }

    /// Verifies: REQ-KMS-8. Technique: partition. Oracle: specification.
    /// What a plugin that was not made, or a cipher that refused, says: its
    /// own words, the cause under them.
    #[test]
    fn a_refusal_to_seal_and_a_plugin_unmade_say_their_cause_once() {
        let unsealed = Refusal::Unsealed(seal::Error::Unsealed);
        assert_eq!(
            atomos_error::said(&unsealed),
            "the seed could not be sealed: the secret could not be sealed"
        );
        let unproved = Unmade::from(Refusal::SeedLength { length: 0 });
        assert_eq!(
            atomos_error::said(&unproved),
            "a seed did not seal and open under the key derived of the key encryption key: the \
             plaintext to encrypt is 0 bytes, where an API server's data encryption key seed is 32"
        );
    }
}
