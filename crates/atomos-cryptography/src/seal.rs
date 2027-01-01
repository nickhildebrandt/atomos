// SPDX-License-Identifier: Apache-2.0

//! atomos's own seal under a long-lived key: AES-256-GCM-SIV (RFC 8452,
//! Q-236), a fresh random nonce in front of what is sealed and the tag after
//! it, bound to what it belongs to.
//!
//! Moved here from the vault (decision 0074), byte for byte: what is sealed
//! now is what was sealed.

use atomos_openssl::cipher::Cipher;
use atomos_openssl::cipher_ctx::CipherCtx;
use atomos_secret::{Buffer, KEY, Key};

use crate::{policy, random};

atomos_error::error! {
    /// Why a sealing did not open: deliberately nothing more (see [`unseal`]).
    #[error("the sealing did not open")]
    #[derive(Debug, PartialEq, Eq)]
    pub struct Shut;
}

/// How long a nonce is, in bytes: the policy's, AES-256-GCM-SIV's 96 bits
/// (RFC 8452).
///
/// Random, with no counter and no state, which a file rewritten by several
/// tools over years should not have to keep: the mode is misuse-resistant, so
/// a nonce that came up twice tells only that one secret was sealed twice
/// under it, never the key -- the property the 192 bits of the cipher before
/// it were chosen for, by another road (Q-236).
pub const NONCE: usize = policy::SEAL.nonce;

/// How long the tag is, in bytes, after the sealed bytes: the policy's.
pub const TAG: usize = policy::SEAL.tag;

// The key every seal takes is the cipher's: a policy that named a cipher of
// another key length would not build.
const _: () = assert!(policy::SEAL.aead.key() == KEY);

// The cipher fetched is the policy's: a policy that named another would not
// build, rather than seal with one it does not name.
const _: () = assert!(matches!(policy::SEAL.aead, policy::Aead::Aes256GcmSiv));

atomos_error::error! {
    /// Why nothing was sealed.
    #[derive(Debug)]
    pub enum Error {
        /// The OpenSSL linked has no AES-256-GCM-SIV.
        #[error("this OpenSSL has no AES-256-GCM-SIV, which 3.2 and later have: {why}")]
        Uncipherable {
            /// What OpenSSL said.
            why: crate::Refused,
        },
        /// No nonce could be made.
        #[error(transparent)]
        Unrandom(#[from] random::Unavailable),
        /// The cipher refused.
        #[error("the secret could not be sealed")]
        Unsealed,
    }
}

/// AES-256-GCM-SIV, OpenSSL's since 3.2: the policy's
/// ([`policy::SEAL`]), as the assertion above holds it.
fn cipher() -> Result<Cipher, Error> {
    Cipher::aes_256_gcm_siv().map_err(|why| Error::Uncipherable { why: why.into() })
}

/// Seal `plain` under `key`, with a fresh nonce in front of it and the tag
/// after it, bound to `about`.
///
/// The one thing this module decides that is not an algorithm: every sealing
/// is bound to something that says *where it belongs* -- an entry to its own
/// name, the master key to the header it sits under. So a line moved between
/// vaults, or a name changed in an editor, fails to open rather than opening
/// as something else.
///
/// # Errors
///
/// [`Error`]: no cipher, no nonce, or a cipher that refused.
pub fn seal(key: &Key, plain: &[u8], about: &[u8]) -> Result<Vec<u8>, Error> {
    sealed_under(key, &random::public_array::<NONCE>()?, plain, about)
}

/// [`seal`] with the nonce given: the one place the layout is made --
/// `nonce`, the sealed bytes, the tag -- which published vectors hold it to,
/// with the nonces they name (RFC 8452 appendix C, Wycheproof). Nothing but
/// [`seal`] gives it one outside the tests.
fn sealed_under(
    key: &Key,
    nonce: &[u8; NONCE],
    plain: &[u8],
    about: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher = cipher()?;
    let sealed = (|| {
        let mut context = CipherCtx::new()?;
        context.encrypt_init(Some(&cipher), Some(key.expose_secret()), Some(nonce))?;
        // What it is bound to first, which no output comes of.
        context.cipher_update(about, None)?;
        let mut out = nonce.to_vec();
        out.reserve(plain.len() + TAG);
        context.cipher_update_vec(plain, &mut out)?;
        context.cipher_final_vec(&mut out)?;
        let mut tag = [0u8; TAG];
        context.tag(&mut tag)?;
        out.extend_from_slice(&tag);
        Ok::<_, atomos_openssl::error::ErrorStack>(out)
    })();
    sealed.map_err(|_| Error::Unsealed)
}

/// Open what [`seal`] sealed. The error says nothing about why.
///
/// Deliberately: a caller turns this into the message that fits -- a wrong
/// passphrase for the master key, an edited file for an entry -- and the
/// difference between "the key is wrong" and "the bytes are wrong" is not
/// something to tell whoever is holding the file.
///
/// # Errors
///
/// [`Shut`], whatever kept it shut.
pub fn unseal(key: &Key, sealed: &[u8], about: &[u8]) -> Result<Buffer, Shut> {
    // Opened straight into the secret memory it is kept in, room made first
    // for the body and a block.
    let mut plain = Buffer::new();
    plain.resize(room(sealed)?);
    let opened = opened(key, sealed, about, plain.expose_secret_mut());
    plain.truncate(opened?);
    Ok(plain)
}

/// [`unseal`] for what holds no secret in the clear -- what a seal keeps
/// whole whose secrets are each sealed again within it, a store of them --
/// into ordinary memory, which holds as much as it needs: secret memory is
/// for a secret, never for what only carries sealed ones.
///
/// # Errors
///
/// [`Shut`], whatever kept it shut.
pub fn unseal_carrier(key: &Key, sealed: &[u8], about: &[u8]) -> Result<Vec<u8>, Shut> {
    let mut plain = vec![0; room(sealed)?];
    let opened = opened(key, sealed, about, &mut plain)?;
    plain.truncate(opened);
    Ok(plain)
}

/// The room what `sealed` opens to takes while it is opened: its body and
/// a block.
fn room(sealed: &[u8]) -> Result<usize, Shut> {
    sealed
        .len()
        .checked_sub(NONCE + TAG)
        .map(|body| body + TAG)
        .ok_or(Shut)
}

/// `sealed` opened into `out`, which holds its body and a block: how many
/// bytes it opened to.
fn opened(key: &Key, sealed: &[u8], about: &[u8], out: &mut [u8]) -> Result<usize, Shut> {
    let (nonce, rest) = sealed.split_at_checked(NONCE).ok_or(Shut)?;
    let (body, tag) = rest
        .split_at_checked(rest.len().checked_sub(TAG).ok_or(Shut)?)
        .ok_or(Shut)?;
    let cipher = cipher().map_err(|_| Shut)?;
    let opened = (|| {
        let mut context = CipherCtx::new()?;
        context.decrypt_init(Some(&cipher), Some(key.expose_secret()), Some(nonce))?;
        // The tag before the bytes: the mode's synthetic nonce is checked
        // against it as they are opened.
        context.set_tag(tag)?;
        context.cipher_update(about, None)?;
        let updated = context.cipher_update(body, Some(out))?;
        Ok::<_, atomos_openssl::error::ErrorStack>(
            updated + context.cipher_final(&mut out[updated..])?,
        )
    })();
    opened.map_err(|_| Shut)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_openssl::cipher_ctx::CipherCtx;
    use atomos_secret::{KEY, Key, SecretBox};

    use super::{NONCE, TAG, seal, sealed_under, unseal};

    fn key(byte: u8) -> Key {
        SecretBox::new(Box::new([byte; KEY]))
    }

    /// One of RFC 8452's test vectors for `AEAD_AES_256_GCM_SIV`, in hex as
    /// the RFC prints it: `result` is the ciphertext and the tag after it.
    struct Vector {
        key: &'static str,
        nonce: &'static str,
        plaintext: &'static str,
        aad: &'static str,
        result: &'static str,
    }

    impl Vector {
        fn key(&self) -> Key {
            let bytes: [u8; KEY] = atomos_hexadecimal::decode(self.key)
                .expect("a key of the cipher's length in hexadecimal");
            SecretBox::new(Box::new(bytes))
        }

        fn nonce(&self) -> [u8; NONCE] {
            atomos_hexadecimal::decode(self.nonce)
                .expect("a nonce of the cipher's length in hexadecimal")
        }

        fn bytes(text: &str) -> Vec<u8> {
            atomos_hexadecimal::decode::<Vec<u8>>(text).expect("hex")
        }

        /// What the vector is in the seal's layout: its nonce, then its
        /// result -- the sealed bytes and the tag.
        fn sealed(&self) -> Vec<u8> {
            [self.nonce().to_vec(), Self::bytes(self.result)].concat()
        }
    }

    /// RFC 8452, Appendix C.2 (`AEAD_AES_256_GCM_SIV`) and C.3 (its counter
    /// wrap tests), every case, in the RFC's order, copied from the RFC's
    /// text, rfc8452.txt as the RFC Editor publishes it, of SHA-256
    /// ca48ec466b401ce5d68d6d1628127a1800adcc16f2573646aaa3d7df284d3c17:
    /// no secret sealed and nothing bound, a block's part, one
    /// to four whole blocks, the same bound to one byte, bound to more than a
    /// block, other keys and nonces, and the 32-bit block counter wrapping.
    const RFC_8452: [Vector; 26] = [
        // C.2: 0 bytes sealed, 0 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "",
            aad: "",
            result: "07f5f4169bbf55a8400cd47ea6fd400f",
        },
        // C.2: 8 bytes sealed, 0 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0100000000000000",
            aad: "",
            result: "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28",
        },
        // C.2: 12 bytes sealed, 0 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "010000000000000000000000",
            aad: "",
            result: "9aab2aeb3faa0a34aea8e2b18ca50da9ae6559e48fd10f6e5c9ca17e",
        },
        // C.2: 16 bytes sealed, 0 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "01000000000000000000000000000000",
            aad: "",
            result: "85a01b63025ba19b7fd3ddfc033b3e76c9eac6fa700942702e90862383c6c366",
        },
        // C.2: 32 bytes sealed, 0 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0100000000000000000000000000000002000000000000000000000000000000",
            aad: "",
            result: "4a6a9db4c8c6549201b9edb53006cba821ec9cf850948a7c86c68ac7539d027f\
             e819e63abcd020b006a976397632eb5d",
        },
        // C.2: 48 bytes sealed, 0 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0100000000000000000000000000000002000000000000000000000000000000\
             03000000000000000000000000000000",
            aad: "",
            result: "c00d121893a9fa603f48ccc1ca3c57ce7499245ea0046db16c53c7c66fe717e3\
             9cf6c748837b61f6ee3adcee17534ed5790bc96880a99ba804bd12c0e6a22cc4",
        },
        // C.2: 64 bytes sealed, 0 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0100000000000000000000000000000002000000000000000000000000000000\
             0300000000000000000000000000000004000000000000000000000000000000",
            aad: "",
            result: "c2d5160a1f8683834910acdafc41fbb1632d4a353e8b905ec9a5499ac34f96c7\
             e1049eb080883891a4db8caaa1f99dd004d80487540735234e3744512c6f90ce\
             112864c269fc0d9d88c61fa47e39aa08",
        },
        // C.2: 8 bytes sealed, 1 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0200000000000000",
            aad: "01",
            result: "1de22967237a813291213f267e3b452f02d01ae33e4ec854",
        },
        // C.2: 12 bytes sealed, 1 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "020000000000000000000000",
            aad: "01",
            result: "163d6f9cc1b346cd453a2e4cc1a4a19ae800941ccdc57cc8413c277f",
        },
        // C.2: 16 bytes sealed, 1 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "02000000000000000000000000000000",
            aad: "01",
            result: "c91545823cc24f17dbb0e9e807d5ec17b292d28ff61189e8e49f3875ef91aff7",
        },
        // C.2: 32 bytes sealed, 1 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0200000000000000000000000000000003000000000000000000000000000000",
            aad: "01",
            result: "07dad364bfc2b9da89116d7bef6daaaf6f255510aa654f920ac81b94e8bad365\
             aea1bad12702e1965604374aab96dbbc",
        },
        // C.2: 48 bytes sealed, 1 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0200000000000000000000000000000003000000000000000000000000000000\
             04000000000000000000000000000000",
            aad: "01",
            result: "c67a1f0f567a5198aa1fcc8e3f21314336f7f51ca8b1af61feac35a86416fa47\
             fbca3b5f749cdf564527f2314f42fe2503332742b228c647173616cfd44c54eb",
        },
        // C.2: 64 bytes sealed, 1 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0200000000000000000000000000000003000000000000000000000000000000\
             0400000000000000000000000000000005000000000000000000000000000000",
            aad: "01",
            result: "67fd45e126bfb9a79930c43aad2d36967d3f0e4d217c1e551f59727870beefc9\
             8cb933a8fce9de887b1e40799988db1fc3f91880ed405b2dd298318858467c89\
             5bde0285037c5de81e5b570a049b62a0",
        },
        // C.2: 4 bytes sealed, 12 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "02000000",
            aad: "010000000000000000000000",
            result: "22b3f4cd1835e517741dfddccfa07fa4661b74cf",
        },
        // C.2: 20 bytes sealed, 18 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "0300000000000000000000000000000004000000",
            aad: "010000000000000000000000000000000200",
            result: "43dd0163cdb48f9fe3212bf61b201976067f342bb879ad976d8242acc188ab59\
             cabfe307",
        },
        // C.2: 18 bytes sealed, 20 bound.
        Vector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            plaintext: "030000000000000000000000000000000400",
            aad: "0100000000000000000000000000000002000000",
            result: "462401724b5ce6588d5a54aae5375513a075cfcdf5042112aa29685c912fc205\
             6543",
        },
        // C.2: 0 bytes sealed, 0 bound.
        Vector {
            key: "e66021d5eb8e4f4066d4adb9c33560e4f46e44bb3da0015c94f7088736864200",
            nonce: "e0eaf5284d884a0e77d31646",
            plaintext: "",
            aad: "",
            result: "169fbb2fbf389a995f6390af22228a62",
        },
        // C.2: 3 bytes sealed, 5 bound.
        Vector {
            key: "bae8e37fc83441b16034566b7a806c46bb91c3c5aedb64a6c590bc84d1a5e269",
            nonce: "e4b47801afc0577e34699b9e",
            plaintext: "671fdd",
            aad: "4fbdc66f14",
            result: "0eaccb93da9bb81333aee0c785b240d319719d",
        },
        // C.2: 6 bytes sealed, 10 bound.
        Vector {
            key: "6545fc880c94a95198874296d5cc1fd161320b6920ce07787f86743b275d1ab3",
            nonce: "2f6d1f0434d8848c1177441f",
            plaintext: "195495860f04",
            aad: "6787f3ea22c127aaf195",
            result: "a254dad4f3f96b62b84dc40c84636a5ec12020ec8c2c",
        },
        // C.2: 9 bytes sealed, 15 bound.
        Vector {
            key: "d1894728b3fed1473c528b8426a582995929a1499e9ad8780c8d63d0ab4149c0",
            nonce: "9f572c614b4745914474e7c7",
            plaintext: "c9882e5386fd9f92ec",
            aad: "489c8fde2be2cf97e74e932d4ed87d",
            result: "0df9e308678244c44bc0fd3dc6628dfe55ebb0b9fb2295c8c2",
        },
        // C.2: 12 bytes sealed, 20 bound.
        Vector {
            key: "a44102952ef94b02b805249bac80e6f61455bfac8308a2d40d8c845117808235",
            nonce: "5c9e940fea2f582950a70d5a",
            plaintext: "1db2316fd568378da107b52b",
            aad: "0da55210cc1c1b0abde3b2f204d1e9f8b06bc47f",
            result: "8dbeb9f7255bf5769dd56692404099c2587f64979f21826706d497d5",
        },
        // C.2: 15 bytes sealed, 25 bound.
        Vector {
            key: "9745b3d1ae06556fb6aa7890bebc18fe6b3db4da3d57aa94842b9803a96e07fb",
            nonce: "6de71860f762ebfbd08284e4",
            plaintext: "21702de0de18baa9c9596291b08466",
            aad: "f37de21c7ff901cfe8a69615a93fdf7a98cad481796245709f",
            result: "793576dfa5c0f88729a7ed3c2f1bffb3080d28f6ebb5d3648ce97bd5ba67fd",
        },
        // C.2: 18 bytes sealed, 30 bound.
        Vector {
            key: "b18853f68d833640e42a3c02c25b64869e146d7b233987bddfc240871d7576f7",
            nonce: "028ec6eb5ea7e298342a94d4",
            plaintext: "b202b370ef9768ec6561c4fe6b7e7296fa85",
            aad: "9c2159058b1f0fe91433a5bdc20e214eab7fecef4454a10ef0657df21ac7",
            result: "857e16a64915a787637687db4a9519635cdd454fc2a154fea91f8363a39fec7d\
             0a49",
        },
        // C.2: 21 bytes sealed, 35 bound.
        Vector {
            key: "3c535de192eaed3822a2fbbe2ca9dfc88255e14a661b8aa82cc54236093bbc23",
            nonce: "688089e55540db1872504e1c",
            plaintext: "ced532ce4159b035277d4dfbb7db62968b13cd4eec",
            aad: "734320ccc9d9bbbb19cb81b2af4ecbc3e72834321f7aa0f70b7282b4f33df23f\
             167541",
            result: "626660c26ea6612fb17ad91e8e767639edd6c9faee9d6c7029675b89eaf4ba1d\
             ed1a286594",
        },
        // C.3: 32 bytes sealed, 0 bound.
        Vector {
            key: "0000000000000000000000000000000000000000000000000000000000000000",
            nonce: "000000000000000000000000",
            plaintext: "000000000000000000000000000000004db923dc793ee6497c76dcc03a98e108",
            aad: "",
            result: "f3f80f2cf0cb2dd9c5984fcda908456cc537703b5ba70324a6793a7bf218d3ea\
             ffffffff000000000000000000000000",
        },
        // C.3: 24 bytes sealed, 0 bound.
        Vector {
            key: "0000000000000000000000000000000000000000000000000000000000000000",
            nonce: "000000000000000000000000",
            plaintext: "eb3640277c7ffd1303c7a542d02d3e4c0000000000000000",
            aad: "",
            result: "18ce4f0b8cb4d0cac65fea8f79257b20888e53e72299e56dffffffff00000000\
             0000000000000000",
        },
    ];

    /// Verifies: REQ-VAULT-19. Technique: boundary. Oracle: specification.
    ///
    /// Every case of RFC 8452's Appendix C.2 and C.3 -- the array's type
    /// holds their number -- with the RFC's boundaries: nothing sealed, a
    /// block's part, whole blocks, bound data short of and past a block, the
    /// counter's wrap; sealed in the seal's layout, and opened again.
    #[test]
    fn rfc_8452_s_vectors_come_out_of_the_seal_in_its_layout_and_open_again() {
        for (case, vector) in RFC_8452.iter().enumerate() {
            let plaintext = Vector::bytes(vector.plaintext);
            let aad = Vector::bytes(vector.aad);
            let sealed =
                sealed_under(&vector.key(), &vector.nonce(), &plaintext, &aad).expect("sealed");
            assert_eq!(
                atomos_hexadecimal::encode(&sealed),
                atomos_hexadecimal::encode(vector.sealed()),
                "case {case} of Appendix C"
            );
            let opened = unseal(&vector.key(), &sealed, &aad).expect("opened");
            assert_eq!(
                opened.expose_secret(),
                plaintext.as_slice(),
                "case {case} of Appendix C"
            );
        }
    }

    /// Verifies: REQ-VAULT-19. Technique: scenario. Oracle: reference.
    ///
    /// A value sealed once, on 2026-12-24, under a random nonce -- by
    /// Python's `cryptography` 43.0.0, `AESGCMSIV(key).encrypt(nonce, ...)`,
    /// laid out as the seal lays it out: the nonce, then the sealed bytes
    /// and the tag -- opens to what was sealed, bound to its name; and to
    /// nothing bound to another.
    #[test]
    fn a_value_sealed_once_reads_back_in_the_written_layout() {
        const SEALED: &str = "cdc85b06a1a85316b05d8f51\
                              80810acfa36e3d9857b9f5a756b446b1551d282ece\
                              6945a9fedd9f0773dc6258c898c5b87f";
        let sealed = atomos_hexadecimal::decode::<Vec<u8>>(SEALED).expect("hex");
        assert_eq!(sealed.len(), NONCE + b"a secret, sealed once".len() + TAG);
        let opened = unseal(&key(7), &sealed, b"its name").expect("opened");
        assert_eq!(
            super::unseal_carrier(&key(7), &sealed, b"its name").expect("opened"),
            opened.expose_secret()
        );
        assert!(super::unseal_carrier(&key(7), &sealed, b"another name").is_err());
        assert!(super::unseal_carrier(&key(7), &sealed[..NONCE + TAG - 1], b"its name").is_err());
        assert_eq!(opened.expose_secret(), b"a secret, sealed once");
        assert!(unseal(&key(7), &sealed, b"another name").is_err());
    }

    /// The published vectors (`tests/fixtures/vectors/README.md`).
    fn vectors() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vectors")
    }

    /// The file `name` of the published vectors, read once its digest is
    /// the one `SHA256SUMS` pins.
    fn published(name: &str) -> String {
        let sums = std::fs::read_to_string(vectors().join("SHA256SUMS")).expect("pinned");
        let pinned = sums
            .lines()
            .find_map(|line| line.strip_suffix(name)?.strip_suffix("  "))
            .expect("a digest pinned for the file");
        let bytes = std::fs::read(vectors().join(name)).expect("vendored");
        assert_eq!(
            atomos_hexadecimal::encode(crate::digest::content(&bytes)),
            pinned,
            "{name}"
        );
        String::from_utf8(bytes).expect("text")
    }

    /// One published case of AES-256-GCM-SIV: its bytes, and whether the
    /// sealed bytes are the seal's of the rest.
    #[derive(Debug)]
    struct Case {
        name: String,
        key: Vec<u8>,
        nonce: Vec<u8>,
        about: Vec<u8>,
        plain: Vec<u8>,
        /// What is sealed, then the tag.
        sealed: Vec<u8>,
        valid: bool,
    }

    impl Case {
        /// Holds the seal to the case: a valid case is sealed to its bytes
        /// and opened to its plain text, an invalid one refused.
        fn hold(&self) {
            let key: Key = SecretBox::new(Box::new(
                <[u8; KEY]>::try_from(self.key.as_slice()).expect("a 256-bit key"),
            ));
            let nonce = <[u8; NONCE]>::try_from(self.nonce.as_slice()).expect("a 96-bit nonce");
            let written = [&nonce[..], &self.sealed].concat();
            let opened = unseal(&key, &written, &self.about);
            if self.valid {
                let sealed = sealed_under(&key, &nonce, &self.plain, &self.about).expect("sealed");
                assert_eq!(
                    atomos_hexadecimal::encode(&sealed),
                    atomos_hexadecimal::encode(&written),
                    "{}",
                    self.name
                );
                let opened = opened.expect(&self.name);
                assert_eq!(opened.expose_secret(), &self.plain, "{}", self.name);
            } else {
                assert!(opened.is_err(), "{} opened", self.name);
            }
        }
    }

    /// The cases of RFC 8452's appendices C.2 and C.3 as the RFC writes
    /// them: a field per line, `Name (n bytes) =` or `Name =`, its hex after
    /// the `=` and on the lines below it; every case begins with its
    /// `Plaintext` and ends with its `Result`, the sealed bytes and the tag.
    fn rfc_8452_cases(text: &str) -> Vec<Case> {
        let mut fields: Vec<(String, Option<usize>, String)> = Vec::new();
        for line in text.lines() {
            let continued = line.strip_prefix(&" ".repeat(31));
            if let (Some(hex), Some(last)) = (continued, fields.last_mut()) {
                last.2.push_str(hex.trim());
            } else if let Some((name, value)) = line
                .strip_prefix("   ")
                .filter(|line| !line.starts_with(' '))
                .and_then(|line| line.split_once(" ="))
            {
                let (name, length) = match name.split_once(" (") {
                    Some((name, length)) => {
                        let bytes = length.strip_suffix(" bytes)").expect("a length");
                        (name, Some(bytes.parse().expect("a number")))
                    }
                    None => (name, None),
                };
                fields.push((name.to_owned(), length, value.trim().to_owned()));
            }
        }
        let mut cases = Vec::new();
        let mut case: Vec<&(String, Option<usize>, String)> = Vec::new();
        for field in &fields {
            if field.0 == "Plaintext" {
                case.clear();
            }
            case.push(field);
            if field.0 == "Result" {
                let read = |name: &str| {
                    let (_, length, value) = case
                        .iter()
                        .find(|(named, _, _)| named == name)
                        .unwrap_or_else(|| panic!("{name} in case {}", cases.len() + 1));
                    let bytes =
                        atomos_hexadecimal::decode_either_case::<Vec<u8>>(value).expect("hex");
                    if let Some(length) = length {
                        assert_eq!(bytes.len(), *length, "{name}'s length as the RFC says it");
                    }
                    bytes
                };
                cases.push(Case {
                    name: format!("RFC 8452 case {}", cases.len() + 1),
                    key: read("Key"),
                    nonce: read("Nonce"),
                    about: read("AAD"),
                    plain: read("Plaintext"),
                    sealed: read("Result"),
                    valid: true,
                });
            }
        }
        cases
    }

    /// Verifies: the seal is AES-256-GCM-SIV byte for byte, not only an
    /// AEAD of its lengths -- each of RFC 8452's 26 vectors of a 256-bit
    /// key, its counter's wrap among them, sealed to the RFC's result and
    /// opened to its plain text. Technique: specification-based, published
    /// known-answer vectors. Oracle: RFC 8452 appendices C.2 and C.3.
    #[test]
    fn the_seal_answers_rfc_8452_s_vectors() {
        let cases = rfc_8452_cases(&published("rfc8452-appendix-c2-c3.txt"));
        assert_eq!(cases.len(), 26, "C.2's 24 vectors and C.3's 2");
        for case in &cases {
            case.hold();
        }
    }

    /// `case` through the seal's calls but for its associated data, given
    /// in `pieces`, an update each: the sealed bytes and the tag, and what
    /// they open to under the same pieces.
    fn in_pieces(case: &Case, pieces: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
        let cipher = super::cipher().expect("AES-256-GCM-SIV");
        let mut sealing = CipherCtx::new().expect("a context");
        sealing
            .encrypt_init(Some(&cipher), Some(&case.key), Some(&case.nonce))
            .expect("ready");
        for piece in pieces {
            sealing.cipher_update(piece, None).expect("associated data");
        }
        let mut sealed = vec![];
        sealing
            .cipher_update_vec(&case.plain, &mut sealed)
            .expect("the data");
        sealing.cipher_final_vec(&mut sealed).expect("finished");
        let mut tag = [0_u8; 16];
        sealing.tag(&mut tag).expect("the tag");
        let mut opening = CipherCtx::new().expect("a context");
        opening
            .decrypt_init(Some(&cipher), Some(&case.key), Some(&case.nonce))
            .expect("ready");
        opening.set_tag(&tag).expect("the tag set");
        for piece in pieces {
            opening.cipher_update(piece, None).expect("associated data");
        }
        let mut opened = vec![];
        opening
            .cipher_update_vec(&sealed, &mut opened)
            .expect("the data");
        opening
            .cipher_final_vec(&mut opened)
            .expect("the tag holds");
        sealed.extend_from_slice(&tag);
        (sealed, opened)
    }

    /// Verifies: AES-256-GCM-SIV's associated data is one string however
    /// the binding is handed it -- in pieces, pieces of nothing among them
    /// (CVE-2026-88823: OpenSSL before 3.5.10 took a piece of nothing as a
    /// reset of the pieces before it, so that the tag did not cover them;
    /// the seal hands its associated data over in one update, which the
    /// defect could not reach). Technique: specification-based, each of
    /// RFC 8452's 26 vectors with its associated data cut four ways.
    /// Oracle: RFC 8452 appendices C.2 and C.3.
    #[test]
    fn rfc_8452_s_vectors_answer_with_their_associated_data_in_pieces() {
        let cases = rfc_8452_cases(&published("rfc8452-appendix-c2-c3.txt"));
        let with_associated = cases.iter().filter(|case| !case.about.is_empty()).count();
        assert_eq!(
            (cases.len(), with_associated),
            (26, 16),
            "the RFC's vectors, and those with associated data"
        );
        for case in &cases {
            let about = &case.about[..];
            let (first, second) = about.split_at(about.len() / 2);
            for pieces in [
                vec![&[][..], about],
                vec![about, &[]],
                vec![first, &[], second],
                vec![&[], first, second, &[]],
            ] {
                let (sealed, opened) = in_pieces(case, &pieces);
                assert_eq!(
                    atomos_hexadecimal::encode(sealed),
                    atomos_hexadecimal::encode(&case.sealed),
                    "{} in pieces {pieces:?}",
                    case.name
                );
                assert_eq!(opened, case.plain, "{}", case.name);
            }
        }
    }

    /// Verifies: the seal agrees with Project Wycheproof on every case of
    /// a 256-bit key -- the valid ones sealed and opened to their bytes,
    /// each invalid one (a tag changed where an incomplete check passes it)
    /// refused. Among them the empty messages (the vault's seal over
    /// nothing, Q-100; CVE-2026-45446, an empty message's tag, fixed in
    /// OpenSSL 3.5.7): three sealed, and ten with a bit of their tag
    /// flipped, each bound to 16 bytes of associated data, refused.
    /// Technique: specification-based, published vectors with invalid
    /// cases. Oracle: Wycheproof's `aes_gcm_siv_test.json`.
    #[test]
    fn the_seal_answers_wycheproof_s_cases() {
        let file: atomos_json::Value =
            atomos_json::from_str(&published("wycheproof-aes_gcm_siv_test.json")).expect("JSON");
        let field = |test: &atomos_json::Value, name: &str| {
            atomos_hexadecimal::decode_either_case::<Vec<u8>>(
                test[name].as_str().expect("a hex field"),
            )
            .expect("hex")
        };
        let groups = file["testGroups"].as_array().expect("its groups");
        let (mut valid, mut invalid, mut other_keys) = (0, 0, 0);
        let (mut empty_valid, mut empty_invalid) = (0, 0);
        for group in groups {
            let tests = group["tests"].as_array().expect("its cases");
            if group["keySize"].as_u64() != Some(256) {
                other_keys += tests.len();
                continue;
            }
            assert_eq!(group["ivSize"].as_u64(), Some(96));
            assert_eq!(group["tagSize"].as_u64(), Some(128));
            for test in tests {
                let result = test["result"].as_str().expect("a verdict");
                let case = Case {
                    name: format!("Wycheproof case {}", test["tcId"]),
                    key: field(test, "key"),
                    nonce: field(test, "iv"),
                    about: field(test, "aad"),
                    plain: field(test, "msg"),
                    sealed: [field(test, "ct"), field(test, "tag")].concat(),
                    valid: result == "valid",
                };
                let empty = case.plain.is_empty();
                match result {
                    "valid" => {
                        valid += 1;
                        empty_valid += usize::from(empty);
                    }
                    "invalid" => {
                        invalid += 1;
                        empty_invalid += usize::from(empty);
                    }
                    other => panic!(
                        "{}: a verdict the seal has no answer to: {other}",
                        case.name
                    ),
                }
                case.hold();
            }
        }
        assert_eq!((valid, invalid), (69, 34), "the cases of a 256-bit key");
        assert_eq!(
            (empty_valid, empty_invalid),
            (3, 10),
            "the empty messages among them"
        );
        assert_eq!(
            other_keys, 99,
            "the cases of a 128-bit key, no key of the policy's"
        );
        assert_eq!(
            file["numberOfTests"].as_u64(),
            Some(valid + invalid + u64::try_from(other_keys).expect("counted"))
        );
    }

    #[test]
    fn what_was_sealed_comes_back() {
        let sealed = seal(&key(1), b"a secret", b"its name").expect("sealed");
        let plain = unseal(&key(1), &sealed, b"its name").expect("opened");
        assert_eq!(plain.expose_secret(), b"a secret");
    }

    #[test]
    fn a_seal_over_nothing_is_held_to_what_it_is_bound_to_and_to_its_tag() {
        // The vault's seal over every line seals nothing, bound to the lines
        // (Q-100): the tag is all there is of it, and has to be checked.
        let sealed = seal(&key(1), &[], b"every line").expect("sealed");
        assert!(unseal(&key(1), &sealed, b"every line").is_ok());
        assert!(unseal(&key(1), &sealed, b"every line but one").is_err());
        assert!(unseal(&key(2), &sealed, b"every line").is_err());
        for at in 0..sealed.len() {
            let mut edited = sealed.clone();
            edited[at] ^= 0x01;
            assert!(
                unseal(&key(1), &edited, b"every line").is_err(),
                "byte {at} changed and it opened"
            );
        }
        let mut zeroed = sealed.clone();
        let tag_at = zeroed.len() - 16;
        zeroed[tag_at..].fill(0);
        assert!(unseal(&key(1), &zeroed, b"every line").is_err());
        // And with nothing after the nonce but a tag of zeros.
        let mut bare = sealed[..12].to_vec();
        bare.extend_from_slice(&[0u8; 16]);
        assert!(unseal(&key(1), &bare, b"every line").is_err());
    }

    #[test]
    fn the_same_secret_twice_is_different_bytes() {
        // A fresh nonce each time, so two vaults holding the same secret do
        // not say so to anybody who can see both.
        let once = seal(&key(1), b"a secret", b"n").expect("sealed");
        let twice = seal(&key(1), b"a secret", b"n").expect("sealed");
        assert_ne!(once, twice);
    }

    #[test]
    fn another_key_does_not_open_it() {
        let sealed = seal(&key(1), b"a secret", b"n").expect("sealed");
        assert!(unseal(&key(2), &sealed, b"n").is_err());
    }

    #[test]
    fn a_name_it_was_not_sealed_against_does_not_open_it() {
        // Which is what stops an entry being renamed, or moved into another
        // vault, by editing a text file.
        let sealed = seal(&key(1), b"a secret", b"its name").expect("sealed");
        assert!(unseal(&key(1), &sealed, b"another name").is_err());
    }

    #[test]
    fn a_byte_changed_anywhere_stops_it_opening() {
        let sealed = seal(&key(1), b"a secret", b"n").expect("sealed");
        for index in 0..sealed.len() {
            let mut edited = sealed.clone();
            edited[index] ^= 1;
            assert!(
                unseal(&key(1), &edited, b"n").is_err(),
                "byte {index} could be changed"
            );
        }
    }

    #[test]
    fn something_too_short_to_hold_a_nonce_is_not_a_secret() {
        // A truncated file is a file, and reading past the end of one is how a
        // parser becomes a vulnerability.
        for length in 0..24 {
            assert!(unseal(&key(1), &vec![0u8; length], b"n").is_err());
        }
    }

    #[test]
    fn a_refusal_says_what_refused() {
        assert_eq!(
            super::Error::Unsealed.to_string(),
            "the secret could not be sealed"
        );
        let said = super::Error::Uncipherable {
            why: atomos_openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert!(
            said.starts_with("this OpenSSL has no AES-256-GCM-SIV"),
            "{said}"
        );
        assert_eq!(super::Shut.to_string(), "the sealing did not open");
    }

    /// Verifies: the time of a seal and of its opening, over 4 KiB and over
    /// nothing (the vault's seal over every line, Q-100), said for
    /// measurement 0421. Technique: measurement, seven rounds of 20,000
    /// calls each. Oracle: the median round on the thread's own time (the
    /// clock less its waits for a processor).
    #[test]
    #[ignore = "a measurement: run it with --ignored when the cipher context's updates change, in a release build, as measurement 0421 did"]
    fn a_measurement_of_the_seal_s_time_over_four_kibibytes_and_over_nothing() {
        const ROUNDS: usize = 7;
        const EACH: u32 = 20_000;
        for (what, plain) in [("4 KiB", vec![7_u8; 4096]), ("nothing", Vec::new())] {
            let sealed = seal(&key(1), &plain, b"an entry's name").expect("sealed");
            let median = |work: &dyn Fn()| {
                let mut rounds: Vec<_> = (0..ROUNDS)
                    .map(|_| {
                        let ((), took) = atomos_testkit::own_time::own_time(|| {
                            for _ in 0..EACH {
                                work();
                            }
                        });
                        took / EACH
                    })
                    .collect();
                rounds.sort_unstable();
                rounds[ROUNDS / 2]
            };
            let sealing = median(&|| {
                seal(&key(1), &plain, b"an entry's name").expect("sealed");
            });
            let opening = median(&|| {
                unseal(&key(1), &sealed, b"an entry's name").expect("opened");
            });
            println!("a measurement: over {what}, a seal {sealing:?}, an opening {opening:?}");
        }
    }
}
