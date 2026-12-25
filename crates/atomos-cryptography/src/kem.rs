// SPDX-License-Identifier: Apache-2.0

//! ML-KEM-1024 (FIPS 203), the post-quantum half of the vault's key
//! wrapping: the standard's HPKE suite MLKEM1024-P384
//! ([`crate::policy`]'s key-wrapping row, phase 2, item 3; roadmap M4.18),
//! which builds its hybrid on these two operations. OpenSSL 3.5's, through
//! `EVP_PKEY_encapsulate` and `EVP_PKEY_decapsulate` (decision 0261).
//!
//! A decapsulation key is made from its 64-byte seed, `d` and `z` (FIPS
//! 203, section 7.1; the seed HPKE's `DeriveKeyPair` hands it), and lives
//! inside OpenSSL, which wipes it. A ciphertext that was altered is not
//! refused: ML-KEM rejects it implicitly, with a secret no sender knows, so
//! that nothing about the key leaks through an error -- the AEAD above it
//! is what refuses.

use atomos_openssl::pkey::{KeyType, PKey, Private, Public};
use atomos_openssl::pkey_ctx::PkeyCtx;
use atomos_secret::SecretBox;

use crate::Refused;

/// How long a decapsulation key's seed is, in bytes: `d` and `z`.
pub const SEED: usize = 64;

/// How long an encapsulation key is, in bytes.
pub const ENCAPSULATION_KEY: usize = 1568;

/// How long a ciphertext is, in bytes.
pub const CIPHERTEXT: usize = 1568;

/// How long the shared secret is, in bytes.
pub const SHARED_SECRET: usize = 32;

/// A decapsulation key: the private half, which opens what was
/// encapsulated to its [`EncapsulationKey`].
#[derive(Clone)]
pub struct DecapsulationKey {
    key: PKey<Private>,
}

impl std::fmt::Debug for DecapsulationKey {
    /// By its name alone: nothing of the key is printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DecapsulationKey")
    }
}

/// An encapsulation key: the public half, which a secret is encapsulated
/// to.
#[derive(Clone)]
pub struct EncapsulationKey {
    key: PKey<Public>,
}

impl std::fmt::Debug for EncapsulationKey {
    /// By its name alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EncapsulationKey")
    }
}

impl DecapsulationKey {
    /// The key `seed` makes (FIPS 203's `ML-KEM.KeyGen_internal(d, z)`).
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL cannot make it.
    pub fn from_seed(seed: &SecretBox<[u8; SEED]>) -> Result<Self, Refused> {
        let key = PKey::private_key_from_seed(KeyType::ML_KEM_1024, seed.expose_secret())?;
        Ok(Self { key })
    }

    /// Its public half.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL cannot say it.
    pub fn encapsulation_key(&self) -> Result<EncapsulationKey, Refused> {
        EncapsulationKey::read(&self.key.raw_public_key()?)
    }

    /// The shared secret `ciphertext` carries to this key -- or, where it
    /// was altered, the secret ML-KEM's implicit rejection gives in its
    /// stead.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a ciphertext that is not [`CIPHERTEXT`] bytes long.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> Result<SecretBox<[u8; SHARED_SECRET]>, Refused> {
        let mut context = PkeyCtx::new(&self.key)?;
        context.decapsulate_init()?;
        let mut secret = SecretBox::new(Box::new([0u8; SHARED_SECRET]));
        context.decapsulate(ciphertext, Some(secret.expose_secret_mut()))?;
        Ok(secret)
    }
}

impl EncapsulationKey {
    /// The key `bytes` encode (FIPS 203's `ek`), checked as FIPS 203,
    /// section 7.2, asks: of the length, and each coefficient reduced.
    ///
    /// # Errors
    ///
    /// [`Refused`] for bytes that are no encapsulation key.
    pub fn read(bytes: &[u8]) -> Result<Self, Refused> {
        let key = PKey::public_key_from_raw_bytes_ex(KeyType::ML_KEM_1024, bytes)?;
        Ok(Self { key })
    }

    /// The key's encoding, [`ENCAPSULATION_KEY`] bytes.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL cannot say it.
    pub fn bytes(&self) -> Result<Vec<u8>, Refused> {
        Ok(self.key.raw_public_key()?)
    }

    /// A fresh shared secret, from OpenSSL's private generator, and the
    /// ciphertext that carries it to this key's holder.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL cannot make them.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SecretBox<[u8; SHARED_SECRET]>), Refused> {
        let mut context = PkeyCtx::new(&self.key)?;
        context.encapsulate_init()?;
        let mut ciphertext = vec![0u8; CIPHERTEXT];
        let mut secret = SecretBox::new(Box::new([0u8; SHARED_SECRET]));
        context.encapsulate(Some((&mut ciphertext, secret.expose_secret_mut())))?;
        Ok((ciphertext, secret))
    }
}

#[cfg(test)]
mod tests {
    use atomos_secret::SecretBox;

    use super::{CIPHERTEXT, DecapsulationKey, ENCAPSULATION_KEY, EncapsulationKey, SEED};

    fn key(byte: u8) -> DecapsulationKey {
        DecapsulationKey::from_seed(&SecretBox::new(Box::new([byte; SEED]))).expect("a key")
    }

    #[test]
    fn what_is_encapsulated_to_a_key_its_holder_decapsulates() {
        let holder = key(7);
        let public = holder.encapsulation_key().expect("its public half");
        assert_eq!(public.bytes().expect("its bytes").len(), ENCAPSULATION_KEY);
        let (ciphertext, sent) = public.encapsulate().expect("encapsulated");
        assert_eq!(ciphertext.len(), CIPHERTEXT);
        let opened = holder.decapsulate(&ciphertext).expect("decapsulated");
        assert_eq!(opened.expose_secret(), sent.expose_secret());
        let (again, other) = public.encapsulate().expect("encapsulated again");
        assert_ne!(again, ciphertext, "each encapsulation is fresh");
        assert_ne!(other.expose_secret(), sent.expose_secret());
    }

    #[test]
    fn an_altered_ciphertext_is_rejected_implicitly_and_another_key_opens_nothing() {
        let holder = key(7);
        let (mut ciphertext, sent) = holder
            .encapsulation_key()
            .and_then(|public| public.encapsulate())
            .expect("sent");
        ciphertext[0] ^= 1;
        let rejected = holder
            .decapsulate(&ciphertext)
            .expect("a secret all the same");
        assert_ne!(rejected.expose_secret(), sent.expose_secret());
        ciphertext[0] ^= 1;
        let other = key(8)
            .decapsulate(&ciphertext)
            .expect("a secret all the same");
        assert_ne!(other.expose_secret(), sent.expose_secret());
    }

    #[test]
    fn a_ciphertext_or_key_of_the_wrong_length_is_refused() {
        let holder = key(7);
        assert!(holder.decapsulate(&[0u8; CIPHERTEXT - 1]).is_err());
        assert!(holder.decapsulate(&[]).is_err());
        assert!(EncapsulationKey::read(&[0u8; ENCAPSULATION_KEY - 1]).is_err());
        assert!(EncapsulationKey::read(&[]).is_err());
    }

    #[test]
    fn a_key_whose_coefficients_are_not_reduced_is_refused() {
        // FIPS 203, section 7.2: every 12-bit coefficient below q = 3329;
        // all ones is 4095.
        assert!(EncapsulationKey::read(&[0xff; ENCAPSULATION_KEY]).is_err());
    }

    #[test]
    fn keys_print_nothing_of_themselves() {
        let holder = key(7);
        assert_eq!(format!("{holder:?}"), "DecapsulationKey");
        let public = holder.encapsulation_key().expect("its public half");
        assert_eq!(format!("{public:?}"), "EncapsulationKey");
    }

    /// draft-ietf-hpke-pq-05, appendix A.3 (MLKEM1024): the recipient's
    /// seed, its encapsulation key's SHA-256, an encapsulated key, and the
    /// shared secret it carries.
    #[test]
    fn the_known_answer_of_hpke_pq_decapsulates() {
        let seed: [u8; SEED] = atomos_hexadecimal::decode::<Vec<u8>>("73a9ffe155d39edcc023b11171ad6cf541ff85eff68c33b521ba25cbb1b7079bf848b63f5b8ca53f809255b51f1bef24b342d706a77cb460981e16b2ce737552")
            .expect("hex")
            .try_into()
            .expect("64 bytes");
        let holder = DecapsulationKey::from_seed(&SecretBox::new(Box::new(seed))).expect("a key");
        let public = holder
            .encapsulation_key()
            .and_then(|key| key.bytes())
            .expect("its bytes");
        assert_eq!(
            atomos_hexadecimal::encode(crate::digest::sha256(&public)),
            "b45440fa44f6a7046ecf45d77fdd4fd9f02982defa787501ba365f0c264d9f73"
        );
        let ciphertext = atomos_hexadecimal::decode::<Vec<u8>>(concat!(
            "a9a4421ea715fc52329204452922e20220e14c1488bdc5f5b9e33916ff8c4b46",
            "481b8cad2a8b383f06b629908c71f7f7816afdb03c0a3e97fb58bcddad60cadd",
            "46582c182e4c75c69283f5797efae3b0ba5d0957a8ee460828c53b925d836a16",
            "16e564e0c2df7342400fe16a2efd0d441764328be60229f172d3244102345367",
            "ace697c8332e931b32adbd47ed63854336a5eeb3128a4b555568dfe926206f93",
            "c52285fc036e26a5d55e1e40939f8504877e0eaf2744549e4c6fcc4bf8e85458",
            "dc66294699fb146d0be363b03444ee85cdf57cc373d463097b8015121f91c00b",
            "66fd805d32ff0fb09a5c8c5af225f3c7c4d7fb7c4a39cf75878b16d3107edcd8",
            "0ad10a450b1035b4144f3d662486b9e05f46f001ff8bf98688ceb4987bb0cdd7",
            "5f58e184419c80ef55bc4ec0295fb290119af95d95ba24c0e2d0c371af7ad7a6",
            "e4a34b635dbcb2961571eb64e8087b8a2c16b2a2a4f71e94129bbd11bb4a2678",
            "dcafbd23bb6add7a3473880773f9b92812637b672edd418fb2630fe94d481789",
            "657d90afa4ceb7617ce2732eaba2c6a019b03ab7976e886ef9b50affc46676e5",
            "36575b46dd39fa95e1f6d242914fde952e07c789a6c41b0c53fa3423173bbaeb",
            "a6b578c1ef84d5a49a044c69aa6cdba1a7c1b373f31ca39216c8713469b1f37a",
            "c6436f4ec3e202176f767416b45421eee5c9603b26be09ddcceadc052bbc71f5",
            "f32867627523772be84e62878bf6882b5b3c863e0a79c89a2efb0744ce880ebe",
            "3f5c729baec24ca2c6541cc79f6e32a8163386a99c527233cfe88521467c6c2d",
            "d786f4957834b4b24729235853622579ddb427929676b8e338de6e08b512c3b2",
            "6bab191a3d7ea2f97f6b5c56d5d92df4e922fbfbe16c748b30ff1d2816d7d843",
            "1b79ae3432a9f8d09e9e2577c1c3cf987cfaa17d699716892d4cbd8d5cb4fed6",
            "56d58e1b3f5acdc6cac8afd31dc50bdfc8260c379b6479df9770fe752a9c1a34",
            "c5da2671fec505d2da1dcfd3f2231d20a812908e73709d144717ba761ce5e200",
            "b65af01ac5fb13e86ccc72cdebbac15e0f45ffba10120b844b5c4619ef546d5b",
            "493bdbe4c90947bbd3023126c099cc6c5a916a46cef0ba465c4d4734f2d0a450",
            "4ecc33f674d3e2560d2df0f201acad2988e454be3247aade5b5d7a2ca3059e75",
            "f1b09cb3653aed9139281aa66b21ad3ff8d8c4f331b253078c70173d907e4114",
            "0307b495cdd83de81b12ada65c441a50d834c32ed661a1686f2bbc57736b2b85",
            "9302b545fb2c4214b5cc9b5b85e56c65ae02a1b15e561670019d477639773026",
            "e3d233578f6a61e721cbb60c17a0d4035704b6dceb65c3e4e28772fd94df756b",
            "6a50931224e6d70f51993031fa96770b1d9df23b6fe1e0b6707e08a95f403571",
            "40287586b18f2cebc36544b90a82f086474fd1728f7d102e9f448f27fc632ec1",
            "805e0afe41061ac0501e91b5711e0431a856490ef6b2ce206d51d40dfcb2c632",
            "0aabf4904b9a58220b70bcc99b6a990a56398560dd0bb78aa84bf45e43e0ee4b",
            "3e03c5ab31608ead929df2e9fff6a4ff9e9f863592c471ab12d944ed3eb4ea10",
            "d80efc7ca22294b54bccc059f04170bdbd6d0a74f2366c0d26b97f0c508b3bbb",
            "913ce024b1bd3a5c6ec5f0643d2cab3cf78055334bd67e065564830a42c75590",
            "bdb5484fe758902ab79192255c250567b761bec6c6605fccaf50aec508103ea0",
            "28065c34a799b208654a4b5260a4ff2ba8100c39ee128eef57ffbe36e009e530",
            "fcf215176184f956d875eca94390fa1b3b264d4ce4d1dc0bc042596e4da23073",
            "a4a6fa4bcd2d95380ceca4b4411a5d3726f3e41e5c8c0792ca5b378414e3044d",
            "f8fe7074245a610c59c8a741a110a54807d172504ba9a0c078a88c33f610f7ac",
            "28e6ca0399fa8dd0a11c4c3bedf6ac81172dd7f6ee5dc6aeb9aaba4f48e0ffd6",
            "04df818f06c09734a546f69661e9d0d544c7e4477dd644aa6ba9a243e5f6c941",
            "405a83216b2cb76e1e58cfc7566bafb11de4025cc40b7c24e0439c6ed791bc79",
            "4b996e7f0473da9a542ff4aa68c14f224400588b6e4337db6a78558a89ac54f9",
            "3d2cc076fd15547f1f7618d738c63217e7453d861a7141019f75cd7ec5a6c0c8",
            "b690290ea3d2b61d142cd4803a3cd36b3b0d0b4ba545a454e23c14c723e7f21b",
            "c1e9d2b571ecdcd21a463a8a793e3013e211a404d414070a1aa635c35e8c8b87",
        ))
        .expect("hex");
        let secret = holder.decapsulate(&ciphertext).expect("decapsulated");
        assert_eq!(
            atomos_hexadecimal::encode(secret.expose_secret()),
            "ef4fb9e654c1f7cfe66da7f2d0ed39429067dfdf3b65723ae941221177f55552"
        );
    }
}
