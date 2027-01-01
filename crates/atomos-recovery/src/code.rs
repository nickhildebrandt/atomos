// SPDX-License-Identifier: Apache-2.0

//! A recovery code: 256 secret bits of one kind, the words they are
//! written in, and the keys derived from them.
//!
//! **Written from its bits.** The 24 words carry 264 bits: first a byte of
//! the kind (four bits) and the format's version (four), then the 256 of
//! the secret, eleven a word, most significant first. Three check words
//! follow ([`crate::check`]). The kind's byte makes the words say what they
//! are, beside the header the check binds; and where three wrong words
//! mislead the reader's correction into the first word, it refuses the
//! result but for one chance in 256.
//!
//! **Derived, never used as it is.** A key is the secret run through HKDF
//! (atomos-cryptography's, RFC 5869) under the label `atomos recovery v1`,
//! the kind, the scope -- the project's name, the person's account, the
//! release's -- and the key's name, each ended by a naught byte: a code
//! opens only the thing of its kind and scope it was made for, and each
//! key it makes is another: the Ed25519 seed of the vault's recovery
//! recipient ([`KeyName::SshEd25519`]), and the seed of an identity
//! ([`KeyName::Identity`]), which makes the composite signer, the HPKE
//! recipient and the SSH login key by `atomos_cryptography::identity`'s one
//! construction (roadmap M4.19).
//!
//! **Verified by its public half.** A code is checked by deriving its key
//! and comparing the public half with the one its record holds
//! ([`Construction`]): no digest of a code is stored anywhere, and none is
//! needed, as 256 bits are guessed by nobody.

use std::marker::PhantomData;

use atomos_cryptography::derive::Underived;
use atomos_secret::{Key, SecretBox};

use crate::check::{self, DATA, WORDS};
use crate::event::{Act, Event};
use crate::kind::{Kind, KindName};
use crate::words::Language;

/// The format's version: what the header binds and the words carry.
pub(crate) const VERSION: u8 = 1;

/// How many bytes the secret is.
pub(crate) const SECRET: usize = 32;

/// The words a code is written in: their indices in a list, eleven bits
/// each, kept in secret memory, where the check's arithmetic reads them,
/// and wiped when they go.
pub(crate) type Symbols = SecretBox<[u16; WORDS]>;

/// A recovery code of the kind `K`: 256 secret bits, wiped when it goes,
/// never printed. It is made by a ceremony ([`crate::Ceremony`]) or read
/// from a paper ([`crate::read`]), and by nothing else.
pub struct Code<K: Kind> {
    secret: Key,
    kind: PhantomData<fn() -> K>,
}

impl<K: Kind> std::fmt::Debug for Code<K> {
    /// The kind, and nothing of the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Code")
            .field("kind", &K::NAME)
            .finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// No code could be drawn: the machine gave no randomness.
    #[error("no recovery code could be made")]
    #[derive(Debug)]
    pub struct Unmade {
        /// Why.
        #[from]
        pub why: atomos_cryptography::random::Unavailable,
    }
}

impl<K: Kind> Code<K> {
    /// A new code, from the generator OpenSSL keeps for what stays secret.
    pub(crate) fn generated() -> Result<Self, Unmade> {
        let mut secret = Key::default();
        atomos_cryptography::random::private(secret.expose_secret_mut())?;
        Ok(Self {
            secret,
            kind: PhantomData,
        })
    }

    /// The code the 24 data words `data` carry, where their first byte is
    /// this kind's and this version's; none otherwise.
    pub(crate) fn carried(data: &[u16]) -> Option<Self> {
        if !carries(K::NAME, data) {
            return None;
        }
        // 24 words of eleven bits are 33 bytes exactly: the kind's and the
        // secret's 32.
        let mut bytes = SecretBox::new(Box::new([0u8; SECRET + 1]));
        let filling = bytes.expose_secret_mut();
        let (mut accumulated, mut bits, mut filled) = (0u32, 0u32, 0usize);
        for symbol in data.iter().take(DATA) {
            accumulated = (accumulated << 11) | u32::from(*symbol & 0x7ff);
            bits += 11;
            while bits >= 8 {
                bits -= 8;
                filling[filled] = u8::try_from((accumulated >> bits) & 0xff).unwrap_or_default();
                filled += 1;
                accumulated &= (1 << bits) - 1;
            }
        }
        let mut secret = Key::default();
        secret
            .expose_secret_mut()
            .copy_from_slice(&bytes.expose_secret()[1..]);
        Some(Self {
            secret,
            kind: PhantomData,
        })
    }

    /// The code's 27 words in `language`, as indices: the 24 that carry it
    /// and the three that check them.
    pub(crate) fn symbols(&self, language: Language) -> Symbols {
        let mut symbols = Symbols::default();
        let words = symbols.expose_secret_mut();
        let (mut accumulated, mut bits, mut filled) = (0u32, 0u32, 0usize);
        let tag = [tagged(K::NAME)];
        for byte in tag.iter().chain(self.secret.expose_secret()) {
            accumulated = (accumulated << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 11 {
                bits -= 11;
                words[filled] = u16::try_from((accumulated >> bits) & 0x7ff).unwrap_or_default();
                filled += 1;
                accumulated &= (1 << bits) - 1;
            }
        }
        let checks = check::checked(&header(K::NAME, language), &words[..DATA]);
        words[DATA..].copy_from_slice(&checks);
        symbols
    }

    /// The same secret as a code of the kind `L`: what a test of a code of
    /// one kind put where another's is asked for holds it with.
    #[cfg(test)]
    pub(crate) fn as_kind<L: Kind>(&self) -> Code<L> {
        Code {
            secret: Key::new(Box::new(*self.secret.expose_secret())),
            kind: PhantomData,
        }
    }

    /// Whether `other` is this code, compared in constant time.
    pub(crate) fn is(&self, other: &Self) -> bool {
        atomos_cryptography::secret::equal_held(&self.secret, &other.secret)
    }

    /// The seed of the key `key` this code makes for `scope`: HKDF over the
    /// secret, under the label of version, kind, scope and key.
    ///
    /// # Errors
    ///
    /// [`Underived`], where OpenSSL refused.
    pub fn seed(&self, scope: &Scope, key: KeyName) -> Result<Key, Underived> {
        let mut seed = Key::default();
        atomos_cryptography::derive::subkey(
            self.secret.expose_secret(),
            &label(K::NAME, scope, key),
            seed.expose_secret_mut(),
        )?;
        Ok(seed)
    }

    /// Whether this code makes, for `scope`, the key whose public half is
    /// `expected`: the one verification of a code.
    ///
    /// # Errors
    ///
    /// [`Unverified::Other`] where it makes another key, and
    /// [`Unverified::Underived`] or [`Unverified::Unmade`] where the key
    /// could not be made.
    pub fn verify<C: Construction>(
        &self,
        scope: &Scope,
        expected: &C::Public,
    ) -> Result<(), Unverified<C::Error>> {
        let seed = self.seed(scope, C::KEY)?;
        let public = C::public(&seed).map_err(|why| Unverified::Unmade { why })?;
        if &public == expected {
            Ok(())
        } else {
            Err(Unverified::Other {
                kind: K::NAME,
                scope: scope.to_string(),
            })
        }
    }
}

/// Whether the data words `data` carry `kind` and this version in their
/// first byte: the top eight bits of the first word.
pub(crate) fn carries(kind: KindName, data: &[u16]) -> bool {
    data.first()
        .is_some_and(|first| first >> 3 == u16::from(tagged(kind)))
}

/// The byte the words carry first: the kind's four bits and the version's.
pub(crate) fn tagged(kind: KindName) -> u8 {
    (kind.tag() << 4) | VERSION
}

/// The header the check binds a code of `kind` in `language` to, as the
/// check's symbols: `atomos/<kind>/v<version>/<language>`, a byte a symbol.
pub(crate) fn header(kind: KindName, language: Language) -> Vec<u16> {
    format!("atomos/{}/v{VERSION}/{}", kind.word(), language.word())
        .bytes()
        .map(u16::from)
        .collect()
}

/// The derivation's label for `key` of a code of `kind` for `scope`.
fn label(kind: KindName, scope: &Scope, key: KeyName) -> Vec<u8> {
    let mut label = format!("atomos recovery v{VERSION}").into_bytes();
    for part in [kind.word(), &scope.0, key.word()] {
        label.push(0);
        label.extend(part.as_bytes());
    }
    label
}

/// What a code opens: the project's name, the person's account, the
/// release's name -- bound into each key the code makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope(String);

atomos_error::error! {
    /// A scope that cannot be one.
    #[error(
        "a recovery code's scope is a name of one line, without a control character, and {0:?} is not"
    )]
    #[derive(Debug, PartialEq, Eq)]
    pub struct Unscoped(String);
}

impl Scope {
    /// The scope `name`: a name of one line, not empty, without a control
    /// character -- the label's parts are ended by a naught byte.
    ///
    /// # Errors
    ///
    /// [`Unscoped`], for an empty name or one with a control character.
    pub fn named(name: &str) -> Result<Self, Unscoped> {
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err(Unscoped(name.to_owned()));
        }
        Ok(Self(name.to_owned()))
    }
}

impl std::fmt::Display for Scope {
    /// The name.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The key a code's seed is derived for, named in the label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyName {
    /// An Ed25519 key (RFC 8032), its 32-byte seed: the project recovery
    /// key's vault recipient and admitter, until their uses move to its
    /// identity (roadmap M4.18, M4.20).
    SshEd25519,
    /// The seed of every key of an identity
    /// (`atomos_cryptography::identity`, roadmap M4.19): the composite
    /// signing key, the HPKE recipient key and the SSH login key, each by
    /// its own label after the code's kind and scope.
    Identity,
}

impl KeyName {
    /// The key's spelling in the label.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::SshEd25519 => "ssh-ed25519",
            Self::Identity => "identity",
        }
    }
}

/// The construction a code's seed is made into a key by, and its public
/// half: the vault's Ed25519 key, and every key of an identity
/// ([`atomos_cryptography::identity::Identity`]) -- so that a code is
/// verified by the one comparison of [`Code::verify`].
pub trait Construction {
    /// The key it makes.
    const KEY: KeyName;
    /// The key's public half.
    type Public: PartialEq;
    /// Why a key was not made.
    type Error: std::error::Error + 'static;

    /// The public half of the key `seed` makes.
    ///
    /// # Errors
    ///
    /// Where the key cannot be made.
    fn public(seed: &Key) -> Result<Self::Public, Self::Error>;
}

/// A code's identity: every key one seed makes, its public halves what a
/// code is verified against.
impl Construction for atomos_cryptography::identity::Identity {
    const KEY: KeyName = KeyName::Identity;
    type Public = atomos_cryptography::identity::Public;
    type Error = atomos_cryptography::identity::Unmade;

    fn public(seed: &Key) -> Result<Self::Public, Self::Error> {
        Self::from_seed(seed)?.public()
    }
}

atomos_error::error! {
    /// A code that did not verify.
    #[derive(Debug)]
    pub enum Unverified<E: std::error::Error + 'static> {
        /// It makes another key than the record holds.
        Other {
            /// The kind it was read as.
            kind: KindName,
            /// The scope it was asked for.
            scope: String,
        },
        /// The key could not be derived.
        Underived(#[from] Underived),
        /// The key could not be made of its seed.
        Unmade {
            /// Why.
            #[source]
            why: E,
        },
    }
}

impl<E: std::error::Error + 'static> std::fmt::Display for Unverified<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Other { kind, scope } => write!(
                formatter,
                "these words are {kind}, and not the one of {scope:?}: compare the paper's title with \
         what you are recovering"
            ),
            Self::Underived(..) => {
                formatter.write_str("the key of these words could not be derived")
            }
            Self::Unmade { .. } => formatter.write_str("the key of these words could not be made"),
        }
    }
}

/// A code read and verified for its scope: what proves it is the one in
/// use -- the authority that replaces a person's code, and what a use is
/// recorded of.
#[derive(Debug)]
pub struct Verified<K: Kind> {
    code: Code<K>,
    scope: Scope,
}

impl<K: Kind> Verified<K> {
    /// `code`, verified for `scope`.
    pub(crate) fn of(code: Code<K>, scope: Scope) -> Self {
        Self { code, scope }
    }

    /// The code.
    #[must_use]
    pub fn code(&self) -> &Code<K> {
        &self.code
    }

    /// What it was verified for.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The event of its use: what the kind's ledger records each time a
    /// code opens what it opens.
    #[must_use]
    pub fn used(&self) -> Event<K> {
        Event::new(Act::Used, None)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_secret::Key;

    use super::{Code, Construction, KeyName, Scope, Unscoped, Unverified, header, label, tagged};
    use crate::check::{DATA, Held, held};
    use crate::kind::{KindName, PersonalRecoveryCode, ProjectRecoveryKey};
    use crate::words::Language;

    /// A code of `bytes`, as a test makes one.
    pub(crate) fn code_of<K: crate::Kind>(bytes: [u8; 32]) -> Code<K> {
        let mut secret = Key::default();
        secret.expose_secret_mut().copy_from_slice(&bytes);
        Code {
            secret,
            kind: std::marker::PhantomData,
        }
    }

    /// The test's construction: the seed's first eight bytes stand for the
    /// public half.
    struct Halved;

    /// A construction that makes no key of any seed.
    struct Refusing;

    atomos_error::error! {
        #[error("a refused seed")]
        #[derive(Debug)]
        struct Refused;
    }

    impl Construction for Halved {
        const KEY: KeyName = KeyName::SshEd25519;
        type Public = [u8; 8];
        type Error = Refused;
        fn public(seed: &Key) -> Result<[u8; 8], Refused> {
            let mut half = [0u8; 8];
            half.copy_from_slice(&seed.expose_secret()[..8]);
            Ok(half)
        }
    }

    impl Construction for Refusing {
        const KEY: KeyName = KeyName::SshEd25519;
        type Public = [u8; 8];
        type Error = Refused;
        fn public(_: &Key) -> Result<[u8; 8], Refused> {
            Err(Refused)
        }
    }

    #[test]
    fn the_words_carry_the_kind_and_the_secret_and_read_back_as_the_code() {
        let bytes: [u8; 32] =
            std::array::from_fn(|index| u8::try_from(index * 7 + 1).expect("small"));
        let code = code_of::<ProjectRecoveryKey>(bytes);
        let symbols = code.symbols(Language::English);
        // The first word: the kind's byte, 0x11, and the secret's top three
        // bits (0b000) -- eleven bits, 0x88.
        assert_eq!(symbols.expose_secret()[0], 0x11 << 3);
        let again = Code::<ProjectRecoveryKey>::carried(&symbols.expose_secret()[..DATA])
            .expect("its own kind");
        assert!(again.is(&code));
        // The same words are no person's code.
        assert!(Code::<PersonalRecoveryCode>::carried(&symbols.expose_secret()[..DATA]).is_none());
        // And they check under their own header, in their own language.
        assert_eq!(
            held(
                &header(KindName::ProjectRecoveryKey, Language::English),
                symbols.expose_secret()
            ),
            Held::Whole
        );
        assert_ne!(
            held(
                &header(KindName::ProjectRecoveryKey, Language::German),
                symbols.expose_secret()
            ),
            Held::Whole
        );
        assert_eq!(tagged(KindName::ReleaseRoot), 0x31);
        assert_eq!(format!("{code:?}"), "Code { kind: ProjectRecoveryKey, .. }");
    }

    #[test]
    fn known_codes_are_written_as_an_independent_reference_writes_them() {
        // Known answers from a reference written apart from this crate, in
        // Python, from the format's description: the field's tables from
        // x^11 + x^2 + 1, the check words by division by the generator, and
        // each codeword held to naught at alpha, alpha^2 and alpha^3 by
        // evaluation, not by the division that made it.
        let counting: [u8; 32] = std::array::from_fn(|index| u8::try_from(index).expect("small"));
        let words = |symbols: &[u16], language: Language| -> String {
            symbols
                .iter()
                .map(|symbol| language.word_at(*symbol))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let project = code_of::<ProjectRecoveryKey>(counting);
        assert_eq!(
            words(
                project.symbols(Language::English).expose_secret(),
                Language::English
            ),
            "baby abandon dog alcohol doctor loan bring abuse anxiety flash addict bright valve \
             ancient embark glad bench radar ship cram payment mix inner sentence oxygen hire \
             company"
        );
        let anna = code_of::<PersonalRecoveryCode>(counting);
        assert_eq!(
            words(
                anna.symbols(Language::German).expose_secret(),
                Language::German
            ),
            "bezug abbau erkennen akzent erholung krokodil beispiel abitur anheben gelassen \
             abwehr beirat warze analyse farn gunst baden puder seekuh dirigent olive locke \
             kabine sauer eintritt benutzen pink"
        );
        let root = code_of::<crate::kind::ReleaseRoot>([0xff; 32]);
        assert_eq!(
            words(
                root.symbols(Language::English).expose_secret(),
                Language::English
            ),
            "cradle zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo \
             zoo zoo zoo mouse zoo flower"
        );
    }

    #[test]
    fn a_generated_code_is_another_each_time() {
        let one = Code::<ProjectRecoveryKey>::generated().expect("randomness");
        let other = Code::<ProjectRecoveryKey>::generated().expect("randomness");
        assert!(!one.is(&other));
        assert!(one.is(&one));
    }

    #[test]
    fn the_label_names_version_kind_scope_and_key_apart() {
        let scope = Scope::named("office").expect("a name");
        assert_eq!(
            label(KindName::ProjectRecoveryKey, &scope, KeyName::SshEd25519),
            b"atomos recovery v1\0project-recovery-key\0office\0ssh-ed25519"
        );
        assert_eq!(scope.to_string(), "office");
        assert_eq!(Scope::named("a\0b"), Err(Unscoped("a\0b".to_owned())));
        assert_eq!(
            Scope::named("").expect_err("empty").to_string(),
            "a recovery code's scope is a name of one line, without a control character, and \"\" \
             is not"
        );
        assert!(Scope::named("two\nlines").is_err());
    }

    #[test]
    fn a_seed_is_hkdf_of_the_secret_under_its_label() {
        // Known answers, from Python's hmac and hashlib -- RFC 5869 written
        // out, an oracle apart from OpenSSL, which gives RFC 5869's case A.3
        // the same way: HKDF-SHA-256, no salt, the secret 32 bytes of 0x01,
        // the label as its info, 32 bytes out, written here byte by byte.
        let code = code_of::<ProjectRecoveryKey>([1; 32]);
        let office = Scope::named("office").expect("a name");
        let seed = code.seed(&office, KeyName::SshEd25519).expect("derived");
        assert_eq!(
            *seed.expose_secret(),
            [
                0x27, 0x14, 0x0e, 0xd6, 0x95, 0xb1, 0x10, 0x59, 0x02, 0x62, 0xda, 0x9a, 0x13, 0x9d,
                0x13, 0x78, 0xb6, 0x40, 0x06, 0x23, 0x02, 0x0e, 0x90, 0xc4, 0x05, 0x43, 0x9f, 0xdf,
                0x5f, 0x81, 0x1d, 0x61,
            ]
        );
        let anna = code_of::<PersonalRecoveryCode>([1; 32])
            .seed(&Scope::named("anna").expect("a name"), KeyName::SshEd25519)
            .expect("derived");
        assert_eq!(
            *anna.expose_secret(),
            [
                0x20, 0x4c, 0x18, 0xbd, 0x13, 0xa5, 0x98, 0xfb, 0x0c, 0xbb, 0x62, 0xb2, 0x81, 0x02,
                0x2f, 0xc0, 0xa9, 0x81, 0x74, 0xc1, 0xd8, 0x89, 0x3d, 0xb5, 0x9f, 0x66, 0xd8, 0x78,
                0xd2, 0xba, 0x1e, 0x47,
            ]
        );
        // Another scope, another kind: another seed.
        let elsewhere = code
            .seed(&Scope::named("home").expect("a name"), KeyName::SshEd25519)
            .expect("derived");
        assert_ne!(elsewhere.expose_secret(), seed.expose_secret());
    }

    /// Verifies: REQ-VAULT-207. Technique: known answer, property.
    /// Oracle: RFC 5869 by Python's `hmac` (the same oracle as above) and
    /// the identity's own known answers -- a code's identity seed is HKDF
    /// under its kind, scope and `identity`, apart from its Ed25519 seed,
    /// and the code verifies against that identity's public halves alone.
    #[test]
    fn a_code_makes_an_identity_under_its_kind_and_scope_and_verifies_by_it() {
        use atomos_cryptography::identity::Identity;

        let code = code_of::<ProjectRecoveryKey>([1; 32]);
        let office = Scope::named("office").expect("a name");
        let seed = code.seed(&office, KeyName::Identity).expect("derived");
        assert_eq!(
            *seed.expose_secret(),
            [
                0x5d, 0xb3, 0x74, 0x5f, 0xd4, 0xe4, 0x85, 0x1e, 0x29, 0x72, 0xa2, 0x61, 0xc7, 0xd7,
                0xa3, 0x62, 0x38, 0x45, 0xe9, 0xb1, 0x22, 0xb3, 0x11, 0x31, 0x15, 0x63, 0x40, 0x09,
                0xba, 0xd1, 0x69, 0x0f,
            ]
        );
        assert_eq!(KeyName::Identity.word(), "identity");
        let ed25519 = code.seed(&office, KeyName::SshEd25519).expect("derived");
        assert_ne!(seed.expose_secret(), ed25519.expose_secret());
        let public = Identity::from_seed(&seed)
            .and_then(|identity| identity.public())
            .expect("an identity");
        code.verify::<Identity>(&office, &public).expect("its own");
        let home = Scope::named("home").expect("a name");
        assert!(matches!(
            code.verify::<Identity>(&home, &public),
            Err(Unverified::Other { .. })
        ));
    }

    #[test]
    fn a_code_verifies_against_the_public_half_it_makes_and_no_other() {
        let code = code_of::<ProjectRecoveryKey>([1; 32]);
        let office = Scope::named("office").expect("a name");
        let seed = code.seed(&office, KeyName::SshEd25519).expect("derived");
        let expected = Halved::public(&seed).expect("a key");
        code.verify::<Halved>(&office, &expected).expect("its own");
        let home = Scope::named("home").expect("a name");
        let said = code
            .verify::<Halved>(&home, &expected)
            .expect_err("another scope")
            .to_string();
        assert_eq!(
            said,
            "these words are a project's recovery key, and not the one of \"home\": compare the \
             paper's title with what you are recovering"
        );
        // A key that cannot be made is said as such.
        let said = code
            .verify::<Refusing>(&office, &[0; 8])
            .expect_err("refused");
        assert!(matches!(said, Unverified::Unmade { .. }));
        assert_eq!(said.to_string(), "the key of these words could not be made");
    }

    /// Words whose key OpenSSL would not derive say so, the refusal
    /// beneath them: HKDF gives no more than 255 of its digest's lengths.
    /// Oracle: the words, and OpenSSL's refusal as their cause.
    #[test]
    fn words_whose_key_is_not_derived_say_so() {
        let mut too_long = vec![0_u8; 255 * 32 + 1];
        let refused = atomos_cryptography::derive::subkey(b"a key", b"a label", &mut too_long)
            .expect_err("more than HKDF gives");
        let said: Unverified<std::io::Error> = refused.into();
        assert_eq!(
            said.to_string(),
            "the key of these words could not be derived"
        );
        assert!(std::error::Error::source(&said).is_some());
    }
}
