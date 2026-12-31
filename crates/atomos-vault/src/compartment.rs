// SPDX-License-Identifier: Apache-2.0

//! The project vault's compartments (Q-489, roadmap M4.58): every private key
//! the project keeps, in the vault and nowhere else -- each machine's own in
//! `machines/<machine>`, and the keys the project signs with each in
//! `signing/<key>`: the project's CA root in `signing/ca_root` (Q-485: "the
//! offline CA's key in a compartment of its own", roadmap M4.59), and the PK
//! and the KEK of each of its Secure Boot key sets in a compartment each,
//! `signing/secure_boot_rsa_4096_pk` and `signing/secure_boot_rsa_4096_kek`
//! for the `rsa-4096` set, and so on for `rsa_3072` and `rsa_2048`
//! (crypto-policy section 3.6, roadmap M4.26). The db and the PCR policy
//! keys join `signing/` once the reading of Q-489's amendment R-23 for them
//! is settled (roadmap M4.58).
//!
//! A compartment is a **body**: its entries, written as one canonical byte
//! string and sealed whole with the vault's key, bound to the compartment's
//! name, on one line of the vault (`compartment <name> <sealed>`). A write
//! of a compartment is the replacement of that one line by a new body, whose
//! name -- a digest of the sealed body, [`BodyName`] -- is what the project's
//! ledger records the write as (research project-store §6.9, roadmap M9.43).
//! The wrap of the vault's key to its administrators is the vault's own and
//! unchanged (crypto-policy §3.4, roadmap M4.18), so a later change of the
//! wrap, of the ledger or of who a compartment is encrypted to changes one
//! layer each.
//!
//! The `vault:` entries a configuration names stay lines of their own, their
//! names in the clear (decision 0012: `atomos validate` resolves a reference
//! against a vault it cannot open). A compartment holds nothing a
//! configuration names, so its names are sealed with its values -- and
//! nothing of a compartment reaches a machine's vault, which is made of the
//! entries its configuration names alone: the key a `signing/` compartment
//! holds never leaves the administrators' vault.
//!
//! A body is, in the order of its names, for each entry: the name's length
//! in one byte, the name, the value's length in four bytes, big-endian, and
//! the value. One content has one body, and one body one content: a body
//! whose names are out of order or twice, or that has bytes after its last
//! entry, is refused.

use std::collections::BTreeMap;

use atomos_cryptography::digest;
use atomos_cryptography::policy::SecureBootSet;
use atomos_secret::{Buffer, Bytes};

use crate::format::{self, Error};

/// What the name of every machine's compartment starts with.
const MACHINES: &str = "machines/";

/// What the name of every compartment of a key the project signs with
/// starts with.
const SIGNING: &str = "signing/";

/// What a body is sealed bound to, before its compartment's name: no entry's
/// name, which has no space.
const SEALED_AS: &str = "atomos project vault compartment ";

/// The domain a body's name is a digest under.
const NAMED_AS: &str = "atomos project vault body";

/// The longest name an entry of a body has: a word and a machine's name,
/// whose name is 63 characters at most. Its length is written in one byte.
pub const LONGEST_NAME: usize = 128;

const _: () = assert!(
    LONGEST_NAME <= u8::MAX as usize,
    "a name's length is one byte"
);

/// Whether `name` is one an entry of a body has: 1 to [`LONGEST_NAME`]
/// lowercase letters, digits, hyphens and underscores -- atomos's own
/// names, which no configuration writes.
fn usable(name: &str) -> bool {
    (1..=LONGEST_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte))
}

/// The longest value an entry of a body holds, 1 MiB: a key, a
/// certificate, a machine's vault -- the largest of them a few kilobytes --
/// and no file a project commits grows past it by a value somebody pasted
/// in by mistake. Each value is held in secret memory, and once more in a
/// body's bytes as they are written, so that the longest twice over stays
/// well inside the 8 MiB of it a program has (`atomos_syscall_process`'s
/// `memory`, decision 0156).
pub const LONGEST_VALUE: usize = 1 << 20;

const _: () = assert!(
    LONGEST_VALUE <= u32::MAX as usize,
    "a value's length is four bytes"
);

/// A key the project signs with, each kept in a compartment of its own
/// under `signing/` (Q-485, Q-489).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Signing {
    /// The project's CA root (roadmap M4.59): its domain, its certificate
    /// and its key, which sign each machine's issuing intermediate at a
    /// build.
    CaRoot,
    /// The PK of the project's Secure Boot key set of that size
    /// (crypto-policy section 3.6): it signs nothing but updates of the
    /// firmware's KEK.
    SecureBootPlatform(SecureBootSet),
    /// The KEK of the project's Secure Boot key set of that size: it signs
    /// nothing but updates of the firmware's db and dbx.
    SecureBootKeyExchange(SecureBootSet),
}

impl Signing {
    /// Every key the project signs with that a compartment keeps.
    pub const ALL: [Self; 7] = [
        Self::CaRoot,
        Self::SecureBootPlatform(SecureBootSet::Rsa4096),
        Self::SecureBootKeyExchange(SecureBootSet::Rsa4096),
        Self::SecureBootPlatform(SecureBootSet::Rsa3072),
        Self::SecureBootKeyExchange(SecureBootSet::Rsa3072),
        Self::SecureBootPlatform(SecureBootSet::Rsa2048),
        Self::SecureBootKeyExchange(SecureBootSet::Rsa2048),
    ];

    /// Its name after `signing/`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::CaRoot => "ca_root",
            Self::SecureBootPlatform(SecureBootSet::Rsa4096) => "secure_boot_rsa_4096_pk",
            Self::SecureBootKeyExchange(SecureBootSet::Rsa4096) => "secure_boot_rsa_4096_kek",
            Self::SecureBootPlatform(SecureBootSet::Rsa3072) => "secure_boot_rsa_3072_pk",
            Self::SecureBootKeyExchange(SecureBootSet::Rsa3072) => "secure_boot_rsa_3072_kek",
            Self::SecureBootPlatform(SecureBootSet::Rsa2048) => "secure_boot_rsa_2048_pk",
            Self::SecureBootKeyExchange(SecureBootSet::Rsa2048) => "secure_boot_rsa_2048_kek",
        }
    }

    /// The one entry its compartment's body holds it as.
    pub const ENTRY: &'static str = "key";
}

/// What a compartment keeps: a machine's own vault, or a key the project
/// signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept<'a> {
    /// The machine of that name's own vault and its passphrase.
    Machine(&'a str),
    /// A key the project signs with.
    Signing(Signing),
}

/// A compartment of the project's vault: a machine's own -- what its vault
/// opens with and the vault itself as its images carry it -- or one key the
/// project signs with. Made only by [`Compartment::machine`],
/// [`Compartment::signing`] and [`Compartment::named`], which hold its name
/// to what a line can say.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Compartment {
    of: Of,
}

/// What a compartment is of, by its name after its kind's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Of {
    /// The machine's name.
    Machine(String),
    /// The key.
    Signing(Signing),
}

impl Compartment {
    /// The compartment of the machine `name`.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name no entry of a vault could have, which no
    /// machine's is (a machine's name is lower-case letters, digits and
    /// hyphens).
    pub fn machine(name: &str) -> Result<Self, Error> {
        format::usable_name(name)?;
        Ok(Self {
            of: Of::Machine(name.to_owned()),
        })
    }

    /// The compartment of the key `key` the project signs with.
    #[must_use]
    pub const fn signing(key: Signing) -> Self {
        Self {
            of: Of::Signing(key),
        }
    }

    /// What it keeps.
    #[must_use]
    pub fn kept(&self) -> Kept<'_> {
        match &self.of {
            Of::Machine(machine) => Kept::Machine(machine),
            Of::Signing(key) => Kept::Signing(*key),
        }
    }

    /// Its name, as its line says it: `machines/<machine>` or
    /// `signing/<key>`.
    #[must_use]
    pub fn name(&self) -> String {
        match &self.of {
            Of::Machine(machine) => format!("{MACHINES}{machine}"),
            Of::Signing(key) => format!("{SIGNING}{}", key.word()),
        }
    }

    /// The compartment a line names.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] for a name no compartment has.
    pub fn named(name: &str) -> Result<Self, Error> {
        let signing = || {
            name.strip_prefix(SIGNING).and_then(|word| {
                Signing::ALL
                    .into_iter()
                    .find(|key| key.word() == word)
                    .map(Self::signing)
            })
        };
        name.strip_prefix(MACHINES)
            .and_then(|machine| Self::machine(machine).ok())
            .or_else(signing)
            .ok_or_else(|| Error::Damaged {
                what: format!(
                    "{name:?} is no compartment's name: a compartment is \"{MACHINES}<machine>\" \
                     or \"{SIGNING}<key>\" of a key the project signs with"
                ),
            })
    }

    /// What its body is sealed bound to: its name, so that a body moved to
    /// another compartment's line does not open there.
    pub(crate) fn sealed_as(&self) -> Vec<u8> {
        format!("{SEALED_AS}{}", self.name()).into_bytes()
    }
}

impl std::fmt::Display for Compartment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.name())
    }
}

/// The name of a body as it is sealed: `sha256:` and the hexadecimal digest
/// of the compartment's name and the sealed body, framed under a domain of
/// its own. What a write of a compartment is recorded by: two writes of one
/// content are two bodies, as each is sealed afresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyName(String);

impl BodyName {
    /// The name of `sealed`, the body of `compartment`.
    pub(crate) fn of(compartment: &Compartment, sealed: &[u8]) -> Self {
        let named = digest::framed(NAMED_AS, &[compartment.name().as_bytes(), sealed]);
        Self(format!("sha256:{}", atomos_hexadecimal::encode(named)))
    }

    /// As it is written: `sha256:` and 64 hexadecimal digits.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A compartment's content, open: its entries, by name.
#[derive(Default)]
pub struct Body {
    entries: BTreeMap<String, Bytes>,
}

impl std::fmt::Debug for Body {
    /// Its names, and nothing of a value.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Body")
            .field("names", &self.entries.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl Body {
    /// Whether it holds no entry: a compartment of no entry is no line.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The names of its entries, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Whether it holds an entry by that name.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// One entry's value, by name.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when there is no such entry.
    pub fn get(&self, name: &str) -> Result<&Bytes, Error> {
        self.entries.get(name).ok_or_else(|| Error::Missing {
            name: name.to_owned(),
        })
    }

    /// Put a value in, or replace the one that is there.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for a name no entry of a body has, or a value
    /// longer than [`LONGEST_VALUE`].
    pub fn put(&mut self, name: &str, value: &[u8]) -> Result<(), Error> {
        if !usable(name) {
            return Err(Error::Unusable {
                what: format!(
                    "{name:?} as the name of a compartment's entry, which is 1 to {LONGEST_NAME} \
                     lowercase letters, digits, hyphens and underscores"
                ),
            });
        }
        if value.len() > LONGEST_VALUE {
            return Err(Error::Unusable {
                what: format!(
                    "the value of {name:?} is {} bytes long, and a compartment holds a value of \
                     {LONGEST_VALUE} at most",
                    value.len()
                ),
            });
        }
        self.entries
            .insert(name.to_owned(), atomos_secret::bytes(value));
        Ok(())
    }

    /// Take an entry out. Answers whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        self.entries.remove(name).is_some()
    }

    /// Its bytes, as they are sealed: in a box made as long as they are
    /// before the first is written, so that no buffer grows and leaves a
    /// copy behind where nothing wipes it.
    #[must_use]
    pub fn bytes(&self) -> Buffer {
        let length = self
            .entries
            .iter()
            .map(|(name, value)| 1 + name.len() + 4 + value.expose_secret().len())
            .sum();
        let mut bytes = Buffer::with_capacity(length);
        for (name, value) in &self.entries {
            // A name is `LONGEST_NAME` bytes at most, and a value
            // `LONGEST_VALUE`: `put` holds both to it, and each bound fits
            // the bytes its length is written in (asserted where it is set).
            bytes.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
            bytes.extend_from_slice(name.as_bytes());
            let value = value.expose_secret();
            bytes.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
            bytes.extend_from_slice(value);
        }
        bytes
    }

    /// The body `bytes` are: what [`Body::bytes`] wrote, and nothing else.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] for bytes no body is, saying what about them.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let damaged = |what: String| Error::Damaged {
            what: format!("a compartment's body {what}"),
        };
        let mut body = Self::default();
        let mut rest = bytes;
        while let Some((&length, after)) = rest.split_first() {
            let (name, after) = after
                .split_at_checked(usize::from(length))
                .ok_or_else(|| damaged("ends inside a name".to_owned()))?;
            let name = std::str::from_utf8(name)
                .ok()
                .filter(|name| usable(name))
                .ok_or_else(|| damaged("holds a name no entry of a compartment has".to_owned()))?;
            if body
                .entries
                .keys()
                .next_back()
                .is_some_and(|last| last.as_str() >= name)
            {
                return Err(damaged(format!(
                    "holds {name:?} out of the order of its names, or twice"
                )));
            }
            let (length, after) = after
                .split_first_chunk::<4>()
                .ok_or_else(|| damaged(format!("ends inside the length of {name:?}")))?;
            let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
            if length > LONGEST_VALUE {
                return Err(damaged(format!(
                    "holds a value of {name:?} {length} bytes long, longer than {LONGEST_VALUE}"
                )));
            }
            let (value, after) = after
                .split_at_checked(length)
                .ok_or_else(|| damaged(format!("ends inside the value of {name:?}")))?;
            body.entries
                .insert(name.to_owned(), atomos_secret::bytes(value));
            rest = after;
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::{Body, BodyName, Compartment, Error, Kept, LONGEST_NAME, LONGEST_VALUE, Signing};

    /// The name of the body `sealed` of `machines/gw`.
    const KNOWN_BODY_NAME: &str =
        "sha256:65ead5da653f8990c0631551135918273963c1dd91729dbef963cd98d6597174";

    fn body(entries: &[(&str, &[u8])]) -> Body {
        let mut body = Body::default();
        for (name, value) in entries {
            body.put(name, value).expect("put");
        }
        body
    }

    #[test]
    fn a_compartment_is_named_as_its_line_says_and_read_back_from_it() {
        // Partition: a machine's, a key's the project signs with, and names
        // that are none.
        let machine = Compartment::machine("gw01").expect("a machine's");
        assert_eq!(machine.name(), "machines/gw01");
        assert_eq!(machine.to_string(), "machines/gw01");
        assert_eq!(machine.kept(), Kept::Machine("gw01"));
        assert_eq!(Compartment::named("machines/gw01").expect("named"), machine);
        let root = Compartment::signing(Signing::CaRoot);
        assert_eq!(root.name(), "signing/ca_root");
        assert_eq!(root.kept(), Kept::Signing(Signing::CaRoot));
        assert_eq!(Compartment::named("signing/ca_root").expect("named"), root);
        // Every key a compartment keeps, by a name of its own that reads
        // back as it: the CA root and each Secure Boot set's PK and KEK.
        let names: Vec<String> = Signing::ALL
            .into_iter()
            .map(|key| Compartment::signing(key).name())
            .collect();
        assert_eq!(
            names,
            [
                "signing/ca_root",
                "signing/secure_boot_rsa_4096_pk",
                "signing/secure_boot_rsa_4096_kek",
                "signing/secure_boot_rsa_3072_pk",
                "signing/secure_boot_rsa_3072_kek",
                "signing/secure_boot_rsa_2048_pk",
                "signing/secure_boot_rsa_2048_kek",
            ]
        );
        for key in Signing::ALL {
            let compartment = Compartment::signing(key);
            assert_eq!(
                Compartment::named(&compartment.name()).expect("named"),
                compartment
            );
            assert_eq!(compartment.kept(), Kept::Signing(key));
        }
        for refused in [
            "",
            "signing",
            "signing/",
            "signing/db",
            "signing/secure_boot_rsa_1024_pk",
            "signing/secure_boot_rsa_4096",
            "signing/ca_root/key",
            "machines/",
            "machines/GW",
            "machines/a b",
            "machine/gw01",
            "entries",
        ] {
            assert!(
                matches!(Compartment::named(refused), Err(Error::Damaged { what })
                    if what.contains("no compartment's name")),
                "{refused:?}"
            );
        }
        assert!(matches!(
            Compartment::machine("a b"),
            Err(Error::Name { .. })
        ));
        // Bound to its own name: no two compartments seal alike.
        let other = Compartment::machine("gw02").expect("a machine's");
        assert_ne!(other.sealed_as(), machine.sealed_as());
        assert_eq!(
            machine.sealed_as(),
            b"atomos project vault compartment machines/gw01"
        );
        assert_eq!(
            root.sealed_as(),
            b"atomos project vault compartment signing/ca_root"
        );
        assert_ne!(root.sealed_as(), machine.sealed_as());
    }

    #[test]
    fn a_body_is_written_as_its_layout_says_byte_for_byte() {
        // Known answer: two entries, in the order of their names -- each
        // the name's length in one byte, the name, the value's length in
        // four bytes, big-endian, and the value.
        let written = body(&[("vault", b"V1"), ("passphrase", b"\x00\xff")]).bytes();
        let mut expected = vec![10];
        expected.extend_from_slice(b"passphrase");
        expected.extend_from_slice(&[0, 0, 0, 2, 0x00, 0xff]);
        expected.push(5);
        expected.extend_from_slice(b"vault");
        expected.extend_from_slice(&[0, 0, 0, 2]);
        expected.extend_from_slice(b"V1");
        assert_eq!(written.expose_secret(), &expected);
        // And a body's name, its digest, for one sealed body.
        assert_eq!(
            BodyName::of(&Compartment::machine("gw").expect("a machine's"), b"sealed").as_str(),
            KNOWN_BODY_NAME
        );
    }

    #[test]
    fn a_body_reads_back_as_it_was_written_whatever_order_it_was_put_in() {
        let written = body(&[("vault", b"the vault"), ("passphrase", b"\x00\xff")]).bytes();
        let read = Body::read(written.expose_secret()).expect("a body");
        assert_eq!(read.names().collect::<Vec<_>>(), ["passphrase", "vault"]);
        assert_eq!(
            read.get("passphrase").expect("held").expose_secret(),
            b"\x00\xff"
        );
        assert!(read.holds("vault") && !read.holds("missing"));
        assert!(matches!(read.get("missing"), Err(Error::Missing { name }) if name == "missing"));
        // The same content, the same bytes: one content, one body.
        let again = body(&[("passphrase", b"\x00\xff"), ("vault", b"the vault")]).bytes();
        assert_eq!(written.expose_secret(), again.expose_secret());
        // Said without a value.
        let said = format!("{read:?}");
        assert!(
            said.contains("passphrase") && !said.contains("the vault"),
            "{said}"
        );
    }

    #[test]
    fn an_entry_taken_out_is_gone_and_the_body_of_none_is_empty() {
        let mut held = body(&[("key", b"k")]);
        assert!(!held.is_empty());
        assert!(held.remove("key"));
        assert!(!held.remove("key"));
        assert!(held.is_empty());
        assert_eq!(held.bytes().expose_secret(), b"");
        assert!(Body::read(&[]).expect("the body of none").is_empty());
    }

    #[test]
    fn a_name_no_vault_holds_and_a_value_past_the_longest_are_refused_as_they_are_put() {
        // Boundary: the longest value is held, one byte more is not -- as
        // it is put, and as it is read.
        let mut held = Body::default();
        assert!(
            matches!(held.put("Key", b"k"), Err(Error::Unusable { what })
            if what.contains("name of a compartment's entry"))
        );
        let named = "n".repeat(LONGEST_NAME);
        held.put(&named, b"k").expect("the longest name");
        assert!(held.put(&format!("{named}n"), b"k").is_err());
        assert!(held.put("", b"k").is_err());
        assert!(held.remove(&named));
        let longest = vec![7; LONGEST_VALUE];
        held.put("longest", &longest).expect("the longest");
        let past = vec![7; LONGEST_VALUE + 1];
        assert!(
            matches!(held.put("past", &past), Err(Error::Unusable { what })
            if what.contains("1048576 at most"))
        );
        assert_eq!(held.names().collect::<Vec<_>>(), ["longest"]);
        let mut read = vec![4];
        read.extend_from_slice(b"past");
        read.extend_from_slice(
            &u32::try_from(LONGEST_VALUE + 1)
                .expect("four bytes")
                .to_be_bytes(),
        );
        read.extend_from_slice(&past);
        assert!(matches!(Body::read(&read), Err(Error::Damaged { what })
            if what.contains("longer than 1048576")));
    }

    #[test]
    fn bytes_no_body_is_are_refused_saying_what_about_them() {
        // Boundary: cut at every place, and each kind of wrong.
        let whole = body(&[("first", b"one"), ("second", b"two")]).bytes();
        let whole = whole.expose_secret();
        // The first entry whole is a body of its own: one byte, five, four
        // and three.
        let first_whole = 1 + "first".len() + 4 + "one".len();
        for cut in (1..whole.len()).filter(|cut| *cut != first_whole) {
            let refused = Body::read(&whole[..cut]);
            assert!(
                matches!(&refused, Err(Error::Damaged { what }) if what.contains("ends inside")),
                "{cut}: {refused:?}"
            );
        }
        let read = Body::read(&whole[..first_whole]).expect("the first entry");
        assert_eq!(read.names().collect::<Vec<_>>(), ["first"]);
        let mut first = body(&[("first", b"one")]).bytes().expose_secret().to_vec();
        let second = body(&[("second", b"two")]).bytes().expose_secret().to_vec();
        let mut backwards = second.clone();
        backwards.extend_from_slice(&first);
        first.extend_from_slice(&first.clone());
        for (bytes, said) in [
            (first, "out of the order"),
            (backwards, "out of the order"),
            (vec![2, 0xff, 0xfe], "no entry of a compartment has"),
            (vec![1, b'A'], "no entry of a compartment has"),
            (vec![0], "no entry of a compartment has"),
        ] {
            let refused = Body::read(&bytes);
            assert!(
                matches!(&refused, Err(Error::Damaged { what }) if what.contains(said)),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_body_s_name_is_its_digest_and_changes_with_its_bytes_and_compartment() {
        let machine = Compartment::machine("gw").expect("a machine's");
        let named = BodyName::of(&machine, b"sealed");
        assert!(named.as_str().starts_with("sha256:"));
        assert_eq!(named.as_str().len(), "sha256:".len() + 64);
        assert_eq!(named, BodyName::of(&machine, b"sealed"));
        assert_ne!(named, BodyName::of(&machine, b"sealed!"));
        let other = Compartment::machine("fw").expect("a machine's");
        assert_ne!(named, BodyName::of(&other, b"sealed"));
    }

    mod properties {
        use proptest::prelude::*;

        use super::super::Body;

        fn name() -> impl Strategy<Value = String> {
            "[a-z0-9_-]{1,128}"
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            #[test]
            fn every_body_reads_back_as_the_same_bytes(
                entries in proptest::collection::btree_map(
                    name(),
                    proptest::collection::vec(any::<u8>(), 0..64),
                    0..8,
                ),
            ) {
                let mut body = Body::default();
                for (name, value) in &entries {
                    body.put(name, value).expect("put");
                }
                let bytes = body.bytes();
                let read = Body::read(bytes.expose_secret()).expect("a body");
                prop_assert_eq!(read.names().collect::<Vec<_>>(),
                    entries.keys().map(String::as_str).collect::<Vec<_>>());
                for (name, value) in &entries {
                    prop_assert_eq!(read.get(name).expect("held").expose_secret(), value);
                }
                let again = read.bytes();
                prop_assert_eq!(again.expose_secret(), bytes.expose_secret());
            }

            #[test]
            fn any_bytes_are_a_body_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
                // Never a panic; and what reads is what it writes again.
                if let Ok(read) = Body::read(&bytes) {
                    let again = read.bytes();
                    prop_assert_eq!(again.expose_secret(), &bytes);
                }
            }
        }
    }
}
