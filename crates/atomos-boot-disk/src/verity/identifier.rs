// SPDX-License-Identifier: Apache-2.0

//! The verified root's identifier: the device-mapper's `uuid` of the
//! mapping `atomos-init` makes (`atomos_init::verity::create`), which names the
//! subsystem that made it first, as LVM's `LVM-` and cryptsetup's `CRYPT-`
//! do, and then the root hash the table was loaded with
//! ([`super::Root::identifier`]). The kernel keeps it for the mapping's life
//! -- a `uuid` once set is never changed (`DM_DEV_RENAME` refuses it,
//! `EINVAL`) -- and shows it to every process that sees `/sys`, at
//! `/sys/block/<device>/dm/uuid`; so what the running system was verified
//! against is read there ([`read`]), with no right beyond reading `/sys`,
//! where the table itself is shown only to `CAP_SYS_ADMIN`
//! (`DM_TABLE_STATUS`) and the command line only where `/proc` is shown
//! whole (measurement 0227, decision 0078 as amended 2026-12-23).

/// What the verified root's identifier begins with, before the root hash.
pub const PREFIX: &str = "ATOMOS-VERITY-";

/// Why what the kernel shows as a mapping's identifier gives no root hash.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not one line, ended: none ended, or more than one.
    #[error("the kernel shows a mapping's identifier as one line, and this is not one")]
    NotOneLine,
    /// None: a mapping made without one, which `atomos-init` never makes.
    #[error("the mapping has no identifier, and atomos-init makes the verified root with one")]
    Unnamed,
    /// Another subsystem's, or none of atomos's.
    #[error(
        "{0:?} is not the identifier atomos-init makes the verified root with, {PREFIX} and the \
         root hash"
    )]
    Foreign(String),
    /// [`PREFIX`], and then no root hash.
    #[error("{0:?} is {PREFIX} followed by other than 64 lower-case hexadecimal digits")]
    Digest(String),
}

/// The root hash the verified root's table was loaded with, as the kernel
/// shows the identifier the device was made with, `shown` -- one line, as
/// `/sys/block/<device>/dm/uuid` holds it.
///
/// # Errors
///
/// [`Error`] for anything else: never a root hash read from part of one.
pub fn read(shown: &str) -> Result<[u8; 32], Error> {
    let identifier = shown
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))
        .ok_or(Error::NotOneLine)?;
    if identifier.is_empty() {
        return Err(Error::Unnamed);
    }
    let digits = identifier
        .strip_prefix(PREFIX)
        .ok_or_else(|| Error::Foreign(identifier.to_owned()))?;
    let mut root_hash = [0u8; 32];
    // Lower case alone, as `atomos-init` writes it: the hexadecimal reader
    // takes either.
    if digits.bytes().any(|byte| byte.is_ascii_uppercase())
        || hex::decode_to_slice(digits, &mut root_hash).is_err()
    {
        return Err(Error::Digest(identifier.to_owned()));
    }
    Ok(root_hash)
}

#[cfg(test)]
mod tests {
    use super::{Error, PREFIX, read};

    /// The root hash of the build's words in `super::super`'s tests.
    const ROOT_HASH: &str = "3f0c7a0b5e6d4c3b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3";

    /// Requirement: decision 0078 as amended 2026-12-23 -- the root hash the
    /// running system was verified against is read from the identifier the
    /// kernel shows of the verified root, which `atomos-init` makes it with.
    /// Technique: example-based, one of each partition, the reason said.
    /// Oracle: the kernel's `dm_attr_uuid_show` (the identifier and a line's
    /// end, measurement 0227) and [`PREFIX`].
    #[test]
    fn the_identifier_the_kernel_shows_gives_the_root_hash_or_is_refused_with_its_reason() {
        let shown = format!("{PREFIX}{ROOT_HASH}\n");
        let mut digest = [0u8; 32];
        hex::decode_to_slice(ROOT_HASH, &mut digest).expect("hexadecimal");
        assert_eq!(read(&shown), Ok(digest));
        let said = |shown: &str| atomos_error::said(&read(shown).expect_err("refused"));
        assert_eq!(
            said(&shown[..shown.len() - 1]),
            "the kernel shows a mapping's identifier as one line, and this is not one"
        );
        assert_eq!(read(&format!("{shown}\n")), Err(Error::NotOneLine));
        assert_eq!(read(""), Err(Error::NotOneLine));
        assert_eq!(
            said("\n"),
            "the mapping has no identifier, and atomos-init makes the verified root with one"
        );
        assert_eq!(
            said("CRYPT-VERITY-0f1e-root\n"),
            "\"CRYPT-VERITY-0f1e-root\" is not the identifier atomos-init makes the verified \
             root with, ATOMOS-VERITY- and the root hash"
        );
        let upper = format!("{PREFIX}{}", ROOT_HASH.to_ascii_uppercase());
        assert_eq!(read(&format!("{upper}\n")), Err(Error::Digest(upper)));
        assert_eq!(
            said("ATOMOS-VERITY-abc\n"),
            "\"ATOMOS-VERITY-abc\" is ATOMOS-VERITY- followed by other than 64 lower-case \
             hexadecimal digits"
        );
    }

    /// The root hash `digits` names where they are 64 lower-case
    /// hexadecimal digits: the oracle's own reading, by the digits' values.
    fn named(digits: &str) -> Option<[u8; 32]> {
        let value = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        };
        let pairs: Vec<u8> = digits
            .as_bytes()
            .chunks(2)
            .map(|pair| Some(value(pair[0])? * 16 + value(*pair.get(1)?)?))
            .collect::<Option<_>>()?;
        pairs.try_into().ok()
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: decision 0078 as amended 2026-12-23. Technique:
        /// partitions of what the kernel may show as a mapping's
        /// identifier -- atomos's prefix, the prefix and more, another's or
        /// none; 64 digits, fewer, more, in capitals or not hexadecimal;
        /// ended by one line's end, by none or by two -- combined at
        /// random. Oracle: [`PREFIX`] and the digits' values ([`named`]): a
        /// root hash exactly where the line is the prefix and 64 lower-case
        /// hexadecimal digits, and then the very digits; anything else
        /// refused with the reason of its partition.
        #[test]
        fn an_identifier_gives_a_root_hash_exactly_where_it_is_the_prefix_and_a_digest(
            beginning in proptest::prop_oneof![
                4 => proptest::strategy::Just(PREFIX.to_owned()),
                1 => proptest::strategy::Just(format!("{PREFIX}X")),
                1 => proptest::strategy::Just("CRYPT-VERITY-".to_owned()),
                1 => proptest::strategy::Just(String::new()),
                1 => "[B-Z][A-Z-]{0,15}",
            ],
            digits in proptest::prop_oneof![
                4 => "[0-9a-f]{64}",
                1 => "[0-9a-f]{0,63}",
                1 => "[0-9a-f]{65,70}",
                1 => "[0-9A-F]{64}",
                1 => "[0-9a-fg-z]{64}",
            ],
            end in proptest::prop_oneof![
                4 => proptest::strategy::Just("\n"),
                1 => proptest::strategy::Just(""),
                1 => proptest::strategy::Just("\n\n"),
            ],
        ) {
            let line = format!("{beginning}{digits}");
            let shown = format!("{line}{end}");
            let expected = if end != "\n" {
                Err(Error::NotOneLine)
            } else if line.is_empty() {
                Err(Error::Unnamed)
            } else if !line.starts_with(PREFIX) {
                Err(Error::Foreign(line.clone()))
            } else if beginning == PREFIX {
                named(&digits).ok_or_else(|| Error::Digest(line.clone()))
            } else {
                // The prefix and a character that is no digit.
                Err(Error::Digest(line.clone()))
            };
            proptest::prop_assert_eq!(read(&shown), expected, "{:?}", shown);
        }

        /// Requirement: §7 (every parser total). Technique: random text.
        /// Oracle: no panic -- anything the kernel shows gives a root hash
        /// or a refusal.
        #[test]
        fn any_identifier_is_read_without_a_panic(shown in "\\PC*\n?") {
            let _ = read(&shown);
        }
    }
}
