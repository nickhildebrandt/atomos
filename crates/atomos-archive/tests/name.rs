// SPDX-License-Identifier: Apache-2.0

//! What holds of every name read, whatever bytes an archive holds: a name
//! taken is safe -- no empty, `.` or `..` component, no zero byte, no
//! slash within one -- and reads back as itself; each form takes and
//! refuses what its specification, written apart here, says; and what the
//! canonical form takes the normalised form takes as the same name
//! (decision 0135 §7 as amended 2026-12-27).

use atomos_archive::name::{Bounds, Form, Name, Refusal};
use proptest::prelude::*;

/// A component an attacker would write: the ones that climb or vanish,
/// look-alikes of `.` and `/` that are none, a zero byte, and any bytes.
fn component() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(b"..".to_vec()),
        Just(b".".to_vec()),
        Just(Vec::new()),
        Just(b"a\0b".to_vec()),
        Just(b"word".to_vec()),
        Just("\u{2025}".as_bytes().to_vec()),
        Just("\u{ff0e}\u{ff0e}".as_bytes().to_vec()),
        Just("a\u{ff0f}b".as_bytes().to_vec()),
        proptest::collection::vec(any::<u8>(), 0..6),
    ]
}

/// A hostile name: components joined by `/`, perhaps absolute, perhaps a
/// directory's with its trailing `/`.
fn hostile() -> impl Strategy<Value = Vec<u8>> {
    (
        any::<bool>(),
        proptest::collection::vec(component(), 0..6),
        any::<bool>(),
    )
        .prop_map(|(absolute, components, directory)| {
            let mut name = if absolute { b"/".to_vec() } else { Vec::new() };
            name.extend(components.join(&b'/'));
            if directory {
                name.push(b'/');
            }
            name
        })
}

/// Bounds near the names drawn, where they bite.
fn bounds() -> impl Strategy<Value = Bounds> {
    (0..24_usize, 0..5_usize).prop_map(|(bytes, depth)| Bounds { bytes, depth })
}

/// What the specification says of `raw` read in `form` within `bounds`:
/// the components it is, or why not -- written from the specification,
/// apart from the reader.
fn specified(raw: &[u8], form: Form, bounds: Bounds) -> Result<Vec<Vec<u8>>, Refusal> {
    if raw.contains(&0) {
        return Err(Refusal::Nul);
    }
    if raw.len() > bounds.bytes {
        return Err(Refusal::TooLong);
    }
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let parts: Vec<&[u8]> = match form {
        Form::Normalised => raw.split(|byte| *byte == b'/').collect(),
        Form::Canonical => {
            if raw.first() == Some(&b'/') {
                return Err(Refusal::Absolute);
            }
            let raw = if raw.last() == Some(&b'/') {
                &raw[..raw.len() - 1]
            } else {
                raw
            };
            if raw.is_empty() {
                return Err(Refusal::Empty);
            }
            raw.split(|byte| *byte == b'/').collect()
        }
    };
    for part in parts {
        let vanishes = part.is_empty() || part == b".";
        if vanishes && form == Form::Normalised {
            continue;
        }
        if vanishes {
            return Err(Refusal::NonCanonical);
        }
        if part == b".." {
            return Err(Refusal::Parent);
        }
        if kept.len() == bounds.depth {
            return Err(Refusal::TooDeep);
        }
        kept.push(part.to_vec());
    }
    if kept.is_empty() {
        return Err(Refusal::Empty);
    }
    Ok(kept)
}

/// The two forms, each the one a test reads in.
fn form() -> impl Strategy<Value = Form> {
    prop_oneof![Just(Form::Normalised), Just(Form::Canonical)]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M12.117, REQ-SIGN-201. Technique: property. Oracle: invariant.
    ///
    /// A name taken holds no component that climbs or vanishes and no zero
    /// byte, and reads back as itself and as its folder's child (decision
    /// 0135 §7 as amended 2026-12-27), over any bytes and hostile names.
    #[test]
    fn a_name_read_is_safe_and_reads_back_the_same(
        raw in prop_oneof![proptest::collection::vec(any::<u8>(), 0..40), hostile()],
        form in form(),
    ) {
        if let Ok(name) = Name::read(&raw, form, Bounds::default()) {
            for component in name.components() {
                prop_assert!(!component.is_empty());
                prop_assert!(component != b"." && component != b"..");
                prop_assert!(!component.contains(&0) && !component.contains(&b'/'));
            }
            for again in [Form::Normalised, Form::Canonical] {
                prop_assert_eq!(
                    Name::read(name.as_bytes(), again, Bounds::default()),
                    Ok(name.clone())
                );
            }
            prop_assert_eq!(name.parent().child(name.last()), Ok(name.clone()));
            prop_assert_eq!(name.within(Bounds::default()), Ok(()));
        }
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: property, differential. Oracle: specification.
    ///
    /// Each form takes and refuses what its specification says, the first
    /// rule broken from the left naming the refusal (decision 0135 §7 as
    /// amended 2026-12-27), over hostile names and tight bounds, against
    /// the specification written apart ([`specified`]).
    #[test]
    fn a_name_is_read_as_its_specification_says(
        raw in hostile(),
        form in form(),
        bounds in bounds(),
    ) {
        let read = Name::read(&raw, form, bounds)
            .map(|name| name.components().map(<[u8]>::to_vec).collect::<Vec<_>>());
        prop_assert_eq!(read, specified(&raw, form, bounds));
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: property, metamorphic. Oracle: relation.
    ///
    /// What the canonical form takes, the normalised form takes as the same
    /// name, so that a release verified canonical is the tree an extractor
    /// lays; over hostile names.
    #[test]
    fn what_the_canonical_form_takes_the_normalised_takes_alike(raw in hostile()) {
        if let Ok(name) = Name::read(&raw, Form::Canonical, Bounds::default()) {
            prop_assert_eq!(Name::read(&raw, Form::Normalised, Bounds::default()), Ok(name));
        }
    }
}
