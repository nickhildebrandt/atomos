// SPDX-License-Identifier: Apache-2.0

//! The copy of objects into another numbering, at its edges: a reference
//! to nothing, and a destination with no number left.

use std::sync::Arc;

use atomos_pdf_write::copy::{Becomes, Copier};
use atomos_pdf_write::object::{Dictionary, Indirect, Object, Reference};
use atomos_pdf_write::overlay::Exhausted;

/// A source of one object, 1, which refers to 2, which it does not hold.
fn source(reference: Reference) -> Option<Arc<Indirect>> {
    (reference == Reference::new(1)).then(|| {
        Arc::new(Indirect::from(
            Dictionary::new()
                .with("Next", Reference::new(2))
                .with("Items", vec![Object::Reference(Reference::new(2))]),
        ))
    })
}

/// Verifies: REQ-PDF-236. Technique: example. Oracle: section 7.3.10, a
/// reference to no object is the null object: a dictionary's entry goes,
/// an array's item is null.
#[test]
fn a_reference_to_nothing_is_copied_as_null() {
    let mut numbers = 10_u32..;
    let mut allocate = || Ok(Reference::new(numbers.next().unwrap_or(u32::MAX)));
    let mut copier = Copier::new(&source, &mut allocate);
    assert_eq!(
        copier.reference(Reference::new(1)),
        Ok(Becomes::Object(Reference::new(10)))
    );
    assert!(format!("{copier:?}").starts_with("Copier"));
    assert_eq!(
        copier.finish(),
        Ok(vec![(
            Reference::new(10),
            Indirect::from(Dictionary::new().with("Items", vec![Object::Null]))
        )])
    );
}

/// Verifies: REQ-PDF-227. Technique: fault injection. Oracle: a
/// destination that hands out no number refuses the copy, whether asked
/// for a reference or for an object renumbered.
#[test]
fn a_destination_with_no_number_left_refuses_the_copy() {
    let mut allocate = || Err(Exhausted);
    let mut copier = Copier::new(&source, &mut allocate);
    let held = Indirect::from(Dictionary::new().with("First", Reference::new(1)));
    assert_eq!(
        (copier.reference(Reference::new(1)), copier.renumbered(held)),
        (Err(Exhausted), Err(Exhausted))
    );
}
