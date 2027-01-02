// SPDX-License-Identifier: Apache-2.0

//! What a document permits to be changed: the one table judged whole
//! against ISO 32000-2 Table 257, Table 236 and section 12.8.2.4; the
//! restrictions read from files the tests write; every save asking it
//! before a byte is written; and the reasons' sentences.

mod common;

use std::fs;
use std::sync::Arc;

use atomos_cryptography::pdf::{Authority, Revision};
use atomos_pdf_syntax::encryption::{Handler, Permissions};
use atomos_pdf_write::clean::{Uncopied, clean_copy};
use atomos_pdf_write::draft::{Draft, Edit, ForeignStep, Refused};
use atomos_pdf_write::object::{self, Dictionary, Indirect, Object, Reference, Stream};
use atomos_pdf_write::pages::{self, Loses, Source, Unperformed};
use atomos_pdf_write::permissions::{
    Access, Fields, Forbidden, Kind, LONGEST_NAME, Level, Lock, MOST_FIELDS, Restrictions, Setter,
    permits,
};
use atomos_testkit::decision_table::{Condition, judge_by};

use common::files::{REOPEN, Section, file, file_trailed, open};

/// The kinds of change the table is asked of, each as its row names it.
fn kinds() -> [(Kind, &'static str); 16] {
    [
        (Kind::Annotation, "annotation"),
        (Kind::Stamp, "stamp"),
        (Kind::FormValue(Arc::from("Form.Name")), "form value"),
        (
            Kind::Signature(Some(Arc::from("Form.Approval"))),
            "signature in a field",
        ),
        (Kind::Signature(None), "signature in a new field"),
        (Kind::PageTemplate, "page template"),
        (Kind::Arrangement, "arrangement"),
        (Kind::Metadata, "metadata"),
        (Kind::Protection, "protection"),
        (Kind::CleanCopy, "clean copy"),
        (Kind::Validation, "validation data"),
        (Kind::Print { faithful: false }, "print"),
        (Kind::Print { faithful: true }, "faithful print"),
        (Kind::Copy, "copy"),
        (Kind::Extraction, "extraction"),
        (Kind::Other, "other"),
    ]
}

/// The names of the kinds, in the order of [`kinds`]: a condition's
/// levels.
const KIND_NAMES: [&str; 16] = [
    "annotation",
    "stamp",
    "form value",
    "signature in a field",
    "signature in a new field",
    "page template",
    "arrangement",
    "metadata",
    "protection",
    "clean copy",
    "validation data",
    "print",
    "faithful print",
    "copy",
    "extraction",
    "other",
];

/// The levels a signature may set, none first, as `/P` writes them.
const LEVELS: [Option<Level>; 4] = [
    None,
    Some(Level::Nothing),
    Some(Level::Forms),
    Some(Level::Annotations),
];

/// The table's conditions.
const CONDITIONS: [Condition<'static>; 5] = [
    Condition {
        name: "certification",
        levels: &["none", "1", "2", "3"],
    },
    Condition {
        name: "lock",
        levels: &["none", "without a level", "1", "2", "3"],
    },
    Condition {
        name: "the lock holds the field",
        levels: &["no", "yes"],
    },
    Condition {
        name: "another signature",
        levels: &["no", "yes"],
    },
    Condition {
        name: "kind",
        levels: &KIND_NAMES,
    },
];

/// What the table answers a rule: permitted, or refused for a reason --
/// a level, by `/P`'s number and what set it; a lock; a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Permitted,
    Level(u8, &'static str),
    Locked,
    Signed,
    Access,
}

/// The restrictions of `rule`: a certification of its level; an approval
/// signature's lock, of its level, holding the fields under `Form` or
/// only `Elsewhere`; and another signature, with no lock.
fn restrictions(rule: &[usize]) -> Restrictions {
    let locks = match rule[1] {
        0 => Vec::new(),
        lock => vec![Lock {
            signature: Arc::from("Approval"),
            fields: Fields::Include(vec![Arc::from(if rule[2] == 1 {
                "Form"
            } else {
                "Elsewhere"
            })]),
            level: LEVELS[lock - 1],
        }],
    };
    Restrictions {
        signed: rule[3] == 1,
        certification: LEVELS[rule[0]],
        locks,
        access: None,
        overdeep: false,
    }
}

/// The code's answer to `rule`.
fn verdict(rule: &[usize]) -> Outcome {
    outcome(permits(&restrictions(rule), &kinds()[rule[4]].0))
}

/// The outcome the table's answer `answer` is.
fn outcome(answer: Result<(), Forbidden>) -> Outcome {
    match answer {
        Ok(()) => Outcome::Permitted,
        Err(Forbidden::Level { level, setter, .. }) => Outcome::Level(
            match level {
                Level::Nothing => 1,
                Level::Forms => 2,
                Level::Annotations => 3,
            },
            match setter {
                Setter::Overdeep => "overdeep",
                Setter::Certification => "certification",
                Setter::Lock(_) => "lock",
            },
        ),
        Err(Forbidden::Locked { .. }) => Outcome::Locked,
        Err(Forbidden::Signed { .. }) => Outcome::Signed,
        Err(Forbidden::Access { .. }) => Outcome::Access,
    }
}

/// The outcomes ISO 32000-2 allows for `rule`: Table 257's levels, each
/// permitting its changes and a DSS or a document timestamp; a lock's
/// level (Table 236) only narrowing the one in force; a lock holding its
/// fields' values (section 12.8.2.4); and decision 0254 section 6, no
/// signed document written whole. Where two refusals apply, either is
/// the answer.
fn specification(rule: &[usize]) -> Vec<Outcome> {
    let kind = kinds()[rule[4]].1;
    // A DSS or a timestamp is no change at any level; printing, copying
    // and taking pages into another document change nothing of it.
    if matches!(
        kind,
        "validation data" | "print" | "faithful print" | "copy" | "extraction"
    ) {
        return vec![Outcome::Permitted];
    }
    let certification = [0_u8, 1, 2, 3][rule[0]];
    let locked = rule[1] != 0;
    let lock = [0_u8, 0, 1, 2, 3][rule[1]];
    let signed = certification != 0 || locked || rule[3] == 1;
    let mut refusals = Vec::new();
    if signed && (kind == "protection" || kind == "clean copy") {
        refusals.push(Outcome::Signed);
    }
    // Table 257: what each level permits.
    let permitted = |level: u8| -> &'static [&'static str] {
        match level {
            2 => &[
                "form value",
                "signature in a field",
                "signature in a new field",
                "page template",
            ],
            3 => &[
                "form value",
                "signature in a field",
                "signature in a new field",
                "page template",
                "annotation",
                "stamp",
            ],
            _ => &[],
        }
    };
    let set = [(certification, "certification"), (lock, "lock")];
    let strictest = set
        .iter()
        .filter(|(level, _)| *level != 0)
        .map(|(level, _)| *level)
        .min();
    if let Some(strictest) = strictest
        && !permitted(strictest).contains(&kind)
    {
        for (level, setter) in set {
            if level == strictest {
                refusals.push(Outcome::Level(level, setter));
            }
        }
    }
    let sets_a_field = kind == "form value" || kind == "signature in a field";
    if locked && rule[2] == 1 && sets_a_field {
        refusals.push(Outcome::Locked);
    }
    if refusals.is_empty() {
        vec![Outcome::Permitted]
    } else {
        refusals
    }
}

/// Verifies: REQ-PDF-252, REQ-PDF-253, REQ-PDF-254. Technique:
/// decision-table, exhaustive, a pair for every condition. Oracle:
/// specification, ISO 32000-2 Table 257, Table 236 and section 12.8.2.4,
/// and decision 0254 section 6, written in the test from the clauses.
#[test]
fn every_change_is_permitted_exactly_as_the_signatures_levels_and_locks_say() {
    let judged = judge_by(&CONDITIONS, verdict, specification, |answered, allowed| {
        allowed.contains(answered)
    })
    .expect("the table answers every rule as the clauses allow");
    let pairs = judged
        .pairs()
        .expect("every condition turns a pair of rules");
    assert_eq!((judged.rules(), pairs.len()), (1280, CONDITIONS.len()));
}

/// The bits of Table 22 the access table sets and clears, as `/P` numbers
/// them from 1.
const BITS: [u8; 7] = [3, 4, 5, 6, 9, 11, 12];

/// The bits Table 22 fixes -- 7, 8, 10 and 13 to 32 set, as a writer
/// sets them -- which the access table's rules of the handlers of even
/// index hold beside their own, and those of odd index hold clear: they
/// grant nothing either way.
const FIXED: u32 = 0xffff_f2c0;

/// The access table's conditions: the handler, who opened the document,
/// each bit, and the kind.
const ACCESS: [Condition<'static>; 10] = [
    Condition {
        name: "handler",
        levels: &[
            "standard, revision 2",
            "standard, revision 3",
            "standard, revision 4",
            "standard, revision 5",
            "standard, revision 6",
            "standard, revision 7",
            "public key",
        ],
    },
    Condition {
        name: "opened by",
        levels: &["the owner", "a user"],
    },
    Condition {
        name: "bit 3",
        levels: &["clear", "set"],
    },
    Condition {
        name: "bit 4",
        levels: &["clear", "set"],
    },
    Condition {
        name: "bit 5",
        levels: &["clear", "set"],
    },
    Condition {
        name: "bit 6",
        levels: &["clear", "set"],
    },
    Condition {
        name: "bit 9",
        levels: &["clear", "set"],
    },
    Condition {
        name: "bit 11",
        levels: &["clear", "set"],
    },
    Condition {
        name: "bit 12",
        levels: &["clear", "set"],
    },
    Condition {
        name: "kind",
        levels: &KIND_NAMES,
    },
];

/// The access of `rule` of the access table, on a document no signature
/// restricts.
fn access(rule: &[usize]) -> Restrictions {
    let handler = [
        Handler::Standard(Revision::R2),
        Handler::Standard(Revision::R3),
        Handler::Standard(Revision::R4),
        Handler::Standard(Revision::R5),
        Handler::Standard(Revision::R6),
        Handler::Standard(Revision::R7),
        Handler::PublicKey,
    ][rule[0]];
    let authority = [Authority::Owner, Authority::User][rule[1]];
    let reserved = if rule[0] % 2 == 0 { FIXED } else { 0 };
    let bits = BITS
        .iter()
        .zip(&rule[2..9])
        .filter(|(_, set)| **set == 1)
        .fold(reserved, |bits, (bit, _)| bits | 1 << (bit - 1));
    Restrictions {
        access: Some(Access {
            handler,
            permissions: Permissions { authority, bits },
        }),
        ..Restrictions::default()
    }
}

/// Sets of bits of Table 22, any one of which grants a change: all the
/// bits of the set.
type Sets = &'static [&'static [u8]];

/// What a user needs of Table 22 for each change: any one of the sets of
/// bits named, all of each set; no set, the owner alone. First for the
/// standard handler's revision 2, then for revision 3 and later and the
/// public-key handler (section 7.6.5 reads the same table). Written from
/// the table's words:
/// - bit 3, print; from revision 3 bit 12 as well for a print a faithful
///   copy can be made of -- at revision 2, every print is one;
/// - bit 4, changes bits 6, 9 and 11 do not name: metadata, validation
///   data, any other change; at revision 2 also what bit 11 names later,
///   assembling;
/// - bit 5, copy or extract text and graphics;
/// - bit 6, add or change annotations and fill in form fields; with bit 4,
///   make form fields, a signature's among them;
/// - bit 9, from revision 3, fill in form fields, a signature field's
///   among them, even where bit 6 is clear;
/// - bit 11, from revision 3, assemble: insert, rotate or delete pages,
///   make outline items -- a page template placed among them;
/// - a change of the protection, and a copy written without it, the owner
///   alone (section 7.6.1: the owner's password lifts the restrictions).
const NEEDS: [(&str, Sets, Sets); 16] = [
    ("annotation", &[&[6]], &[&[6]]),
    ("stamp", &[&[6]], &[&[6]]),
    ("form value", &[&[6]], &[&[6], &[9]]),
    ("signature in a field", &[&[6]], &[&[6], &[9]]),
    ("signature in a new field", &[&[4, 6]], &[&[4, 6]]),
    ("page template", &[&[4]], &[&[11]]),
    ("arrangement", &[&[4]], &[&[11]]),
    ("metadata", &[&[4]], &[&[4]]),
    ("protection", &[], &[]),
    ("clean copy", &[], &[]),
    ("validation data", &[&[4]], &[&[4]]),
    ("print", &[&[3]], &[&[3]]),
    ("faithful print", &[&[3]], &[&[3, 12]]),
    ("copy", &[&[5]], &[&[5]]),
    ("extraction", &[], &[]),
    ("other", &[&[4]], &[&[4]]),
];

/// What ISO 32000-2 section 7.6.1 and Table 22 grant `rule` of the access
/// table: the owner everything; a user what [`NEEDS`] names.
fn granted(rule: &[usize]) -> Vec<Outcome> {
    if rule[1] == 0 {
        return vec![Outcome::Permitted];
    }
    let set = |bit: &u8| {
        BITS.iter()
            .position(|each| each == bit)
            .is_some_and(|at| rule[2 + at] == 1)
    };
    let (kind, early, later) = NEEDS[rule[9]];
    assert_eq!(kind, KIND_NAMES[rule[9]], "NEEDS in the kinds' order");
    let sets = if rule[0] == 0 { early } else { later };
    if sets.iter().any(|bits| bits.iter().all(set)) {
        vec![Outcome::Permitted]
    } else {
        vec![Outcome::Access]
    }
}

/// Verifies: REQ-PDF-257. Technique: decision-table, exhaustive, a
/// pair for every condition. Oracle: specification, ISO 32000-2 section
/// 7.6.1 and Table 22, written in the test from the clauses.
#[test]
fn every_change_is_permitted_exactly_as_the_access_permissions_say() {
    let judged = judge_by(
        &ACCESS,
        |rule| outcome(permits(&access(rule), &kinds()[rule[9]].0)),
        granted,
        |answered, allowed| allowed.contains(answered),
    )
    .expect("the table answers every rule as Table 22 allows");
    let pairs = judged
        .pairs()
        .expect("every condition turns a pair of rules");
    assert_eq!((judged.rules(), pairs.len()), (28_672, ACCESS.len()));
}

/// Verifies: REQ-PDF-257, REQ-PDF-252. Technique: example, both
/// refusals at once. Oracle: either is the answer; a certified document
/// opened by its owner is refused by its level alone, and an encrypted
/// one no signature restricts by its access alone.
#[test]
fn a_level_and_the_access_each_refuse_alone() {
    let user = Access {
        handler: Handler::Standard(Revision::R6),
        permissions: Permissions {
            authority: Authority::User,
            bits: 0,
        },
    };
    let owner = Access {
        permissions: Permissions {
            authority: Authority::Owner,
            bits: 0,
        },
        ..user
    };
    let certified = |access| Restrictions {
        signed: true,
        certification: Some(Level::Forms),
        access: Some(access),
        ..Restrictions::default()
    };
    let plain = |access| Restrictions {
        access: Some(access),
        ..Restrictions::default()
    };
    assert_eq!(
        [
            outcome(permits(&certified(user), &Kind::Annotation)),
            outcome(permits(&certified(owner), &Kind::Annotation)),
            outcome(permits(&certified(owner), &Kind::PageTemplate)),
            outcome(permits(&plain(user), &Kind::PageTemplate)),
            outcome(permits(&plain(owner), &Kind::Protection)),
            outcome(permits(&plain(user), &Kind::Protection)),
        ],
        [
            Outcome::Level(2, "certification"),
            Outcome::Level(2, "certification"),
            Outcome::Permitted,
            Outcome::Access,
            Outcome::Permitted,
            Outcome::Access,
        ]
    );
}

/// Verifies: REQ-PDF-253. Technique: partition of the names a lock
/// holds. Oracle: section 12.7.4.2, a fully qualified name its ancestors'
/// names joined by periods: a lock of a field holds the fields below it,
/// and no field whose name only begins with the same letters; section
/// 12.7.4.1, a field inherits its value from the field above it, so a
/// lock that names a field holds the fields above it too.
#[test]
fn a_lock_holds_its_fields_and_those_below_them() {
    let include = Fields::Include(names_of(&["Form", "Date"]));
    let exclude = Fields::Exclude(names_of(&["Form"]));
    assert_eq!(
        (
            Fields::All.holds("anything"),
            include.holds("Form"),
            include.holds("Form.Name"),
            include.holds("Date"),
            include.holds("Formal"),
            include.holds("Name"),
            exclude.holds("Form.Name"),
            exclude.holds("Formal"),
            Fields::Include(names_of(&["Form.Name"])).holds("Form"),
            Fields::Include(names_of(&["Form.Name"])).holds("Formal"),
        ),
        (
            true, true, true, true, false, false, false, true, true, false
        )
    );
}

/// Verifies: REQ-PDF-252. Technique: boundary of `/P`'s values. Oracle:
/// Table 257, the levels 1 to 3 and no other.
#[test]
fn a_level_is_one_of_the_three_numbers_table_257_names() {
    assert_eq!(
        [0, 1, 2, 3, 4, -1].map(Level::of),
        [
            None,
            Some(Level::Nothing),
            Some(Level::Forms),
            Some(Level::Annotations),
            None,
            None
        ]
    );
}

/// Verifies: REQ-PDF-252. Technique: example. Oracle: Table 236, a lock's
/// level only narrowing the one in force: the stricter is named, and the
/// certification where the two are the same.
#[test]
fn the_level_in_force_is_the_strictest_and_names_what_set_it() {
    let lock = |level| Lock {
        signature: Arc::from("Approval"),
        fields: Fields::All,
        level: Some(level),
    };
    let certified = |certification, locks| Restrictions {
        signed: true,
        certification: Some(certification),
        locks,
        access: None,
        overdeep: false,
    };
    assert_eq!(
        (
            certified(Level::Annotations, vec![lock(Level::Forms)]).level(),
            certified(Level::Forms, vec![lock(Level::Forms)]).level(),
            certified(Level::Nothing, vec![lock(Level::Forms)]).level(),
            Restrictions::default().level(),
        ),
        (
            Some((Level::Forms, Setter::Lock(Arc::from("Approval")))),
            Some((Level::Forms, Setter::Certification)),
            Some((Level::Nothing, Setter::Certification)),
            None,
        )
    );
}

/// Verifies: REQ-PDF-252, REQ-PDF-253. Technique: partition of the pairs
/// joined. Oracle: the stricter of two certifications, signed where
/// either is, and each lock once.
#[test]
fn two_readings_join_into_the_stricter() {
    let lock = Lock {
        signature: Arc::from("Approval"),
        fields: Fields::All,
        level: None,
    };
    let of = |signed, certification: Option<Level>, locks: Vec<Lock>| Restrictions {
        signed,
        certification,
        locks,
        access: None,
        overdeep: false,
    };
    assert_eq!(
        (
            of(false, Some(Level::Annotations), vec![lock.clone()]).joined(of(
                true,
                Some(Level::Forms),
                vec![lock.clone()]
            )),
            of(false, Some(Level::Forms), Vec::new()).joined(of(false, None, Vec::new())),
            of(false, None, Vec::new()).joined(of(false, Some(Level::Nothing), Vec::new())),
            of(false, None, Vec::new()).joined(of(false, None, Vec::new())),
        ),
        (
            of(true, Some(Level::Forms), vec![lock]),
            of(false, Some(Level::Forms), Vec::new()),
            of(false, Some(Level::Nothing), Vec::new()),
            of(false, None, Vec::new()),
        )
    );
}

/// Verifies: REQ-PDF-252, REQ-PDF-253, REQ-PDF-254. Technique: example
/// of every sentence. Oracle: the reasons as a person reads them, each
/// naming the change and what forbids it.
#[test]
fn each_refusal_says_the_change_and_what_forbids_it() {
    let said: Vec<std::string::String> = kinds()
        .into_iter()
        .map(|(kind, _)| kind.to_string())
        .collect();
    let level = |level, setter| {
        Forbidden::Level {
            kind: Kind::Annotation,
            level,
            setter,
        }
        .to_string()
    };
    assert_eq!(
        said,
        [
            "adding, changing or removing an annotation",
            "placing a stamp",
            "changing the value of the form field \"Form.Name\"",
            "signing in the field \"Form.Approval\"",
            "signing in a new field",
            "instantiating a page template",
            "arranging the pages or the outline",
            "changing the document's metadata",
            "changing the document's protection",
            "saving a clean copy",
            "adding validation data",
            "printing it",
            "printing it faithfully",
            "copying its text and graphics",
            "taking its pages into another document",
            "changing it beyond what a named kind of change writes",
        ]
    );
    assert_eq!(
        [
            level(Level::Nothing, Setter::Certification),
            level(Level::Forms, Setter::Certification),
            level(Level::Annotations, Setter::Lock(Arc::from("Approval"))),
            Forbidden::Locked {
                kind: Kind::FormValue(Arc::from("Name")),
                signature: Arc::from("Approval"),
            }
            .to_string(),
            Forbidden::Signed {
                kind: Kind::CleanCopy,
            }
            .to_string(),
            Forbidden::Access { kind: Kind::Copy }.to_string(),
        ],
        [
            "adding, changing or removing an annotation is not permitted: the document's certification permits no change",
            "adding, changing or removing an annotation is not permitted: the document's certification permits only filling in its form, instantiating page templates and signing",
            "adding, changing or removing an annotation is not permitted: the signature in the field \"Approval\" permits only filling in its form, instantiating page templates, signing and annotations",
            "changing the value of the form field \"Name\" is not permitted: the signature in the field \"Approval\" locks it",
            "saving a clean copy is not permitted: the document is signed, and it would be written whole, which breaks every signature",
            "copying its text and graphics is not permitted: the document's owner does not grant it to one who opened it without the owner's password",
        ]
    );
}

/// A document of one page (3) whose catalogue (1) holds `catalogue` and a
/// form whose fields are `fields`, with `objects` numbered from 4.
fn form_file(catalogue: &str, fields: &str, objects: &[&str]) -> Vec<u8> {
    let head = [
        format!("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [{fields}] >> {catalogue} >>"),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_owned(),
    ];
    let all: Vec<&str> = head
        .iter()
        .map(std::string::String::as_str)
        .chain(objects.iter().copied())
        .collect();
    file(&all, Section::Table)
}

/// The restrictions of the file `bytes`.
fn read(bytes: &[u8]) -> Restrictions {
    Restrictions::of(&open(bytes))
}

/// A document certified by the signature dictionary (4) whose `DocMDP`
/// reference's transform parameters are `parameters`.
fn certified(parameters: &str) -> Vec<u8> {
    form_file(
        "/Perms << /DocMDP 4 0 R >>",
        "",
        &[&format!(
            "<< /Type /Sig /Reference [<< /TransformMethod /DocMDP {parameters} >>] >>"
        )],
    )
}

/// Verifies: REQ-PDF-252. Technique: partition of how a certification
/// states its level. Oracle: Table 257, `/P` 1 to 3 and 2 where its
/// parameters name none; Table 263, the signature the permissions
/// dictionary refers to; what names no level read as level 1.
#[test]
fn a_certification_s_level_is_read_from_its_docmdp_reference() {
    let level = |bytes: Vec<u8>| {
        let restrictions = read(&bytes);
        (restrictions.signed, restrictions.certification)
    };
    let signed = |level| (true, Some(level));
    assert_eq!(
        [
            level(certified("/TransformParams << /P 1 >>")),
            level(certified("/TransformParams << /P 2 >>")),
            level(certified("/TransformParams << /P 3 >>")),
            level(certified("/TransformParams << /V /1.2 >>")),
            level(certified("")),
            level(certified("/TransformParams << /P 4 >>")),
            level(certified("/TransformParams << /P 3.0 >>")),
            level(certified("/TransformParams << /P (3) >>")),
        ],
        [
            signed(Level::Nothing),
            signed(Level::Forms),
            signed(Level::Annotations),
            signed(Level::Forms),
            signed(Level::Forms),
            signed(Level::Nothing),
            signed(Level::Nothing),
            signed(Level::Nothing),
        ]
    );
}

/// Verifies: REQ-PDF-252. Technique: partition of the permissions
/// dictionaries that certify nothing readable. Oracle: Table 263, a
/// `DocMDP` entry a signature dictionary whose reference is a `DocMDP`
/// transform's: one that is not read as level 1; a dictionary without it
/// signs the document and certifies nothing.
#[test]
fn a_permissions_dictionary_certifies_only_by_its_docmdp_signature() {
    let of = |catalogue: &str, objects: &[&str]| {
        let restrictions = read(&form_file(catalogue, "", objects));
        (restrictions.signed, restrictions.certification)
    };
    assert_eq!(
        [
            of("/Perms << /DocMDP 4 0 R >>", &["7"]),
            of("/Perms << /DocMDP 4 0 R >>", &["<< /Type /Sig >>"]),
            of(
                "/Perms << /DocMDP 4 0 R >>",
                &["<< /Type /Sig /Reference [<< /TransformMethod /FieldMDP >> 5] >>"]
            ),
            of("/Perms << /UR3 4 0 R >>", &["<< /Type /Sig >>"]),
            of("/Perms 4 0 R", &["7"]),
            of("", &[]),
        ],
        [
            (true, Some(Level::Nothing)),
            (true, Some(Level::Nothing)),
            (true, Some(Level::Nothing)),
            (true, None),
            (true, None),
            (false, None),
        ]
    );
}

/// A form whose one field (4) is a signature field named `Approval`
/// holding `entries`, signed by the signature dictionary (5) `signature`
/// where one is given.
fn approved(entries: &str, signature: Option<&str>) -> Vec<u8> {
    let value = if signature.is_some() { "/V 5 0 R" } else { "" };
    let field = format!("<< /FT /Sig /T (Approval) {value} {entries} >>");
    let mut objects = vec![field.as_str()];
    objects.extend(signature);
    form_file("", "4 0 R", &objects)
}

/// The locks of the file `bytes`.
fn locks(bytes: &[u8]) -> Vec<Lock> {
    read(bytes).locks
}

/// The lock of the signature `Approval` holding `fields` at `level`.
fn lock(fields: Fields, level: Option<Level>) -> Lock {
    Lock {
        signature: Arc::from("Approval"),
        fields,
        level,
    }
}

/// `names` as a lock names them.
fn names_of(names: &[&str]) -> Vec<Arc<str>> {
    names.iter().map(|name| Arc::from(*name)).collect()
}

/// Verifies: REQ-PDF-253. Technique: partition of a lock's action and
/// names. Oracle: Table 236, a lock's `/Action` with its `/Fields`, and
/// its `/P` from PDF 2.0; what a lock does not state readably read as a
/// lock of every field, a name not read as no exception.
#[test]
fn a_signed_field_s_lock_holds_what_its_action_and_names_say() {
    let signed = Some("<< /Type /Sig >>");
    let of = |lock: &str| locks(&approved(&format!("/Lock << {lock} >>"), signed));
    assert_eq!(
        [
            of("/Action /All"),
            of("/Action /Include /Fields [(Name) <FEFF0044006100740065>] /P 2"),
            of("/Action /Exclude /Fields [(Name) 7] /P 1"),
            of("/Action /Include /Fields [(Name) 7]"),
            of("/Action /Include"),
            of("/Action /Cancel /Fields [(Name)]"),
            of("/Fields [(Name)] /P 9"),
        ],
        [
            vec![lock(Fields::All, None)],
            vec![lock(
                Fields::Include(names_of(&["Name", "Date"])),
                Some(Level::Forms)
            )],
            vec![lock(
                Fields::Exclude(names_of(&["Name"])),
                Some(Level::Nothing)
            )],
            vec![lock(Fields::All, None)],
            vec![lock(Fields::All, None)],
            vec![lock(Fields::All, None)],
            vec![lock(Fields::All, Some(Level::Nothing))],
        ]
    );
}

/// Verifies: REQ-PDF-252, REQ-PDF-253. Technique: partition of where a
/// signature states what it restricts. Oracle: Table 235, a signature
/// field's lock; Table 256, its signature's references, `FieldMDP`'s
/// parameters as the lock's (section 12.8.2.4), each lock once; Table
/// 263, a `DocMDP` reference no permissions dictionary refers to prevents
/// nothing (section 12.8.2.2.1); an unsigned field's lock holds nothing
/// yet.
#[test]
fn a_signature_restricts_by_its_field_s_lock_and_its_references() {
    let reference = |references: &str| {
        let signature = format!("<< /Type /Sig /Reference [{references}] >>");
        read(&approved("", Some(&signature)))
    };
    let field_mdp = reference(
        "<< /TransformMethod /FieldMDP /TransformParams << /Action /Include /Fields [(Name)] >> >> \
         << /TransformMethod /FieldMDP >> << /TransformMethod /UR3 >> 7",
    );
    let doc_mdp = reference("<< /TransformMethod /DocMDP /TransformParams << /P 3 >> >>");
    let unsigned = read(&approved("/Lock << /Action /All >>", None));
    let unreadable = read(&approved("/Lock 7", Some("<< /Type /Sig /Reference 7 >>")));
    assert_eq!(
        (
            field_mdp.locks,
            (doc_mdp.signed, doc_mdp.certification, doc_mdp.locks.len()),
            (unsigned.signed, unsigned.locks.len()),
            unreadable.locks,
        ),
        (
            vec![
                lock(Fields::Include(names_of(&["Name"])), None),
                lock(Fields::All, None),
            ],
            (true, None, 0),
            (false, 0),
            vec![lock(Fields::All, None)],
        )
    );
}

/// Verifies: REQ-PDF-253. Technique: example. Oracle: a field's lock and
/// its signature's `FieldMDP` parameters state the same lock, which is one.
#[test]
fn a_lock_stated_twice_is_one() {
    let bytes = form_file(
        "",
        "4 0 R",
        &[
            "<< /FT /Sig /T (Approval) /V 5 0 R /Lock 6 0 R >>",
            "<< /Type /Sig /Reference [<< /TransformMethod /FieldMDP /TransformParams 6 0 R >>] >>",
            "<< /Type /SigFieldLock /Action /Include /Fields [(Name)] >>",
        ],
    );
    assert_eq!(
        locks(&bytes),
        vec![lock(Fields::Include(names_of(&["Name"])), None)]
    );
}

/// Verifies: REQ-PDF-252, REQ-PDF-253. Technique: partition of the form
/// trees. Oracle: section 12.7.4.1, `/FT` and `/V` inherited, a field's
/// name its ancestors' joined by periods (12.7.4.2); each field read once,
/// a cycle of `/Kids` ended; a field written in the array read as one; an
/// item that is no field passed over.
#[test]
fn signatures_are_found_through_the_form_s_tree() {
    let bytes = form_file(
        "",
        "4 0 R << /FT /Sig /T (Inline) /V 7 0 R /Lock << /Action /All >> >> 9",
        &[
            "<< /T (Form) /FT /Sig /Kids [5 0 R 4 0 R] >>",
            "<< /T (Group) /V 7 0 R /Kids [6 0 R 5 0 R] >>",
            "<< /T (Approval) /Lock << /Action /Include /Fields [(Form.Name)] >> >>",
            "<< /Type /Sig >>",
        ],
    );
    let untitled = form_file(
        "",
        "4 0 R << /FT /Tx >>",
        &[
            "<< /FT /Sig /T (Top) /Kids [5 0 R] >>",
            "<< /V 6 0 R /Lock << /Action /All >> >>",
            "<< /Type /Sig >>",
        ],
    );
    let restrictions = read(&bytes);
    assert_eq!(
        (
            restrictions.signed,
            restrictions
                .locks
                .iter()
                .map(|lock| lock.signature.to_string())
                .collect::<Vec<_>>(),
            locks(&untitled)
                .into_iter()
                .map(|lock| lock.signature.to_string())
                .collect::<Vec<_>>(),
        ),
        (
            true,
            vec!["Inline".to_owned(), "Form.Group.Approval".to_owned()],
            vec!["Top".to_owned()],
        )
    );
}

/// Verifies: REQ-PDF-252. Technique: example. Oracle: a document with no
/// form and no permissions dictionary is neither signed nor restricted.
#[test]
fn a_document_without_signatures_restricts_nothing() {
    assert_eq!(read(&form_file("", "", &[])), Restrictions::default());
}

/// Verifies: REQ-PDF-254. Technique: partition of a signature field's
/// value: a dictionary, a string, a reference to no dictionary, an
/// inherited one, one reached by two parents; none. Oracle: a signature field holding a value is
/// signed (ISO 32000-2 section 12.7.5.5) -- read on the safe side
/// whatever the value is, so that no signed document is written whole.
#[test]
fn a_signature_field_holding_any_value_is_signed() {
    let field = |value: &str| {
        form_file(
            "",
            "4 0 R",
            &[&format!("<< /FT /Sig /T (Approval) {value} >>"), "42"],
        )
    };
    let inherited = form_file(
        "",
        "4 0 R",
        &[
            "<< /FT /Sig /T (Approval) /V (signed) /Kids [5 0 R] >>",
            "<< /T (Widget) /Parent 4 0 R >>",
        ],
    );
    // One field two parents name, the plain one read first: below the
    // signature field it is signed.
    let twice = form_file(
        "",
        "5 0 R 4 0 R",
        &[
            "<< /T (Plain) /Kids [6 0 R] >>",
            "<< /FT /Sig /T (Signed) /Kids [6 0 R] >>",
            "<< /T (Kid) /V (signed) >>",
        ],
    );
    assert_eq!(
        [
            field("/V << /Type /Sig >>"),
            field("/V (signed)"),
            field("/V 5 0 R"),
            inherited,
            twice,
            field(""),
        ]
        .map(|bytes| read(&bytes).is_signed()),
        [true, true, true, true, true, false]
    );
}

/// Verifies: REQ-PDF-252. Technique: boundary of the form's depth, 64
/// levels read and 65. Oracle: a field below what is read may be a
/// signature's: the document is read as signed and permitting no change,
/// as the page walk refuses a tree deeper than it reads.
#[test]
fn a_form_nested_deeper_than_it_is_read_permits_no_change() {
    let chain = |depth: u32| {
        let objects: Vec<std::string::String> = (0..depth)
            .map(|at| {
                let kids = if at + 1 < depth {
                    format!("/Kids [{} 0 R]", at + 5)
                } else {
                    std::string::String::new()
                };
                format!("<< /T (f) {kids} >>")
            })
            .collect();
        let objects: Vec<&str> = objects.iter().map(std::string::String::as_str).collect();
        read(&form_file("", "4 0 R", &objects))
    };
    let deepest = chain(64);
    let deeper = chain(65);
    assert_eq!(
        (
            deepest.is_signed(),
            deeper.is_signed(),
            deeper.level(),
            permits(&deeper, &Kind::Annotation).map_err(|refused| refused.to_string()),
        ),
        (
            false,
            true,
            Some((Level::Nothing, Setter::Overdeep)),
            Err(
                "adding, changing or removing an annotation is not permitted: the document's form, nested deeper than 64 levels, of more than 65536 fields or naming one by more than 1024 bytes, permits no change"
                    .to_owned()
            ),
        )
    );
}

/// The page of [`form_file`] with `/Rotate 90`: a change the Arlington
/// model takes, labelled by the kind a test asks.
fn rotated_page() -> Dictionary {
    Dictionary::new()
        .with("Type", "Page")
        .with("Parent", Reference::new(2))
        .with(
            "MediaBox",
            vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(612),
                Object::Integer(792),
            ],
        )
        .with("Rotate", 90_i64)
}

/// A document certified at `/P` `level` by the signature (4) of its field
/// `Author` (5), with a text field `Form.Name` (7 under 6) and a signature
/// field `Form.Approval` (8) that is not signed.
fn certified_form(level: u8) -> Vec<u8> {
    certified_with(level, "")
}

/// [`certified_form`], its catalogue holding `catalogue` beside its own,
/// and a page template `Sheet` (9) its `/Names` names.
fn certified_with(level: u8, catalogue: &str) -> Vec<u8> {
    form_file(
        &format!(
            "/Perms << /DocMDP 4 0 R >> /Names << /Templates << /Names [(Sheet) 9 0 R] >> >> {catalogue}"
        ),
        "5 0 R 6 0 R",
        &[
            &format!(
                "<< /Type /Sig /Reference [<< /TransformMethod /DocMDP /TransformParams << /P {level} >> >>] >>"
            ),
            "<< /FT /Sig /T (Author) /V 4 0 R >>",
            "<< /T (Form) /Kids [7 0 R 8 0 R] >>",
            "<< /FT /Tx /T (Name) /Parent 6 0 R >>",
            "<< /FT /Sig /T (Approval) /Parent 6 0 R >>",
            "<< /Type /Template /MediaBox [0 0 612 792] /Resources << >> >>",
        ],
    )
}

/// The page template `Sheet` of [`certified_with`] placed as the second
/// page by `edit`, the node's `/Count` set to `count`; with `extra` set
/// beside the template's own where there is one.
fn place_template(edit: &mut Edit<'_>, count: i64, extra: Option<(&str, Object)>) {
    let mut page = Dictionary::new()
        .with("Type", "Page")
        .with("Parent", Reference::new(2))
        .with("MediaBox", corners(612, 792))
        .with("Resources", Dictionary::new());
    if let Some((key, value)) = extra {
        page.set(key, value);
    }
    let placed = edit.create(page).expect("a number");
    edit.write(
        Reference::new(2),
        Dictionary::new()
            .with("Type", "Pages")
            .with(
                "Kids",
                vec![
                    Object::Reference(Reference::new(3)),
                    Object::Reference(placed),
                ],
            )
            .with("Count", count),
    );
}

/// The kinds a draft's update is labelled with: every kind but a whole
/// rewrite's and those that change nothing of the document.
fn updates() -> Vec<Kind> {
    kinds()
        .into_iter()
        .map(|(kind, _)| kind)
        .filter(|kind| {
            !matches!(
                kind,
                Kind::Protection
                    | Kind::CleanCopy
                    | Kind::Print { .. }
                    | Kind::Copy
                    | Kind::Extraction
            )
        })
        .collect()
}

/// The corners of a rectangle of `width` by `height` at the origin.
fn corners(width: i64, height: i64) -> Vec<Object> {
    vec![
        Object::Integer(0),
        Object::Integer(0),
        Object::Integer(width),
        Object::Integer(height),
    ]
}

/// Object `reference` of `draft` as it is now, a dictionary.
fn now(draft: &Draft, reference: Reference) -> Dictionary {
    draft
        .object(reference)
        .and_then(|object| object.dictionary().cloned())
        .expect("a dictionary")
}

/// A signature dictionary the Arlington model takes, its `/Contents` and
/// `/ByteRange` empty as a test's signature signs nothing: a document
/// timestamp's where `timestamp`.
fn signature_value(timestamp: bool) -> Dictionary {
    let (kind, format) = if timestamp {
        ("DocTimeStamp", "ETSI.RFC3161")
    } else {
        ("Sig", "ETSI.CAdES.detached")
    };
    Dictionary::new()
        .with("Type", kind)
        .with("Filter", "Adobe.PPKLite")
        .with("SubFilter", format)
        .with("Contents", object::String::new(&[0_u8; 8]))
        .with("ByteRange", vec![Object::Integer(0); 4])
}

/// The page (3) of `edit`'s draft given a new annotation of `subtype`.
fn annotate(edit: &mut Edit<'_>, subtype: &str) {
    let page = Reference::new(3);
    let annotation = edit
        .create(
            Dictionary::new()
                .with("Type", "Annot")
                .with("Subtype", subtype)
                .with("Rect", corners(10, 10)),
        )
        .expect("a number");
    let mut annotated = now(edit, page);
    annotated.set("Annots", vec![Object::Reference(annotation)]);
    edit.write(page, annotated);
}

/// The catalogue of `edit`'s draft, its form's `/Fields` given `field`,
/// and its `/SigFlags` set where `flags`.
fn add_field(edit: &mut Edit<'_>, field: Reference, flags: Option<i64>) {
    let catalogue = edit.catalogue();
    let mut named = now(edit, catalogue);
    let mut form = named
        .get(b"AcroForm")
        .and_then(Object::as_dictionary)
        .cloned()
        .unwrap_or_default();
    let mut fields = match form.get(b"Fields") {
        Some(Object::Array(fields)) => fields.clone(),
        _ => Vec::new(),
    };
    fields.push(Object::Reference(field));
    form.set("Fields", fields);
    if let Some(flags) = flags {
        form.set("SigFlags", flags);
    }
    named.set("AcroForm", form);
    edit.write(catalogue, named);
}

/// The draft of `bytes` -- [`certified_form`]'s, or [`encrypted`]'s for
/// an annotation and an arrangement -- changed as a change of `kind`
/// changes a document: an annotation, a stamp, added to the page; the
/// form's `Form.Name` filled in; `Form.Approval` signed; a new signature
/// field; a page template placed as a second page; the page turned; a
/// new information dictionary; a DSS; the page turned as any other
/// change. Refused where the draft refuses the edit.
fn changed_by(bytes: &[u8], kind: &Kind) -> Result<Draft, Forbidden> {
    let mut draft = Draft::new(open(bytes));
    let page = Reference::new(3);
    let mut edit = draft.edit(kind.clone())?;
    match kind {
        Kind::Annotation => annotate(&mut edit, "Text"),
        Kind::Stamp => annotate(&mut edit, "Stamp"),
        Kind::FormValue(_) => edit.write(Reference::new(7), filled()),
        Kind::Signature(Some(_)) => {
            let value = edit.create(signature_value(false)).expect("a number");
            let mut field = now(&edit, Reference::new(8));
            field.set("V", value);
            edit.write(Reference::new(8), field);
        }
        Kind::Signature(None) => {
            let field = edit
                .create(
                    Dictionary::new()
                        .with("FT", "Sig")
                        .with("T", object::String::text("Witness")),
                )
                .expect("a number");
            add_field(&mut edit, field, None);
        }
        Kind::PageTemplate => place_template(&mut edit, 2, None),
        Kind::Metadata => {
            let information = edit
                .create(Dictionary::new().with("Title", object::String::text("Contract")))
                .expect("a number");
            edit.set_information(information);
        }
        Kind::Validation => stored(&mut edit),
        _ => edit.write(page, rotated_page()),
    }
    Ok(draft)
}

/// `draft` given validation data: a new DSS, and its catalogue's `/DSS`
/// naming it.
fn validated(draft: &mut Draft) {
    stored(
        &mut draft
            .edit(Kind::Validation)
            .expect("validation data is no change at any level"),
    );
}

/// A new DSS, and the catalogue's `/DSS` naming it, written by `edit`.
fn stored(edit: &mut Edit<'_>) {
    let catalogue = edit.catalogue();
    let mut named = now(edit, catalogue);
    let store = edit
        .create(Dictionary::new().with("Type", "DSS"))
        .expect("a number");
    named.set("DSS", store);
    edit.write(catalogue, named);
}

/// Whether `refused` is a refusal by level 1.
fn by_level_one(refused: &Forbidden) -> bool {
    matches!(
        refused,
        Forbidden::Level {
            level: Level::Nothing,
            ..
        }
    )
}

/// Verifies: REQ-PDF-252. Technique: partition, every kind of update on a
/// file certified at level 1, each made as it changes a document, and a
/// change made as validation data that turns a page. Oracle: Table 257,
/// level 1 permits nothing but validation data; what a change writes is
/// what it is, whatever it is made as; the file on the disk is the one it
/// was.
#[test]
fn level_one_refuses_every_save_but_validation_data_before_a_byte_is_written() {
    let bytes = certified_form(1);
    let answers: Vec<(Kind, bool)> = updates()
        .into_iter()
        .map(|kind| {
            let refused = match changed_by(&bytes, &kind) {
                Err(refused) => by_level_one(&refused),
                Ok(mut draft) => matches!(
                    draft.prepare(&REOPEN),
                    Err(Refused::Forbidden(refused)) if by_level_one(&refused)
                ),
            };
            (kind, refused)
        })
        .collect();
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("certified.pdf");
    fs::write(&path, &bytes).expect("written");
    let mut turned = Draft::new(open(&bytes));
    turned
        .edit(Kind::Validation)
        .expect("validation data is no change at any level")
        .write(Reference::new(3), rotated_page());
    let saved = turned.save(&path, &REOPEN);
    assert_eq!(
        (
            answers,
            matches!(
                saved,
                Err(Refused::Forbidden(Forbidden::Level {
                    kind: Kind::Other,
                    level: Level::Nothing,
                    ..
                }))
            ),
            fs::read(&path).expect("read") == bytes,
        ),
        (
            updates()
                .into_iter()
                .map(|kind| {
                    let refused = kind != Kind::Validation;
                    (kind, refused)
                })
                .collect(),
            true,
            true
        )
    );
}

/// Verifies: REQ-PDF-252. Technique: partition, every kind of update on a
/// file certified at level 3, each made as it changes a document, and
/// each kind the level permits made to turn the page. Oracle: Table 257,
/// level 3 permits forms, templates, signing, annotations and validation
/// data, and nothing else; a page turned is an arrangement whatever it is
/// made as, asked as any other change, which no level permits.
#[test]
fn level_three_saves_what_it_permits_and_refuses_the_rest() {
    let bytes = certified_form(3);
    let answers: Vec<(Kind, Option<std::string::String>)> = updates()
        .into_iter()
        .map(|kind| {
            let refused = match changed_by(&bytes, &kind) {
                Err(refused) => Some(refused.to_string()),
                Ok(mut draft) => draft
                    .prepare(&REOPEN)
                    .err()
                    .map(|refused| refused.to_string()),
            };
            (kind, refused)
        })
        .collect();
    let permitted = |kind: &Kind| !matches!(kind, Kind::Arrangement | Kind::Metadata | Kind::Other);
    let turned: Vec<(Kind, Option<Kind>)> = updates()
        .into_iter()
        .filter(permitted)
        .map(|kind| {
            let mut draft = Draft::new(open(&bytes));
            draft
                .edit(kind.clone())
                .expect("level 3 permits it")
                .write(Reference::new(3), rotated_page());
            let asked = match draft.prepare(&REOPEN) {
                Err(Refused::Forbidden(Forbidden::Level { kind, .. })) => Some(kind),
                _ => None,
            };
            (kind, asked)
        })
        .collect();
    assert_eq!(
        (answers, turned),
        (
            updates()
                .into_iter()
                .map(|kind| {
                    let refused = (!permitted(&kind)).then(|| {
                        format!(
                            "{kind} is not permitted: the document's certification permits {}",
                            Level::Annotations
                        )
                    });
                    (kind, refused)
                })
                .collect::<Vec<_>>(),
            updates()
                .into_iter()
                .filter(permitted)
                .map(|kind| (kind, Some(Kind::Other)))
                .collect::<Vec<_>>()
        )
    );
}

/// Verifies: REQ-PDF-252. Technique: partition of the page operations and
/// the information, on a certified file and on the same file unsigned.
/// Oracle: Table 257, no level permits arranging pages or metadata; the
/// refused draft is as it was.
#[test]
fn a_certified_document_is_neither_arranged_nor_given_metadata() {
    let certified = certified_form(3);
    let unsigned = form_file("", "", &[]);
    let information = || Dictionary::new().with("Title", object::String::text("Contract"));
    let mut draft = Draft::new(open(&certified));
    let refused = (
        matches!(
            pages::rotate(&mut draft, &[0], 1),
            Err(Unperformed::Forbidden(Forbidden::Level {
                kind: Kind::Arrangement,
                ..
            }))
        ),
        matches!(
            pages::set_information(&mut draft, information()),
            Err(Unperformed::Forbidden(Forbidden::Level {
                kind: Kind::Metadata,
                ..
            }))
        ),
        draft.is_changed(),
    );
    let arranged = |result: Result<Vec<Loses>, Unperformed>| {
        matches!(
            result,
            Err(Unperformed::Forbidden(Forbidden::Level {
                kind: Kind::Arrangement,
                ..
            }))
        )
    };
    let other = open(&unsigned);
    let refused_too = (
        arranged(pages::reorder(&mut draft, &[0])),
        arranged(pages::delete(&mut draft, &[0])),
        arranged(pages::insert(&mut draft, 0, Source::Document(&other), &[0])),
        draft.is_changed(),
    );
    let mut free = Draft::new(open(&unsigned));
    pages::rotate(&mut free, &[0], 1).expect("turned");
    pages::set_information(&mut free, information()).expect("titled");
    assert_eq!(
        (refused, refused_too, free.prepare(&REOPEN).is_ok()),
        ((true, true, false), (true, true, true, false), true)
    );
}

/// Verifies: REQ-PDF-237. Technique: partition of the sources, a draft
/// and a document as read. Oracle: pages taken from a signed source, as a
/// draft holds it or as its file is, cost its signatures; the source is
/// not changed, so no level refuses it.
#[test]
fn pages_taken_from_a_certified_source_say_its_signatures_are_lost() {
    let certified = certified_form(1);
    let opened = open(&certified);
    let draft = Draft::new(open(&certified));
    let from_draft = pages::extract(Source::from(&draft), &[0], &REOPEN).expect("extracted");
    let from_document = pages::extract(Source::from(&opened), &[0], &REOPEN).expect("extracted");
    assert_eq!(
        (from_draft.loses, from_document.loses),
        (vec![Loses::Signatures], vec![Loses::Signatures])
    );
}

/// Verifies: REQ-PDF-253. Technique: partition of the fields a lock holds
/// and does not, and of the change a field is written by. Oracle: section
/// 12.8.2.4 and Table 236, a signed field's lock holds its fields'
/// values; another field is filled, and a new signature is made, as the
/// level permits; a locked field written as a change of another's value
/// is a change of its own.
#[test]
fn a_locked_field_is_not_filled_and_another_is() {
    let bytes = form_file(
        "",
        "4 0 R 6 0 R 7 0 R",
        &[
            "<< /FT /Sig /T (Approval) /V 5 0 R /Lock << /Action /Include /Fields [(Amount)] >> >>",
            "<< /Type /Sig >>",
            "<< /FT /Tx /T (Amount) >>",
            "<< /FT /Tx /T (Remarks) >>",
        ],
    );
    let text_field = |name: &str, value: &str| {
        Dictionary::new()
            .with("FT", "Tx")
            .with("T", object::String::text(name))
            .with("V", object::String::text(value))
    };
    let remarks = Kind::FormValue(Arc::from("Remarks"));
    let mut draft = Draft::new(open(&bytes));
    let amount = draft.edit(Kind::FormValue(Arc::from("Amount"))).map(drop);
    let signature = draft
        .edit(Kind::Signature(Some(Arc::from("Amount"))))
        .map(drop);
    draft
        .edit(remarks.clone())
        .expect("permitted")
        .write(Reference::new(7), text_field("Remarks", "Paid"));
    let mut forged = Draft::new(open(&bytes));
    forged
        .edit(remarks)
        .expect("permitted")
        .write(Reference::new(6), text_field("Amount", "0"));
    assert_eq!(
        (
            amount,
            signature.is_err(),
            draft.permits(&Kind::Signature(None)),
            draft.prepare(&REOPEN).is_ok(),
            forged.prepare(&REOPEN).err().map(|refused| refused.to_string()),
        ),
        (
            Err(Forbidden::Locked {
                kind: Kind::FormValue(Arc::from("Amount")),
                signature: Arc::from("Approval"),
            }),
            true,
            Ok(()),
            true,
            Some(
                "changing the value of the form field \"Amount\" is not permitted: the signature in the field \"Approval\" locks it"
                    .to_owned()
            ),
        )
    );
}

/// Verifies: REQ-PDF-252. Technique: example. Oracle: the trailer's
/// `/Info` set to an object the file holds, with no object written, is a
/// change of metadata, whatever it is made as: asked as any other change,
/// which level 3 does not permit.
#[test]
fn the_trailer_s_information_is_metadata_whatever_it_is_set_as() {
    let bytes = certified_form(3);
    let mut draft = Draft::new(open(&bytes));
    draft
        .edit(Kind::Annotation)
        .expect("level 3 permits annotations")
        .set_information(Reference::new(6));
    assert!(matches!(
        draft.prepare(&REOPEN),
        Err(Refused::Forbidden(Forbidden::Level {
            kind: Kind::Other,
            ..
        }))
    ));
}

/// Verifies: REQ-PDF-252, REQ-PDF-254. Technique: state-transition, a
/// certification saved by the session and the change then undone.
/// Oracle: the file as last saved restricts the draft beside the file as
/// opened, and an object given back is a change of the kind that changed
/// it.
#[test]
fn a_certification_the_session_saved_restricts_what_it_gives_back() {
    let bytes = form_file("", "", &[]);
    let mut draft = Draft::new(open(&bytes));
    let opened = draft.step();
    {
        let mut edit = draft.edit(Kind::Arrangement).expect("permitted");
        edit.write(Reference::new(3), rotated_page());
        let signature = edit
            .create(
                Dictionary::new()
                    .with("Type", "Sig")
                    .with("Filter", "Adobe.PPKLite")
                    .with("SubFilter", "ETSI.CAdES.detached")
                    .with("Contents", object::String::new(&[0_u8; 8]))
                    .with(
                        "ByteRange",
                        vec![
                            Object::Integer(0),
                            Object::Integer(0),
                            Object::Integer(0),
                            Object::Integer(0),
                        ],
                    )
                    .with(
                        "Reference",
                        vec![Object::Dictionary(
                            Dictionary::new()
                                .with("Type", "SigRef")
                                .with("TransformMethod", "DocMDP")
                                .with(
                                    "TransformParams",
                                    Dictionary::new()
                                        .with("Type", "TransformParams")
                                        .with("P", 1_i64)
                                        .with("V", "1.2"),
                                ),
                        )],
                    ),
            )
            .expect("a number");
        let catalogue = Dictionary::new()
            .with("Type", "Catalog")
            .with("Pages", Reference::new(2))
            .with(
                "AcroForm",
                Dictionary::new().with("Fields", Vec::<Object>::new()),
            )
            .with("Perms", Dictionary::new().with("DocMDP", signature));
        edit.write(Reference::new(1), catalogue);
    }
    let prepared = draft.prepare(&REOPEN);
    let made = prepared.as_ref().err().map(ToString::to_string);
    if let Ok(prepared) = prepared {
        draft.saved(prepared);
    }
    let certification = draft.restrictions().certification;
    draft.restore(opened).expect("its own step");
    assert_eq!(
        (
            made,
            certification,
            draft.permits(&Kind::CleanCopy).is_err(),
            matches!(
                draft.prepare(&REOPEN),
                Err(Refused::Forbidden(Forbidden::Level {
                    kind: Kind::Arrangement,
                    ..
                }))
            ),
        ),
        (None, Some(Level::Nothing), true, true)
    );
}

/// Verifies: REQ-PDF-254, REQ-PDF-233. Technique: partition of the
/// documents signed and not. Oracle: decision 0254 section 6, a signed
/// document never written whole -- its protection changed, or a clean
/// copy -- and an unsigned one as its owner asks.
#[test]
fn a_signed_document_s_protection_is_not_changed() {
    let signed = approved("", Some("<< /Type /Sig >>"));
    let unsigned = form_file("", "", &[]);
    let signed_draft = Draft::new(open(&signed));
    let unsigned_draft = Draft::new(open(&unsigned));
    assert_eq!(
        (
            signed_draft.permits(&Kind::Protection),
            unsigned_draft.permits(&Kind::Protection),
            matches!(
                clean_copy(&signed_draft, &REOPEN),
                Err(Uncopied::Forbidden(Forbidden::Signed { .. }))
            ),
        ),
        (
            Err(Forbidden::Signed {
                kind: Kind::Protection
            }),
            Ok(()),
            true
        )
    );
}

/// Verifies: REQ-PDF-252. Technique: example. Oracle: an edit the file
/// permits changes the draft; a refused one leaves it as it was.
#[test]
fn an_edit_is_begun_only_where_the_file_permits_it() {
    let bytes = certified_form(2);
    let mut draft = Draft::new(open(&bytes));
    let annotation = draft.edit(Kind::Annotation).map(drop);
    edited_form(&mut draft);
    assert_eq!(
        (
            annotation,
            draft.is_changed(),
            draft.prepare(&REOPEN).is_ok()
        ),
        (
            Err(Forbidden::Level {
                kind: Kind::Annotation,
                level: Level::Forms,
                setter: Setter::Certification,
            }),
            true,
            true
        )
    );
}

/// The value of `Form.Name` of [`certified_form`] filled in.
fn edited_form(draft: &mut Draft) {
    draft
        .edit(Kind::FormValue(Arc::from("Form.Name")))
        .expect("level 2 permits filling in the form")
        .write(Reference::new(7), filled());
}

/// `Form.Name` (7) of [`certified_form`], filled in.
fn filled() -> Dictionary {
    Dictionary::new()
        .with("FT", "Tx")
        .with("T", object::String::text("Name"))
        .with("Parent", Reference::new(6))
        .with("V", object::String::text("Ada"))
}

/// The `/ID` of [`encrypted`]'s trailer: the file key is derived without
/// it at revision 6, but a trailer of an encrypted file names one.
const ENCRYPTED_ID: &str =
    "/ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>]";

/// A document of one page (3) encrypted by the standard handler's
/// revision 6 (4), its user's password empty and its owner's "owner",
/// granting a user the bits `granted` of Table 22 (numbered from 1): it
/// opens, with no password, for a user; it holds no string or stream, so
/// none is encrypted.
fn encrypted(granted: &[u8]) -> Vec<u8> {
    sealed(b"owner", granted)
}

/// [`encrypted`]'s document, its owner's password empty too: it opens,
/// with no password, for its owner (the owner's password is tried
/// first).
fn owned(granted: &[u8]) -> Vec<u8> {
    sealed(b"", granted)
}

/// [`encrypted`]'s document, its owner's password `owner`.
fn sealed(owner: &[u8], granted: &[u8]) -> Vec<u8> {
    sealed_pages(owner, granted, 1)
}

/// [`sealed`]'s document of `count` pages, at least one: 3, then from 5
/// on.
fn sealed_pages(owner: &[u8], granted: &[u8], count: u32) -> Vec<u8> {
    let bits = granted
        .iter()
        .fold(0_i32, |bits, bit| bits | 1 << (bit - 1));
    let (_, protection) =
        atomos_cryptography::pdf::protect(b"", owner, bits, true).expect("sealed");
    let dictionary = format!(
        "<< /Filter /Standard /V 5 /R 6 /Length 256 /P {} /O <{}> /U <{}> /OE <{}> /UE <{}> \
         /Perms <{}> /CF << /StdCF << /CFM /AESV3 /Length 32 >> >> /StmF /StdCF /StrF /StdCF >>",
        protection.permissions,
        atomos_hexadecimal::encode(protection.owner),
        atomos_hexadecimal::encode(protection.user),
        atomos_hexadecimal::encode(protection.owner_key),
        atomos_hexadecimal::encode(protection.user_key),
        atomos_hexadecimal::encode(protection.permissions_sealed),
    );
    let page = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>";
    let kids: Vec<std::string::String> = std::iter::once(3)
        .chain(5..count + 4)
        .map(|number| format!("{number} 0 R"))
        .collect();
    let tree = format!(
        "<< /Type /Pages /Kids [{}] /Count {count} >>",
        kids.join(" ")
    );
    let mut objects: Vec<&str> = vec![
        "<< /Type /Catalog /Pages 2 0 R >>",
        &tree,
        page,
        &dictionary,
    ];
    objects.extend((1..count).map(|_| page));
    file_trailed(&objects, &format!("/Encrypt 4 0 R {ENCRYPTED_ID}"))
}

/// Verifies: REQ-PDF-257. Technique: partition, a document encrypted
/// and one plain. Oracle: section 7.6.1, an encrypted document opened
/// with the user's password (here the empty one) binds the reader by its
/// `/P`; a plain one grants everything.
#[test]
fn an_encrypted_document_s_access_is_read_as_it_was_opened() {
    let access = read(&encrypted(&[5, 11])).access.expect("encrypted");
    let owner = read(&owned(&[])).access.expect("encrypted");
    assert_eq!(
        (
            access.handler,
            access.permissions.authority,
            [5, 11, 4, 6].map(|bit| access.permissions.grants(bit)),
            owner.permissions.authority,
            read(&form_file("", "", &[])).access,
        ),
        (
            Handler::Standard(Revision::R6),
            Authority::User,
            [true, true, false, false],
            Authority::Owner,
            None,
        )
    );
}

/// Verifies: REQ-PDF-257. Technique: partition, a change of a kind the
/// owner grants, one of a kind it does not, and one made as a kind it
/// grants that writes beyond it. Oracle: section 7.6.1 and Table 22: bit
/// 11 set assembles, bit 6 clear adds no annotation, bit 4 clear makes
/// no other change; the refused save writes no byte, the file on the disk
/// as it was.
#[test]
fn a_user_s_save_is_refused_before_a_byte_where_the_owner_grants_no_such_change() {
    let bytes = encrypted(&[5, 11]);
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("encrypted.pdf");
    fs::write(&path, &bytes).expect("written");
    let annotation = Draft::new(open(&bytes)).edit(Kind::Annotation).map(drop);
    let arranged = changed_by(&bytes, &Kind::Arrangement).map(|mut draft| {
        draft
            .prepare(&REOPEN)
            .err()
            .map(|refused| refused.to_string())
    });
    let mut beyond = Draft::new(open(&bytes));
    annotate(
        &mut beyond.edit(Kind::Arrangement).expect("bit 11 assembles"),
        "Text",
    );
    let refused = beyond.save(&path, &REOPEN);
    assert_eq!(
        (
            annotation,
            arranged,
            matches!(
                refused,
                Err(Refused::Forbidden(Forbidden::Access { kind: Kind::Other }))
            ),
            fs::read(&path).expect("read") == bytes,
        ),
        (
            Err(Forbidden::Access {
                kind: Kind::Annotation
            }),
            Ok(None),
            true,
            true
        )
    );
}

/// Verifies: REQ-PDF-257. Technique: partition of who opened the
/// document. Oracle: a clean copy is written without the document's
/// protection, which takes it off: the owner's alone, whatever a user is
/// granted; the owner's, with a change the session made beside it.
#[test]
fn a_clean_copy_of_an_encrypted_document_is_the_owner_s_alone() {
    let every = [3, 4, 5, 6, 9, 11, 12];
    let user = Draft::new(open(&encrypted(&every)));
    let owner = Draft::new(open(&owned(&[])));
    let changed = changed_by(&owned(&[]), &Kind::Annotation).expect("the owner's");
    assert_eq!(
        (
            matches!(
                clean_copy(&user, &REOPEN),
                Err(Uncopied::Forbidden(Forbidden::Access {
                    kind: Kind::CleanCopy
                }))
            ),
            clean_copy(&owner, &REOPEN)
                .err()
                .map(|refused| refused.to_string()),
            clean_copy(&changed, &REOPEN)
                .err()
                .map(|refused| refused.to_string()),
        ),
        (true, None, None)
    );
}

/// Verifies: REQ-PDF-257. Technique: partition of who opened the
/// source, and of the ways pages leave it: extracted, merged, inserted
/// into a draft. Oracle: pages taken into another document are written
/// without the source's protection: the owner's alone, whatever a user is
/// granted; the source is not changed, and a refused insertion leaves the
/// draft as it was.
#[test]
fn pages_are_taken_from_an_encrypted_source_by_its_owner_alone() {
    let granting = open(&owned(&[]));
    let withholding = open(&encrypted(&[3, 4, 5, 6, 9, 11, 12]));
    let refused = |unperformed: Result<_, Unperformed>| {
        matches!(
            unperformed,
            Err(Unperformed::Forbidden(Forbidden::Access {
                kind: Kind::Extraction
            }))
        )
    };
    let part = |source| pages::Part {
        source,
        pages: vec![0],
        title: "part",
    };
    let mut draft = Draft::new(open(&form_file("", "", &[])));
    let inserted = pages::insert(&mut draft, 1, Source::from(&withholding), &[0]);
    let unchanged = !draft.is_changed();
    assert_eq!(
        (
            pages::extract(Source::from(&granting), &[0], &REOPEN)
                .err()
                .map(|unperformed| unperformed.to_string()),
            refused(pages::extract(Source::from(&withholding), &[0], &REOPEN).map(drop)),
            refused(
                pages::merge(
                    &[
                        part(Source::from(&granting)),
                        part(Source::from(&withholding))
                    ],
                    &REOPEN
                )
                .map(drop)
            ),
            refused(inserted.map(drop)),
            unchanged,
        ),
        (None, true, true, true, true)
    );
}

/// The key of the VRI dictionary's entry of [`stored_form`]: forty
/// upper-case hexadecimal digits, as a signature's SHA-1 digest is written
/// (Table 262).
const KNOWN: &str = "0A1B0A1B0A1B0A1B0A1B0A1B0A1B0A1B0A1B0A1B";

/// [`certified_form`] at level 1, holding a DSS (9) -- with no `/Type`,
/// as the standard lets it -- whose `/Certs` and VRI dictionary name a
/// certificate (10).
fn stored_form() -> Vec<u8> {
    form_file(
        "/Perms << /DocMDP 4 0 R >> /DSS 9 0 R",
        "5 0 R 6 0 R",
        &[
            "<< /Type /Sig /Reference [<< /TransformMethod /DocMDP /TransformParams << /P 1 >> >>] >>",
            "<< /FT /Sig /T (Author) /V 4 0 R >>",
            "<< /T (Form) /Kids [7 0 R 8 0 R] >>",
            "<< /FT /Tx /T (Name) /Parent 6 0 R >>",
            "<< /FT /Sig /T (Approval) /Parent 6 0 R >>",
            &format!("<< /Certs [10 0 R] /VRI << /{KNOWN} << /Cert [10 0 R] >> >> >>"),
            "<< /Length 4 >>\nstream\nabcd\nendstream",
        ],
    )
}

/// [`stored_form`]'s DSS (9) with `/Certs` `certificates`, and its VRI
/// dictionary with the entry `entry` beside its own where there is one.
fn store(certificates: Vec<Object>, entry: Option<(&str, Reference)>) -> Dictionary {
    let known = Object::Reference(Reference::new(10));
    let mut verified = Dictionary::new().with(KNOWN, Dictionary::new().with("Cert", vec![known]));
    if let Some((key, certificate)) = entry {
        verified.set(
            key,
            Dictionary::new().with("Cert", vec![Object::Reference(certificate)]),
        );
    }
    Dictionary::new()
        .with("Certs", certificates)
        .with("VRI", verified)
}

/// A document timestamp added by `draft`: a new signature field and its
/// widget, one dictionary, its value a timestamp; the form's `/Fields`
/// naming it and its `/SigFlags` set; the page's `/Annots` naming the
/// widget. Its rectangle has no area, and it no appearance.
fn timestamped(draft: &mut Draft) {
    timestamped_as(draft, 0, None);
}

/// [`timestamped`]'s document timestamp, its widget `side` points wide
/// and high, with the appearance `appearance` where there is one.
fn timestamped_as(draft: &mut Draft, side: i64, appearance: Option<Dictionary>) {
    let mut edit = draft
        .edit(Kind::Validation)
        .expect("validation data is no change at any level");
    let page = Reference::new(3);
    let value = edit.create(signature_value(true)).expect("a number");
    let mut widget = Dictionary::new()
        .with("FT", "Sig")
        .with("T", object::String::text("Timestamp"))
        .with("V", value)
        .with("Type", "Annot")
        .with("Subtype", "Widget")
        .with("Rect", corners(side, side))
        .with("P", page);
    if let Some(appearance) = appearance {
        widget.set("AP", appearance);
    }
    let field = edit.create(widget).expect("a number");
    add_field(&mut edit, field, Some(3));
    let mut annotated = now(&edit, page);
    annotated.set("Annots", vec![Object::Reference(field)]);
    edit.write(page, annotated);
}

/// The sentence a refusal of any other change by level 1 says.
const OTHER_AT_LEVEL_ONE: &str = "changing it beyond what a named kind of change writes is not permitted: the document's certification permits no change";

/// What `change` makes of a draft of `bytes`: the reason its save is
/// refused; none where it is made.
fn refusal(bytes: &[u8], change: &dyn Fn(&mut Draft)) -> Option<std::string::String> {
    let mut draft = Draft::new(open(bytes));
    change(&mut draft);
    draft
        .prepare(&REOPEN)
        .err()
        .map(|refused| refused.to_string())
}

/// A change of validation data begun on `draft`.
fn validation(draft: &mut Draft) -> Edit<'_> {
    draft
        .edit(Kind::Validation)
        .expect("validation data is no change at any level")
}

/// Verifies: REQ-PDF-252. Technique: partition of what a change made as
/// validation data writes, on a file certified at level 1 that holds a
/// DSS: the DSS and its VRI dictionary, neither with a `/Type`, grown by a
/// certificate; a document timestamp -- a new signature field, the form's
/// `/Fields` and `/SigFlags`, the page's `/Annots`; and beyond: the DSS
/// replaced by a new one, the catalogue's `/DSS` taken out, a timestamp
/// with an area, one with an appearance, a page turned, a page deleted,
/// the catalogue changed beyond its `/DSS`, a new `/Info`, a DSS at a
/// number the draft's counter did not hand out, a certificate taken out
/// of the DSS, an annotation on the page. Oracle: Table 257, a DSS or a
/// document timestamp is no change at any level, and nothing else is:
/// what is written beyond is any other change, which level 1 does not
/// permit; a DSS is added or grows, never replaced nor taken out; a
/// document timestamp is seen nowhere.
#[test]
fn a_change_made_as_validation_data_is_validation_data_or_any_other_change() {
    let bytes = stored_form();
    let labelled = |change: &dyn Fn(&mut Draft)| refusal(&bytes, change);
    let known = || Object::Reference(Reference::new(10));
    let added = "2C3D2C3D2C3D2C3D2C3D2C3D2C3D2C3D2C3D2C3D";
    let answers = [
        labelled(&|draft| {
            let mut edit = validation(draft);
            let certificate = edit
                .create(Stream::new(Dictionary::new(), b"efgh".to_vec()))
                .expect("a number");
            edit.write(
                Reference::new(9),
                store(
                    vec![known(), Object::Reference(certificate)],
                    Some((added, certificate)),
                ),
            );
        }),
        labelled(&timestamped),
        labelled(&validated),
        labelled(&|draft| {
            let catalogue = draft.catalogue();
            let mut named = now(draft, catalogue);
            named.remove(b"DSS");
            validation(draft).write(catalogue, named);
        }),
        labelled(&|draft| timestamped_as(draft, 10, None)),
        labelled(&|draft| {
            let appearance = Dictionary::new().with("N", Reference::new(10));
            timestamped_as(draft, 0, Some(appearance));
        }),
        labelled(&|draft| validation(draft).write(Reference::new(3), rotated_page())),
        labelled(&|draft| validation(draft).delete(Reference::new(3))),
        labelled(&|draft| {
            let catalogue = draft.catalogue();
            let mut named = now(draft, catalogue);
            named.set("PageMode", "UseOutlines");
            validation(draft).write(catalogue, named);
        }),
        labelled(&|draft| {
            let mut edit = validation(draft);
            let information = edit
                .create(Dictionary::new().with("Title", object::String::text("Validated")))
                .expect("a number");
            edit.set_information(information);
        }),
        labelled(&|draft| {
            let catalogue = draft.catalogue();
            let mut named = now(draft, catalogue);
            let unhanded = Reference::new(500);
            named.set("DSS", unhanded);
            let mut edit = validation(draft);
            edit.write(unhanded, Dictionary::new().with("Type", "DSS"));
            edit.write(catalogue, named);
        }),
        labelled(&|draft| validation(draft).write(Reference::new(9), store(Vec::new(), None))),
        labelled(&|draft| annotate(&mut validation(draft), "Text")),
    ];
    let mut expected = vec![None, None];
    expected.resize(answers.len(), Some(OTHER_AT_LEVEL_ONE.to_owned()));
    assert_eq!(answers.to_vec(), expected);
}

/// Verifies: REQ-PDF-252. Technique: partition of what a DSS reaches, on
/// a file certified at level 1 whose DSS (9) names as its VRI dictionary
/// the catalogue's `/Names` (10) and under a key of no DSS's an object
/// (11) nothing else names. Oracle: Table 261, a DSS holds a VRI
/// dictionary and arrays of certificates, OCSP responses and CRLs alone;
/// what the document reaches from outside the DSS is none of it, and
/// what the DSS names under another key is no validation data either.
#[test]
fn a_dss_names_as_validation_data_only_what_is_its_own() {
    let bytes = form_file(
        "/Perms << /DocMDP 4 0 R >> /Names 10 0 R /DSS 9 0 R",
        "5 0 R",
        &[
            "<< /Type /Sig /Reference [<< /TransformMethod /DocMDP /TransformParams << /P 1 >> >>] >>",
            "<< /FT /Sig /T (Author) /V 4 0 R >>",
            "<< >>",
            "<< >>",
            "<< >>",
            "<< /VRI 10 0 R /Foo 11 0 R >>",
            "<< >>",
            "<< >>",
        ],
    );
    let scripted = || {
        Dictionary::new().with(
            "JavaScript",
            Dictionary::new().with("Names", Vec::<Object>::new()),
        )
    };
    assert_eq!(
        [
            refusal(&bytes, &|draft| validation(draft)
                .write(Reference::new(10), scripted())),
            refusal(&bytes, &|draft| validation(draft)
                .write(Reference::new(11), scripted())),
        ],
        [
            Some(OTHER_AT_LEVEL_ONE.to_owned()),
            Some(OTHER_AT_LEVEL_ONE.to_owned())
        ]
    );
}

/// Verifies: REQ-PDF-252. Technique: partition of what a new object is,
/// on a file certified at level 1 whose catalogue's `/OpenAction` refers
/// to object 50, which no revision holds. Oracle: an object written at a
/// number the document refers to is no new object: it changes the
/// document as the reference reads it, whatever the counter says.
#[test]
fn a_number_the_document_refers_to_is_no_new_object() {
    let bytes = certified_with(1, "/OpenAction 50 0 R");
    let answer = refusal(&bytes, &|draft| {
        let mut edit = validation(draft);
        let mut reference = edit.reserve().expect("a number");
        while reference.number < 50 {
            reference = edit.reserve().expect("a number");
        }
        assert_eq!(reference.number, 50, "the counter hands out 50");
        edit.write(
            reference,
            Dictionary::new()
                .with("S", "JavaScript")
                .with("JS", object::String::text("app.alert(1)")),
        );
    });
    assert_eq!(answer, Some(OTHER_AT_LEVEL_ONE.to_owned()));
}

/// Verifies: REQ-PDF-252. Technique: state-transition, a DSS saved and
/// then given back by a step taken before the save, on a document nothing
/// restricts and on one certified at level 1. Oracle: a document nothing
/// restricts permits every change; at level 1 a DSS is only added or
/// grown, never taken out, the session's own as any other.
#[test]
fn a_saved_dss_is_given_back_where_nothing_restricts_the_document() {
    let given_back = |bytes: &[u8]| {
        let mut draft = Draft::new(open(bytes));
        let opened = draft.step();
        validated(&mut draft);
        let prepared = draft.prepare(&REOPEN).expect("a DSS saved");
        draft.saved(prepared);
        draft.restore(opened).expect("its own step");
        draft
            .prepare(&REOPEN)
            .err()
            .map(|refused| refused.to_string())
    };
    assert_eq!(
        [
            given_back(&form_file("", "", &[])),
            given_back(&certified_form(1))
        ],
        [None, Some(OTHER_AT_LEVEL_ONE.to_owned())]
    );
}

/// Verifies: REQ-PDF-253. Technique: partition of the names a field is
/// read by, on a file a signature's lock of `Amount` (6) restricts: a
/// field `Alias` naming `Amount` among its kids, so that `Amount` is read
/// as `Alias.Amount` too; and of a new signature field, on a file
/// certified at level 2, that names `Form.Name` (7) among its kids.
/// Oracle: section 12.7.4.2, a field is each name it is read by, and a
/// lock of one holds it; a new signature field is a field of its own,
/// with no kids the form holds.
#[test]
fn a_field_is_asked_by_every_name_it_is_read_by() {
    let bytes = form_file(
        "",
        "4 0 R 6 0 R 7 0 R",
        &[
            "<< /FT /Sig /T (Approval) /V 5 0 R /Lock << /Action /Include /Fields [(Amount)] >> >>",
            "<< /Type /Sig >>",
            "<< /FT /Tx /T (Amount) >>",
            "<< /T (Alias) /Kids [6 0 R] >>",
        ],
    );
    let aliased = refusal(&bytes, &|draft| {
        draft
            .edit(Kind::FormValue(Arc::from("Alias.Amount")))
            .expect("no lock names Alias.Amount")
            .write(
                Reference::new(6),
                Dictionary::new()
                    .with("FT", "Tx")
                    .with("T", object::String::text("Amount"))
                    .with("V", object::String::text("0")),
            );
    });
    let adopted = refusal(&certified_form(2), &|draft| {
        let mut edit = draft
            .edit(Kind::Signature(None))
            .expect("level 2 permits signing");
        let field = edit
            .create(
                Dictionary::new()
                    .with("FT", "Sig")
                    .with("T", object::String::text("Witness"))
                    .with("Kids", vec![Object::Reference(Reference::new(7))]),
            )
            .expect("a number");
        add_field(&mut edit, field, None);
    });
    assert_eq!(
        (aliased, adopted),
        (
            Some(
                "changing the value of the form field \"Amount\" is not permitted: the signature in the field \"Approval\" locks it"
                    .to_owned()
            ),
            Some(
                "changing it beyond what a named kind of change writes is not permitted: the document's certification permits only filling in its form, instantiating page templates and signing"
                    .to_owned()
            ),
        )
    );
}

/// Verifies: REQ-PDF-252. Technique: partition of what a change of a
/// signed field's value writes, on a file certified at level 2 by the
/// signature (4) that is the value of its field `Author` (5): the field's
/// `/V` set to another signature, and the signature itself rewritten.
/// Oracle: Table 257, level 2 permits filling in the form and signing
/// an empty signature field; a signature made is no value to fill in.
#[test]
fn a_signed_field_s_value_is_kept() {
    let bytes = certified_form(2);
    let author = || Kind::FormValue(Arc::from("Author"));
    let answers = [
        refusal(&bytes, &|draft| {
            let mut edit = draft.edit(author()).expect("level 2 permits filling in");
            let value = edit.create(signature_value(false)).expect("a number");
            let mut field = now(&edit, Reference::new(5));
            field.set("V", value);
            edit.write(Reference::new(5), field);
        }),
        refusal(&bytes, &|draft| {
            draft
                .edit(author())
                .expect("level 2 permits filling in")
                .write(Reference::new(4), signature_value(false));
        }),
    ];
    let other = Some(
        "changing it beyond what a named kind of change writes is not permitted: the document's certification permits only filling in its form, instantiating page templates and signing"
            .to_owned(),
    );
    assert_eq!(answers, [other.clone(), other]);
}

/// Verifies: REQ-PDF-252. Technique: partition of a page template placed,
/// on a file certified at level 3 with a template `Sheet`: a copy of it,
/// a page that is none, and the count not grown by the page. Oracle:
/// section 12.7.7 and Table 257, a template instantiated is a page the
/// template is; another page, or a page tree that miscounts, is none.
#[test]
fn a_page_template_placed_is_a_copy_of_a_template() {
    let bytes = certified_form(3);
    let placed = |count: i64, extra: Option<(&str, Object)>| {
        let mut draft = Draft::new(open(&bytes));
        place_template(
            &mut draft.edit(Kind::PageTemplate).expect("level 3 permits it"),
            count,
            extra,
        );
        draft
            .prepare(&REOPEN)
            .err()
            .map(|refused| refused.to_string())
    };
    let other = Some(
        "changing it beyond what a named kind of change writes is not permitted: the document's certification permits only filling in its form, instantiating page templates, signing and annotations"
            .to_owned(),
    );
    assert_eq!(
        [
            placed(2, None),
            placed(2, Some(("Contents", Object::Reference(Reference::new(4))))),
            placed(3, None),
        ],
        [None, other.clone(), other]
    );
}

/// Verifies: REQ-PDF-257. Technique: example, the encryption dictionary
/// (4) rewritten as an arrangement by a user every bit grants. Oracle:
/// section 7.6.1, a change of the encryption is one of the protection,
/// the owner's alone, whatever it is made as.
#[test]
fn the_encryption_written_is_a_change_of_the_protection() {
    let bytes = encrypted(&[3, 4, 5, 6, 9, 11, 12]);
    let mut draft = Draft::new(open(&bytes));
    let sealed = now(&draft, Reference::new(4));
    draft
        .edit(Kind::Arrangement)
        .expect("bit 11 assembles")
        .write(Reference::new(4), sealed.with("P", -1_i64));
    assert!(matches!(
        draft.prepare(&REOPEN),
        Err(Refused::Forbidden(Forbidden::Access {
            kind: Kind::Protection
        }))
    ));
}

/// Verifies: REQ-PDF-253. Technique: partition of the objects of a locked
/// field (6), on a file a signature's lock of it alone restricts: its
/// value (7) and its appearance (8), each its own object, rewritten as
/// an annotation. Oracle: section 12.8.2.4, a lock holds the field's
/// value, wherever the file keeps it, and its appearance shows it.
#[test]
fn a_locked_field_s_value_and_appearance_are_held_wherever_they_are() {
    let bytes = form_file(
        "",
        "4 0 R 6 0 R",
        &[
            "<< /FT /Sig /T (Approval) /V 5 0 R /Lock << /Action /Include /Fields [(Amount)] >> >>",
            "<< /Type /Sig >>",
            "<< /FT /Tx /T (Amount) /V 7 0 R /AP << /N 8 0 R >> >>",
            "(100)",
            "<< /Length 4 >>\nstream\nq Q \nendstream",
        ],
    );
    let annotated = |number: u32, object: Indirect| {
        refusal(&bytes, &|draft| {
            draft
                .edit(Kind::Annotation)
                .expect("no level restricts annotations")
                .write(Reference::new(number), object.clone());
        })
    };
    let locked = Some(
        "changing the value of the form field \"Amount\" is not permitted: the signature in the field \"Approval\" locks it"
            .to_owned(),
    );
    assert_eq!(
        [
            annotated(
                7,
                Indirect::Object(Object::String(object::String::text("0")))
            ),
            annotated(
                8,
                Indirect::from(Stream::new(Dictionary::new(), b"0 g".to_vec()))
            ),
        ],
        [locked.clone(), locked]
    );
}

/// Verifies: REQ-PDF-257. Technique: partition of the page operations a
/// user whom bit 11 alone grants assembling makes: a page deleted and a
/// page inserted, in a document of two pages. Oracle: Table 22, bit 11
/// inserts and deletes pages; what an arrangement writes of the page tree
/// -- its kids, its count, each page's parent and the attributes it holds
/// as its own, the objects it no longer reaches -- is an arrangement.
#[test]
fn a_user_granted_assembly_alone_deletes_and_inserts_pages() {
    let bytes = sealed_pages(b"owner", &[11], 2);
    let plain = open(&form_file("", "", &[]));
    let saved = |operation: &dyn Fn(&mut Draft) -> Result<Vec<Loses>, Unperformed>| {
        let mut draft = Draft::new(open(&bytes));
        let performed = operation(&mut draft)
            .err()
            .map(|unperformed| unperformed.to_string());
        let prepared = draft
            .prepare(&REOPEN)
            .err()
            .map(|refused| refused.to_string());
        (performed, prepared)
    };
    assert_eq!(
        [
            saved(&|draft| pages::delete(draft, &[0])),
            saved(&|draft| pages::insert(draft, 1, Source::from(&plain), &[0])),
        ],
        [(None, None), (None, None)]
    );
}

/// Verifies: REQ-PDF-252. Technique: example. Oracle: a step is its own
/// draft's: another draft refuses it and stays as it was.
#[test]
fn a_step_of_another_draft_is_refused() {
    let mut unsigned = Draft::new(open(&form_file("", "", &[])));
    unsigned
        .edit(Kind::Arrangement)
        .expect("a document without a signature permits every change")
        .write(Reference::new(3), rotated_page());
    let mut certified = Draft::new(open(&certified_form(1)));
    assert_eq!(
        (certified.restore(unsigned.step()), certified.is_changed()),
        (Err(ForeignStep), false)
    );
}

/// Verifies: REQ-PDF-252. Technique: boundary values of the form's
/// width and of a field's name, each at its bound and past it. Oracle: a
/// form read in part may hide a signature, so it permits no change.
#[test]
fn a_form_wider_or_longer_named_than_it_is_read_permits_no_change() {
    let wide = |fields: usize| read(&form_file("", &"<< >> ".repeat(fields), &[])).overdeep;
    let named = |length: usize| {
        let name = "a".repeat(length);
        read(&form_file("", &format!("<< /T ({name}) >>"), &[])).overdeep
    };
    assert_eq!(
        [
            wide(MOST_FIELDS),
            wide(MOST_FIELDS + 1),
            named(LONGEST_NAME),
            named(LONGEST_NAME + 1),
        ],
        [false, true, false, true]
    );
}
