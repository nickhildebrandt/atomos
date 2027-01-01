// SPDX-License-Identifier: Apache-2.0

//! The changes atomos makes to the project's administrators and to its
//! recovery key (decision 0057, Q-384), written into the project's file by
//! the configuration editor (decision 0101).
//!
//! Each change is said as what it means -- a person listed, admitted,
//! renewed or removed; a recovery key made, used, replaced or vouched for
//! again -- and written at its canonical place among its block's keys, as
//! the reference orders them, in the file's own style, with everything
//! around it as it was. A command states which changes it makes, and signs
//! what they carry; how each is written is decided here, beside the schema
//! that reads it back, and nowhere else: one writer of the list, so that
//! moving the records elsewhere is one change (Q-491).
//!
//! What a change does not do is check that the file it makes reads as a
//! project: the caller reads it as one before it is written.

use atomos_cryptography::identity::Public as Seeded;
use atomos_vault::administrator::rights::Scope;
use atomos_vault::administrator::{Administrator, Appointment, Recovery, RecoveryUse, Sheet};
use atomos_yaml_edit::{
    self as edit, Document, Operation, Path, Placement, Scalar, Substitution, Value,
};

/// The keys of an administrator's entry, in the order the reference writes
/// them.
const ENTRY: [&str; 13] = [
    "name",
    "mail",
    "key",
    "created",
    "expires",
    "signing",
    "recipient",
    "login",
    "proof",
    "external",
    "rights",
    "admitted",
    "renewed",
];

/// The keys of the recovery key's block, in the order the reference writes
/// them.
const RECOVERY: [&str; 7] = [
    "key", "created", "scope", "made", "used", "rotated", "printed",
];

/// The keys of a use of the recovery key, in the order the reference writes
/// them.
const USE: [&str; 6] = [
    "on",
    "admitted",
    "fingerprint",
    "admission",
    "signature",
    "confirmed",
];

/// An administrator's admission (decision 0096): who admitted them, with
/// their signature, and -- where it is written anew -- the appointment it
/// vouches for.
#[derive(Debug, Clone, Copy)]
pub struct Admission<'a> {
    /// The administrator who admitted them.
    pub by: &'a str,
    /// Their signature, armoured as `ssh-keygen` writes one.
    pub signature: &'a str,
    /// The appointment written with it: their `external` and `rights` --
    /// none where the entry keeps the ones it has.
    pub appointment: Option<&'a Appointment>,
}

/// One change of the project's administrators or of its recovery key.
#[derive(Debug, Clone, Copy)]
pub enum Change<'a> {
    /// `entry`, a person at `mail`, at the end of the administrators' list
    /// -- the list begun at the file's end where there is none -- and,
    /// where `admission` is given, admitted.
    Listed {
        /// Their key's record.
        entry: &'a Administrator,
        /// Their mail address.
        mail: &'a str,
        /// The public halves of the keys their seed makes (decision 0452),
        /// with their key's proof that they are its holder's -- its
        /// signature, armoured as `ssh-keygen` writes one -- where they are
        /// known: an entry listed by its key alone has none.
        seeded: Option<(&'a Seeded, &'a str)>,
        /// Their admission, where they are admitted as they are listed.
        admission: Option<Admission<'a>>,
    },
    /// The administrator `name` admitted as `admission` says, in place of
    /// any admission before; their `external` and `rights` written anew
    /// where it names an appointment.
    Admitted {
        /// Whose entry.
        name: &'a str,
        /// The admission.
        admission: Admission<'a>,
    },
    /// The administrator `name` taken out of the list.
    Removed {
        /// Whose entry.
        name: &'a str,
    },
    /// The administrator `name`'s key renewed (Q-389): their entry naming
    /// `next`'s key and days, and `previous`, the key before, kept at the
    /// end of their `renewed` with `signature`, the key before's over
    /// `next`.
    Renewed {
        /// Whose entry.
        name: &'a str,
        /// The key before, and its days.
        previous: &'a Administrator,
        /// The key after, and its days.
        next: &'a Administrator,
        /// The key before's signature over the entry of the key after.
        signature: &'a str,
        /// The key after's proof that the keys of its holder's seed are
        /// theirs (decision 0452), in place of the key before's -- where
        /// the entry names them.
        proof: Option<&'a str>,
    },
    /// The administrator `name`'s `renewed` taken away: what an admission
    /// of their entry as it is now makes of the chain before it.
    Unchained {
        /// Whose entry.
        name: &'a str,
    },
    /// The recovery key `record` (Q-384), at the file's end, vouched for by
    /// `by` with `signature`.
    RecoveryMade {
        /// The key, and the day it was made.
        record: &'a Recovery,
        /// The administrator who vouched for it.
        by: &'a str,
        /// Their signature.
        signature: &'a str,
    },
    /// The recovery key vouched for by `by` with `signature`, in place of
    /// whoever vouched for it before.
    RecoveryVouched {
        /// The administrator who vouches for it.
        by: &'a str,
        /// Their signature.
        signature: &'a str,
    },
    /// `used`, a use of the recovery key, signed by it with `signature`, at
    /// the end of the block's `used` -- begun where there is none.
    RecoveryUsed {
        /// The use.
        used: &'a RecoveryUse,
        /// The recovery key's signature over it.
        signature: &'a str,
    },
    /// The recovery key `old` replaced, on `new`'s day, by `new`, which `by`
    /// vouched for with `signature`; `old` kept at the end of the block's
    /// `rotated`, covering `uses`, linked to `new` by `by`'s signature
    /// `link`.
    RecoveryRotated {
        /// The key replaced.
        old: &'a Recovery,
        /// The key replacing it.
        new: &'a Recovery,
        /// The administrator who replaced it.
        by: &'a str,
        /// Their signature vouching for `new`.
        signature: &'a str,
        /// How many uses of `old` were recorded.
        uses: usize,
        /// Their signature linking `old` to `new`.
        link: &'a str,
    },
    /// `printed`, a print of the recovery key's emergency sheet, by `by`
    /// with `signature`, at the end of the block's `printed` -- begun where
    /// there is none.
    SheetPrinted {
        /// What the sheet says, and the day.
        printed: &'a Sheet,
        /// The administrator who printed it.
        by: &'a str,
        /// Their signature over it.
        signature: &'a str,
    },
    /// The `index`th print of the emergency sheet, from nought, signed anew
    /// with `signature` by the administrator who printed it, their key
    /// renewed.
    PrintVouched {
        /// Which print.
        index: usize,
        /// Their signature over it, by their new key.
        signature: &'a str,
    },
    /// The `index`th replacement of the recovery key, from nought, signed
    /// anew by `by` with `signature`.
    RotationVouched {
        /// Which replacement.
        index: usize,
        /// The administrator who signs it.
        by: &'a str,
        /// Their signature.
        signature: &'a str,
    },
    /// The `index`th use of the recovery key, from nought, confirmed by
    /// `by`, `because`, with `signature`, in place of any confirmation
    /// before.
    UseConfirmed {
        /// Which use.
        index: usize,
        /// The administrator who confirms it.
        by: &'a str,
        /// Why the use was right, as they say it.
        because: &'a str,
        /// Their signature over the use and `because`.
        signature: &'a str,
    },
    /// The confirmation of the `index`th use, from nought, signed anew
    /// with `signature` by whoever confirmed it.
    ConfirmationSigned {
        /// Which use.
        index: usize,
        /// The signature.
        signature: &'a str,
    },
    /// The confirmation of the `index`th use, from nought, withdrawn.
    ConfirmationWithdrawn {
        /// Which use.
        index: usize,
    },
}

atomos_error::error! {
    /// Why a change could not be written.
    #[derive(Debug)]
    pub enum Error {
        /// The file is none the editor edits.
        #[error("reading the project's file to change it")]
        Unreadable(#[source] edit::Error),
        /// No administrator of that name is listed.
        #[error("the project's file lists nobody called {name:?}")]
        Unlisted {
            /// The name.
            name: String,
        },
        /// The file has no recovery key.
        #[error("the project's file has no recovery key")]
        NoRecoveryKey,
        /// The recovery key has no such use, or no such replacement.
        #[error("the project's recovery key has no {what} {index}, counted from nought")]
        Uncounted {
            /// "use" or "replacement".
            what: &'static str,
            /// The place asked for.
            index: usize,
        },
        /// A single value to be set is not written there.
        #[error("{whose} has no {key}")]
        Unwritten {
            /// Whose it is: "the entry of \"nick\"".
            whose: String,
            /// Its key.
            key: &'static str,
        },
        /// A value to be set is one a variable fills.
        #[error(
            "{whose}: its {key}, {path}, is filled by `{expression}`, and atomos never writes a \
             value over what a variable fills -- write the value there by hand, or change what the \
             variable says, and run this again"
        )]
        Substituted {
            /// Whose it is.
            whose: String,
            /// Its key.
            key: &'static str,
            /// Its path in the file.
            path: String,
            /// The expression that fills it.
            expression: String,
        },
        /// The editor refused the change.
        #[error(transparent)]
        Refused(edit::Error),
    }
}

/// `source`, the project's file, with every one of `changes` made, in
/// order.
///
/// # Errors
///
/// A file the editor does not edit; a change of an administrator it does
/// not list, of a recovery key it has not, or of a use or a replacement it
/// has not; a single value to be set that is not there or that a variable
/// fills; or a change the editor refuses.
pub fn changed(source: &str, changes: &[Change<'_>]) -> Result<String, Error> {
    let mut document = edit::read(source).map_err(Error::Unreadable)?;
    for change in changes {
        made(&mut document, change)?;
    }
    Ok(document.into_text())
}

/// `change` made in `document`.
fn made(document: &mut Document, change: &Change<'_>) -> Result<(), Error> {
    match *change {
        Change::Listed {
            entry,
            mail,
            seeded,
            admission,
        } => listed(document, (entry, mail, seeded), admission),
        Change::Admitted { name, admission } => admitted(document, name, admission),
        Change::Removed { name } => {
            let entry = entry_in(document, name)?;
            removed(document, entry)
        }
        Change::Renewed {
            name,
            previous,
            next,
            signature,
            proof,
        } => {
            renewed(document, name, (previous, next), signature)?;
            match proof {
                Some(proof) => put(
                    document,
                    &entry_in(document, name)?,
                    ("proof", armoured(proof)),
                    &ENTRY,
                ),
                None => Ok(()),
            }
        }
        Change::Unchained { name } => {
            let renewed = entry_in(document, name)?.key("renewed");
            removed_where_there(document, renewed)
        }
        Change::RecoveryMade {
            record,
            by,
            signature,
        } => recovery_made(document, record, (by, signature)),
        Change::RecoveryVouched { by, signature } => {
            let block = recovery_in(document)?;
            put(
                document,
                &block,
                ("made", vouching(by, signature)),
                &RECOVERY,
            )
        }
        Change::RecoveryUsed { used, signature } => recovery_used(document, used, signature),
        Change::SheetPrinted {
            printed,
            by,
            signature,
        } => sheet_printed(document, printed, (by, signature)),
        Change::PrintVouched { index, signature } => {
            let item = counted(document, "printed", index, "print")?;
            let whose = (&item, "a print of the emergency sheet");
            set(document, whose, "signature", armoured_text(signature))
        }
        Change::RecoveryRotated {
            old,
            new,
            by,
            signature,
            uses,
            link,
        } => rotated(document, (old, new), by, (signature, uses, link)),
        Change::RotationVouched {
            index,
            by,
            signature,
        } => {
            let item = counted(document, "rotated", index, "replacement")?;
            let whose = (&item, "a replacement of the recovery key");
            set(document, whose, "by", Scalar::Text(by.to_owned()))?;
            set(document, whose, "signature", armoured_text(signature))
        }
        Change::UseConfirmed {
            index,
            by,
            because,
            signature,
        } => confirmed(document, index, (by, because), signature),
        Change::ConfirmationSigned { index, signature } => {
            let confirmed = counted(document, "used", index, "use")?.key("confirmed");
            let whose = (&confirmed, "a confirmation of a use of the recovery key");
            set(document, whose, "signature", armoured_text(signature))
        }
        Change::ConfirmationWithdrawn { index } => {
            let confirmed = counted(document, "used", index, "use")?.key("confirmed");
            removed_where_there(document, confirmed)
        }
    }
}

/// The entry or item at `path` of `document` taken out.
fn removed(document: &mut Document, path: Path) -> Result<(), Error> {
    document
        .apply(&Operation::Remove { path })
        .map_err(Error::Refused)?;
    Ok(())
}

/// The entry or item at `path` of `document` taken out, where there is
/// one.
fn removed_where_there(document: &mut Document, path: Path) -> Result<(), Error> {
    if document.contains(&path) {
        removed(document, path)?;
    }
    Ok(())
}

/// A `recovery` block for `record` at the end of `document`, vouched for by
/// `by` with `signature`.
fn recovery_made(
    document: &mut Document,
    record: &Recovery,
    (by, signature): (&str, &str),
) -> Result<(), Error> {
    document
        .apply(&Operation::Insert {
            path: Path::root(),
            key: "recovery".to_owned(),
            value: Value::mapping(vec![
                ("key", Value::text(&record.key.to_string())),
                ("created", Value::plain(&record.created.to_string())),
                ("scope", Value::text(&record.scope)),
                ("made", vouching(by, signature)),
            ]),
            placement: Placement::Last,
        })
        .map_err(Error::Refused)?;
    Ok(())
}

/// `used`, with the recovery key's `signature`, at the end of `document`'s
/// recovery key's `used`.
fn recovery_used(
    document: &mut Document,
    used: &RecoveryUse,
    signature: &str,
) -> Result<(), Error> {
    let block = recovery_in(document)?;
    let item = Value::mapping(vec![
        ("on", Value::plain(&used.on.to_string())),
        ("admitted", Value::text(&used.admitted)),
        ("fingerprint", Value::text(&used.fingerprint)),
        ("admission", Value::text(&used.admission)),
        ("signature", armoured(signature)),
    ]);
    appended(document, &block, ("used", item), &RECOVERY)
}

/// `printed`, by `by` with `signature`, at the end of `document`'s recovery
/// key's `printed`: a domain or a root it does not say left out.
fn sheet_printed(
    document: &mut Document,
    printed: &Sheet,
    (by, signature): (&str, &str),
) -> Result<(), Error> {
    let block = recovery_in(document)?;
    let mut fields = vec![
        ("on", Value::plain(&printed.on.to_string())),
        ("by", Value::text(by)),
        ("key", Value::text(&printed.key)),
        ("name", Value::text(&printed.name)),
    ];
    fields.extend(
        printed
            .domain
            .as_deref()
            .map(|domain| ("domain", Value::text(domain))),
    );
    fields.extend(
        printed
            .root
            .as_deref()
            .map(|root| ("root", Value::text(root))),
    );
    fields.push(("signature", armoured(signature)));
    appended(
        document,
        &block,
        ("printed", Value::mapping(fields)),
        &RECOVERY,
    )
}

/// The `index`th use of `document`'s recovery key confirmed by `by`,
/// `because`, with `signature`.
fn confirmed(
    document: &mut Document,
    index: usize,
    (by, because): (&str, &str),
    signature: &str,
) -> Result<(), Error> {
    let used = counted(document, "used", index, "use")?;
    let confirmation = Value::mapping(vec![
        ("by", Value::text(by)),
        ("because", Value::text(because)),
        ("signature", armoured(signature)),
    ]);
    put(document, &used, ("confirmed", confirmation), &USE)
}

/// `entry`, its `mail` and the keys its seed makes, where `seeded` names
/// them, at the end of `document`'s administrators' list, admitted where
/// `admission` is given.
fn listed(
    document: &mut Document,
    (entry, mail, seeded): (&Administrator, &str, Option<(&Seeded, &str)>),
    admission: Option<Admission<'_>>,
) -> Result<(), Error> {
    let mut fields = vec![
        ("name", Value::text(&entry.name)),
        ("mail", Value::text(mail)),
        ("key", Value::text(&entry.key.to_string())),
        ("created", Value::plain(&entry.created.to_string())),
        ("expires", Value::plain(&entry.expires.to_string())),
    ];
    if let Some((seeded, proof)) = seeded {
        let [signing, recipient, login] = seeded.written();
        fields.extend([
            ("signing", Value::text(&signing)),
            ("recipient", Value::text(&recipient)),
            ("login", Value::text(&login)),
            ("proof", armoured(proof)),
        ]);
    }
    if let Some(admission) = admission {
        if let Some(appointment) = admission.appointment {
            fields.extend(appointed(appointment));
        }
        fields.push(("admitted", admitted_by(admission)));
    }
    document
        .appended(
            &Path::root(),
            ("administrators", Value::mapping(fields)),
            Placement::Last,
        )
        .map_err(Error::Refused)
}

/// The entry `name` of `document` admitted as `admission` says.
fn admitted(document: &mut Document, name: &str, admission: Admission<'_>) -> Result<(), Error> {
    let entry = entry_in(document, name)?;
    if let Some(appointment) = admission.appointment {
        // Staff are written without `external`: one there goes.
        let external = entry.clone().key("external");
        if !appointment.external && document.contains(&external) {
            document
                .apply(&Operation::Remove { path: external })
                .map_err(Error::Refused)?;
        }
        for field in appointed(appointment) {
            put(document, &entry, field, &ENTRY)?;
        }
    }
    put(
        document,
        &entry,
        ("admitted", admitted_by(admission)),
        &ENTRY,
    )
}

/// The entry `name` of `document` renewed from `previous` to `next`, with
/// `signature`.
fn renewed(
    document: &mut Document,
    name: &str,
    (previous, next): (&Administrator, &Administrator),
    signature: &str,
) -> Result<(), Error> {
    let entry = entry_in(document, name)?;
    let whose = format!("the entry of {name:?}");
    let whose = (&entry, whose.as_str());
    set(document, whose, "key", Scalar::Text(next.key.to_string()))?;
    set(
        document,
        whose,
        "created",
        Scalar::Plain(next.created.to_string()),
    )?;
    set(
        document,
        whose,
        "expires",
        Scalar::Plain(next.expires.to_string()),
    )?;
    let renewal = Value::mapping(vec![
        ("key", Value::text(&previous.key.to_string())),
        ("created", Value::plain(&previous.created.to_string())),
        ("expires", Value::plain(&previous.expires.to_string())),
        ("signature", armoured(signature)),
    ]);
    appended(document, &entry, ("renewed", renewal), &ENTRY)
}

/// `document`'s recovery key `old` replaced by `new`, by `by`.
fn rotated(
    document: &mut Document,
    (old, new): (&Recovery, &Recovery),
    by: &str,
    (signature, uses, link): (&str, usize, &str),
) -> Result<(), Error> {
    let block = recovery_in(document)?;
    let whose = (&block, "the project's recovery key");
    set(document, whose, "key", Scalar::Text(new.key.to_string()))?;
    set(
        document,
        whose,
        "created",
        Scalar::Plain(new.created.to_string()),
    )?;
    set(document, whose, "scope", Scalar::Text(new.scope.clone()))?;
    let item = Value::mapping(vec![
        ("key", Value::text(&old.key.to_string())),
        ("created", Value::plain(&old.created.to_string())),
        ("scope", Value::text(&old.scope)),
        ("replaced", Value::plain(&new.created.to_string())),
        ("uses", Value::plain(&uses.to_string())),
        ("by", Value::text(by)),
        ("signature", armoured(link)),
    ]);
    appended(document, &block, ("rotated", item), &RECOVERY)?;
    put(
        document,
        &block,
        ("made", vouching(by, signature)),
        &RECOVERY,
    )
}

/// `appointment`'s `external` -- written only for one who is -- and
/// `rights`, each a field of an administrator's entry as the project's file
/// writes it.
fn appointed(appointment: &Appointment) -> Vec<(&'static str, Value)> {
    let mut fields = Vec::new();
    if appointment.external {
        fields.push(("external", Value::plain("true")));
    }
    let rights = appointment
        .rights
        .iter()
        .map(|grant| {
            let mut granted = vec![("right", Value::text(grant.right.word()))];
            match &grant.scope {
                Scope::Project => {}
                Scope::Machines(names) => granted.push(("machines", names_of(names))),
                Scope::Sites(names) => granted.push(("sites", names_of(names))),
            }
            Value::mapping(granted)
        })
        .collect();
    fields.push(("rights", Value::Sequence(rights)));
    fields
}

/// The machines or sites a right is held on, as a list.
fn names_of(names: &std::collections::BTreeSet<String>) -> Value {
    Value::Sequence(names.iter().map(|name| Value::text(name)).collect())
}

/// An admission's block: who admitted, and the signature.
fn admitted_by(admission: Admission<'_>) -> Value {
    Value::mapping(vec![
        ("by", Value::text(admission.by)),
        ("signature", armoured(admission.signature)),
    ])
}

/// Who vouched for a recovery key: `by`, with `signature`.
fn vouching(by: &str, signature: &str) -> Value {
    Value::mapping(vec![
        ("by", Value::text(by)),
        ("signature", armoured(signature)),
    ])
}

/// An armoured signature, as `ssh-keygen` writes one -- its last line ended
/// by a line break -- and so a literal block, `|`, as the reference shows
/// it: the signature's reader passes over the white space around its lines.
fn armoured(signature: &str) -> Value {
    Value::Scalar(armoured_text(signature))
}

/// [`armoured`], as a single value.
fn armoured_text(signature: &str) -> Scalar {
    if signature.ends_with('\n') {
        Scalar::Text(signature.to_owned())
    } else {
        Scalar::Text(format!("{signature}\n"))
    }
}

/// The entry of the administrator `name` in `document`.
fn entry_in(document: &Document, name: &str) -> Result<Path, Error> {
    let entry = Path::root().key("administrators").item("name", name);
    if document.contains(&entry) {
        return Ok(entry);
    }
    Err(Error::Unlisted {
        name: name.to_owned(),
    })
}

/// The recovery key's block in `document`.
fn recovery_in(document: &Document) -> Result<Path, Error> {
    let block = Path::root().key("recovery");
    if document.contains(&block) {
        return Ok(block);
    }
    Err(Error::NoRecoveryKey)
}

/// The `index`th item of the recovery key's list `key`, a `what`.
fn counted(
    document: &Document,
    key: &str,
    index: usize,
    what: &'static str,
) -> Result<Path, Error> {
    let item = recovery_in(document)?.key(key).index(index);
    if document.contains(&item) {
        return Ok(item);
    }
    Err(Error::Uncounted { what, index })
}

/// The entry `key: value` of the mapping at `at`, in place of the one there,
/// at its canonical place among `order`.
fn put(
    document: &mut Document,
    at: &Path,
    entry: (&str, Value),
    order: &[&str],
) -> Result<(), Error> {
    document
        .put(at, entry, ordered(order))
        .map_err(Error::Refused)
}

/// `value` at the end of the list `key` of the mapping at `at`, the list
/// begun at its canonical place among `order` where there is none.
fn appended(
    document: &mut Document,
    at: &Path,
    item: (&str, Value),
    order: &[&str],
) -> Result<(), Error> {
    document
        .appended(at, item, ordered(order))
        .map_err(Error::Refused)
}

/// The placement of a key among `order`, its mapping's keys in their
/// canonical order.
fn ordered(order: &[&str]) -> Placement {
    Placement::Ordered(order.iter().map(|key| (*key).to_owned()).collect())
}

/// The single value `key` of the mapping at `at`, `whose` it is, set to
/// `value` -- never one a variable fills.
fn set(
    document: &mut Document,
    (at, whose): (&Path, &str),
    key: &'static str,
    value: Scalar,
) -> Result<(), Error> {
    let path = at.clone().key(key);
    if !document.contains(&path) {
        return Err(Error::Unwritten {
            whose: whose.to_owned(),
            key,
        });
    }
    match document.apply(&Operation::Set {
        path,
        value,
        substitution: Substitution::Kept,
    }) {
        Ok(_) => Ok(()),
        Err(edit::Error::Substituted { path, expression }) => Err(Error::Substituted {
            whose: whose.to_owned(),
            key,
            path,
            expression,
        }),
        Err(error) => Err(Error::Refused(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use atomos_cryptography::identity::Public as Seeded;
    use atomos_vault::administrator::rights::Grants;
    use atomos_vault::administrator::seed::Seed;
    use atomos_vault::administrator::{
        Administrator, Appointment, PrivateKey, Recovery, RecoveryUse, Sheet,
    };
    use atomos_yaml_edit::Value;

    use super::{Admission, Change, Error, appointed, changed};

    const PROJECT: &str = "name: office\n# the machines\nmachines:\n  - name: gw\n";

    fn entry(name: &str) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: PrivateKey::generate()
                .and_then(|key| key.public())
                .expect("a key"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        }
    }

    fn record(created: &str, scope: &str) -> Recovery {
        Recovery {
            key: PrivateKey::generate()
                .and_then(|key| key.public())
                .expect("a key"),
            created: created.parse().expect("a day"),
            scope: scope.to_owned(),
        }
    }

    /// The public halves of one seed's keys, made once: a composite key is
    /// dear to make. A seed whose recipient key's base64 begins with a
    /// letter, so that the editor writes each key plain, as
    /// [`seeded_lines`] does: one beginning with a digit or `+` would read
    /// as a number and is quoted.
    fn seeded() -> &'static Seeded {
        static SEEDED: OnceLock<Seeded> = OnceLock::new();
        SEEDED.get_or_init(|| {
            std::iter::repeat_with(|| {
                Seed::generate()
                    .expect("a seed")
                    .identity()
                    .and_then(|identity| identity.public())
                    .expect("its keys")
            })
            .find(|keys| keys.written()[1].starts_with(|first: char| first.is_ascii_alphabetic()))
            .expect("a seed of them")
        })
    }

    /// The lines of [`seeded`]'s keys in an entry indented by `indent`,
    /// with their proof, [`PROOF`].
    fn seeded_lines(indent: &str) -> String {
        let [signing, recipient, login] = seeded().written();
        format!(
            "{indent}signing: {signing}\n{indent}recipient: {recipient}\n{indent}login: \
             {login}\n{indent}proof: |\n{indent}  {PROOF}\n"
        )
    }

    /// What stands for a proof of [`seeded`]'s keys: the editor writes a
    /// signature as it is given.
    const PROOF: &str = "PROOF";

    /// An owner's appointment.
    fn owner() -> Appointment {
        Appointment::owner("nick@example.org")
    }

    /// `source` with `entry` listed at `mail`, admitted where `admission`
    /// says.
    fn listed(
        source: &str,
        (entry, mail): (&Administrator, &str),
        admission: Option<Admission<'_>>,
    ) -> Result<String, Error> {
        changed(
            source,
            &[Change::Listed {
                entry,
                mail,
                seeded: Some((seeded(), PROOF)),
                admission,
            }],
        )
    }

    /// `source` with `name` admitted by `by` with `signature`, appointed
    /// anew where `appointment` is given.
    fn admitted(
        source: &str,
        name: &str,
        (by, signature): (&str, &str),
        appointment: Option<&Appointment>,
    ) -> Result<String, Error> {
        changed(
            source,
            &[Change::Admitted {
                name,
                admission: Admission {
                    by,
                    signature,
                    appointment,
                },
            }],
        )
    }

    /// `source` with `name` renewed from `previous` to `next`.
    fn renewed(
        source: &str,
        name: &str,
        (previous, next): (&Administrator, &Administrator),
        signature: &str,
    ) -> Result<String, Error> {
        changed(
            source,
            &[Change::Renewed {
                name,
                previous,
                next,
                signature,
                proof: None,
            }],
        )
    }

    /// Verifies: decision 0101, decision 0057. Technique: scenario. Oracle: specification.
    /// Specification-based tests of a listing, against the reference's
    /// layout (decision 0101): the list begun at the file's end in two
    /// spaces, continued in the file's own indent, an admission written
    /// with its appointment, `[]` made a block, and a file the editor does
    /// not edit refused.
    #[test]
    fn a_list_is_begun_at_the_end_and_continued_in_its_own_indent() {
        let nick = entry("nick");
        let first = listed(PROJECT, (&nick, "nick@example.org"), None).expect("listed");
        assert!(
            first.starts_with(PROJECT) && first.contains("\n\nadministrators:\n  - name: nick\n"),
            "{first}"
        );
        // Listed by its key alone: no keys of a seed, and no proof.
        let bare = changed(
            PROJECT,
            &[Change::Listed {
                entry: &nick,
                mail: "nick@example.org",
                seeded: None,
                admission: None,
            }],
        )
        .expect("listed");
        assert!(
            bare.ends_with(&format!("    expires: {}\n", nick.expires))
                && !bare.contains("signing:")
                && !bare.contains("proof:"),
            "{bare}"
        );
        let other = "administrators:\n- name: anna\n  key: k\n\n# after\nmachines: []\n";
        let appointment = owner();
        let second = listed(
            other,
            (&nick, "nick@example.org"),
            Some(Admission {
                by: "nick",
                signature: "SIGNED\n",
                appointment: Some(&appointment),
            }),
        )
        .expect("listed");
        // Its rights listed in the file's own style: the dashes at the
        // key's indent, as its administrators' list writes them; the keys
        // its seed makes after its days.
        assert_eq!(
            second,
            format!(
                "administrators:\n- name: anna\n  key: k\n- name: nick\n  mail: \
                 nick@example.org\n  key: {}\n  created: 2026-12-12\n  expires: 2027-12-12\n{}  \
                 rights:\n  - right: full\n  admitted:\n    by: nick\n    signature: \
                 |\n      SIGNED\n\n# after\nmachines: []\n",
                nick.key,
                seeded_lines("  ")
            )
        );
        // An empty list written `[]` becomes a block: an entry does not fit
        // on its line.
        let empty =
            listed("administrators: []\n", (&nick, "nick@example.org"), None).expect("listed");
        assert!(
            empty.starts_with("administrators:\n  - name: nick\n"),
            "{empty}"
        );
        // A file the editor does not edit is said.
        assert!(matches!(
            listed("a: &x 1\n", (&nick, "nick@example.org"), None),
            Err(Error::Unreadable(_))
        ));
    }

    /// Verifies: decision 0101, decision 0096. Technique: state transition. Oracle: specification.
    /// State transitions of an entry: listed, admitted, appointed anew as
    /// an external and back as staff, admitted again by another, removed;
    /// each written at its canonical place among the entry's keys (the
    /// reference's order), blank lines kept, and an entry that is not there
    /// refused by name.
    #[test]
    fn an_admission_replaces_the_one_before_and_an_entry_is_removed_whole() {
        let nick = entry("nick");
        let anna = entry("anna");
        let appointment = owner();
        let source = listed(
            &listed(
                PROJECT,
                (&nick, "nick@example.org"),
                Some(Admission {
                    by: "nick",
                    signature: "ONE\nTWO\n",
                    appointment: Some(&appointment),
                }),
            )
            .expect("listed"),
            (&anna, "anna@example.org"),
            None,
        )
        .expect("listed");
        let admitted_once = admitted(&source, "anna", ("nick", "THREE\n"), None).expect("admitted");
        assert!(
            admitted_once.ends_with(&format!(
                "    expires: 2027-12-12\n{}    admitted:\n      by: nick\n      signature: \
                 |\n        THREE\n",
                seeded_lines("    ")
            )),
            "{admitted_once}"
        );
        // Appointed anew: the rights and staff said again, the admission
        // after them.
        let external = Appointment {
            external: true,
            ..owner()
        };
        let appointed = admitted(&admitted_once, "anna", ("nick", "SEVEN\n"), Some(&external))
            .expect("appointed");
        assert!(
            appointed.ends_with(&format!(
                "    expires: 2027-12-12\n{}    external: true\n    rights:\n      - right: \
                 full\n    admitted:\n      by: nick\n      signature: |\n        SEVEN\n",
                seeded_lines("    ")
            )),
            "{appointed}"
        );
        let staff =
            admitted(&appointed, "anna", ("nick", "EIGHT\n"), Some(&owner())).expect("appointed");
        assert!(
            !staff.contains("external") && staff.matches("rights:").count() == 2,
            "{staff}"
        );
        let again = admitted(&admitted_once, "nick", ("anna", "FOUR\n"), None).expect("admitted");
        // The admission before is gone by its own lines, its signature's
        // two among them; a key's random letters may hold the same word.
        assert!(
            !again
                .lines()
                .any(|line| ["ONE", "TWO"].contains(&line.trim()))
                && again.contains("      by: anna\n      signature: |\n        FOUR\n"),
            "{again}"
        );
        let removed = changed(&again, &[Change::Removed { name: "nick" }]).expect("removed");
        assert!(
            !removed.contains("name: nick") && removed.contains("name: anna"),
            "{removed}"
        );
        assert!(removed.starts_with(PROJECT), "{removed}");
        assert!(matches!(
            admitted(PROJECT, "anna", ("nick", "X"), None),
            Err(Error::Unlisted { name }) if name == "anna"
        ));
        assert!(admitted(&source, "nobody", ("nick", "X"), None).is_err());
        // A blank line after an admission stays where it was, before the
        // next entry.
        let spaced = source.replace("TWO\n", "TWO\n\n");
        let again = admitted(&spaced, "nick", ("nick", "FIVE\n"), None).expect("admitted");
        assert!(again.contains("FIVE\n\n  - name: anna"), "{again}");
        // An admission lands in its place among the entry's keys: before
        // `renewed`, after `key` where the days are not written.
        let gap = "administrators:\n  - name: anna\n    key: k\n\n  - name: bert\n";
        assert_eq!(
            admitted(gap, "anna", ("nick", "SIX\n"), None).expect("admitted"),
            "administrators:\n  - name: anna\n    key: k\n    admitted:\n      by: nick\n      \
             signature: |\n        SIX\n\n  - name: bert\n"
        );
        let with_renewals = "administrators:\n  - name: anna\n    renewed: []\n";
        assert!(
            admitted(with_renewals, "anna", ("nick", "SEVEN\n"), None)
                .expect("admitted")
                .contains("        SEVEN\n    renewed: []\n")
        );
        // A file ending in a blank line is begun a list after it.
        let after_blank =
            listed("name: office\n\n", (&anna, "anna@example.org"), None).expect("listed");
        assert!(
            after_blank.starts_with("name: office\n\nadministrators:\n"),
            "{after_blank}"
        );
        assert!(changed(&removed, &[Change::Removed { name: "nick" }]).is_err());
    }

    /// Verifies: decision 0101, decision 0060. Technique: state transition. Oracle: specification.
    /// State transitions of a key's renewals (Q-389): renewed once, the key
    /// before kept under `renewed`; again, at that list's end; the chain
    /// taken away on an admission of the entry as it is now, idempotently;
    /// blank lines kept; a missing entry or field refused by name.
    #[test]
    fn a_renewal_names_the_new_key_and_keeps_the_old_under_renewed() {
        let nick = entry("nick");
        let anna = entry("anna");
        let appointment = owner();
        let source = listed(
            &listed(
                PROJECT,
                (&nick, "nick@example.org"),
                Some(Admission {
                    by: "nick",
                    signature: "ONE\n",
                    appointment: Some(&appointment),
                }),
            )
            .expect("listed"),
            (&anna, "anna@example.org"),
            Some(Admission {
                by: "nick",
                signature: "TWO\n",
                appointment: Some(&appointment),
            }),
        )
        .expect("listed");
        let next = Administrator {
            created: "2027-12-01".parse().expect("a day"),
            expires: "2028-12-01".parse().expect("a day"),
            ..entry("nick")
        };
        let once = renewed(&source, "nick", (&nick, &next), "THREE\n").expect("renewed");
        assert!(
            once.contains(&format!(
                "  - name: nick\n    mail: nick@example.org\n    key: {}\n    created: \
                 2027-12-01\n    expires: 2028-12-01\n{}    rights:\n      - right: full\n    \
                 admitted:\n      by: nick\n      signature: |\n        ONE\n    renewed:\n      \
                 - key: {}\n        created: 2026-12-12\n        expires: 2027-12-12\n        \
                 signature: |\n          THREE\n  - name: anna\n",
                next.key,
                seeded_lines("    "),
                nick.key
            )),
            "{once}"
        );
        // Renewed again: the key before goes at the end of the same list,
        // before what follows the entry.
        let third = Administrator {
            created: "2028-11-20".parse().expect("a day"),
            ..entry("nick")
        };
        let again = renewed(&once, "nick", (&next, &third), "FOUR\n").expect("again");
        assert!(
            again.contains(&format!(
                "          THREE\n      - key: {}\n        created: 2027-12-01\n        \
                 expires: 2028-12-01\n        signature: |\n          FOUR\n  - name: anna\n",
                next.key
            )),
            "{again}"
        );
        // Renewed with the next key's proof of the seed's keys: in place of
        // the key before's, where it stood.
        let proven = changed(
            &once,
            &[Change::Renewed {
                name: "nick",
                previous: &next,
                next: &third,
                signature: "FOUR\n",
                proof: Some("FIVE"),
            }],
        )
        .expect("renewed");
        assert!(
            proven.contains(&format!(
                "    login: {}\n    proof: |\n      FIVE\n    rights:\n",
                seeded().written()[2]
            )) && !proven[..proven.find("  - name: anna").expect("anna")].contains(PROOF),
            "{proven}"
        );
        // A blank line after an entry renewed the first time stays after it.
        let gap = source.replace("  - name: anna", "\n  - name: anna");
        let first = renewed(&gap, "nick", (&nick, &next), "THREE\n").expect("renewed");
        assert!(first.contains("THREE\n\n  - name: anna"), "{first}");
        // A blank line after the list stays after it.
        let spaced = once.replace("  - name: anna", "\n  - name: anna");
        let again = renewed(&spaced, "nick", (&next, &third), "FOUR\n").expect("again");
        assert!(again.contains("FOUR\n\n  - name: anna"), "{again}");
        // An entry the list does not have, or one missing a field.
        assert!(renewed(&source, "nobody", (&nick, &next), "X").is_err());
        assert!(renewed(PROJECT, "nick", (&nick, &next), "X").is_err());
        let keyless = source.replace(&format!("    key: {}\n", nick.key), "");
        assert!(matches!(
            renewed(&keyless, "nick", (&nick, &next), "X"),
            Err(Error::Unwritten { key: "key", .. })
        ));

        // Admitted again as it is now, the chain goes; one without it stays.
        let unchained = |source: &str, name| changed(source, &[Change::Unchained { name }]);
        let flat = unchained(&once, "nick").expect("flattened");
        assert!(
            !flat.contains("renewed:") && flat.contains("  - name: anna"),
            "{flat}"
        );
        assert_eq!(unchained(&flat, "nick").expect("as it was"), flat);
        assert!(unchained(&flat, "nobody").is_err());
        assert!(unchained(PROJECT, "nick").is_err());
    }

    /// Verifies: decision 0101. Technique: partition. Oracle: specification.
    /// An admission that names no appointment writes the admission alone,
    /// listed or admitted anew: the entry keeps whatever rights it has, and
    /// none are written for it.
    #[test]
    fn an_admission_without_an_appointment_writes_the_admission_alone() {
        let nick = entry("nick");
        let listed_once = listed(
            PROJECT,
            (&nick, "nick@example.org"),
            Some(Admission {
                by: "nick",
                signature: "ONE\n",
                appointment: None,
            }),
        )
        .expect("listed");
        assert!(
            listed_once.ends_with(&format!(
                "    expires: 2027-12-12\n{}    admitted:\n      by: nick\n      signature: \
                 |\n        ONE\n",
                seeded_lines("    ")
            )) && !listed_once.contains("rights:"),
            "{listed_once}"
        );
    }

    /// Verifies: decision 0101. Technique: error guessing. Oracle:
    /// specification. A value to be set where the file holds a mapping is
    /// refused by the editor, said as its own refusal, and no file is given
    /// back.
    #[test]
    fn a_value_set_where_the_file_holds_a_mapping_is_the_editor_s_refusal() {
        let source = "administrators:\n  - name: nick\n    key:\n      a: b\n    created: \
                      2026-12-12\n    expires: 2027-12-12\n";
        let nick = entry("nick");
        assert!(matches!(
            renewed(source, "nick", (&nick, &nick), "X"),
            Err(Error::Refused(_))
        ));
    }

    /// Verifies: decision 0101. Technique: example. Oracle: specification.
    /// A value `${name}` fills is the variable's (decision 0282 T2) and is
    /// never set (the explicit-choices design §2.5): the refusal names whose it is, the key, the path and the
    /// expression, and the file is left as it was.
    #[test]
    fn a_value_a_variable_fills_is_never_written_over() {
        let source = "administrators:\n  - name: nick\n    key: \"${nick-key}\"\n    \
                      created: 2026-12-12\n    expires: 2027-12-12\n";
        let nick = entry("nick");
        let refused = renewed(source, "nick", (&nick, &nick), "X").expect_err("filled");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "the entry of \"nick\": its key, administrators[name=nick].key, is filled by \
                 `${nick-key}`"
            ),
            "{said}"
        );
    }

    /// Verifies: decision 0101, decision 0057. Technique: scenario. Oracle: specification.
    /// Specification-based tests of the recovery key's block (Q-384): made
    /// at the file's end, vouched for again in place with what follows kept,
    /// a file without one refused, and a second refused as the reader
    /// would refuse it.
    #[test]
    fn a_recovery_key_is_written_at_the_end_and_vouched_for_again_in_place() {
        let first = record("2026-12-12", "office");
        let made = |source: &str, by, signature| {
            changed(
                source,
                &[Change::RecoveryMade {
                    record: &first,
                    by,
                    signature,
                }],
            )
        };
        let vouched = |source: &str, by, signature| {
            changed(source, &[Change::RecoveryVouched { by, signature }])
        };
        let written = made(PROJECT, "ada", "ONE\nTWO\n").expect("written");
        assert_eq!(
            written,
            format!(
                "{PROJECT}\nrecovery:\n  key: {}\n  created: 2026-12-12\n  scope: office\n  \
                 made:\n    by: ada\n    signature: |\n      ONE\n      TWO\n",
                first.key
            )
        );
        let again = vouched(&written, "bert", "THREE\n").expect("vouched for");
        assert!(
            again.ends_with("  made:\n    by: bert\n    signature: |\n      THREE\n"),
            "{again}"
        );
        // A block followed by another keeps what follows, and the blank line
        // and the comment before it.
        let followed = format!("{written}\n# after\nsites: []\n");
        let again = vouched(&followed, "bert", "THREE\n").expect("vouched for");
        assert!(
            again.ends_with("      THREE\n\n# after\nsites: []\n"),
            "{again}"
        );
        assert!(matches!(
            vouched(PROJECT, "bert", "X"),
            Err(Error::NoRecoveryKey)
        ));
        // A file that ends in a blank line gets no second one.
        let blank = made("name: office\n\n", "ada", "ONE\n").expect("written");
        assert!(blank.starts_with("name: office\n\nrecovery:\n"), "{blank}");
        // A second recovery key is refused, as the reader would refuse it.
        assert!(made("recovery: []\n", "ada", "ONE\n").is_err());
    }

    /// Verifies: decision 0101, decision 0057. Technique: state transition. Oracle: specification.
    /// State transitions of the recovery key's uses: recorded at the end
    /// of `used`, begun where there is none, before a field after it;
    /// confirmed in the use's own record, a reason quoted where it would
    /// not read as text; a use that is not there refused by its place.
    #[test]
    fn a_use_is_recorded_at_the_end_of_used_begun_where_there_is_none() {
        let first = record("2026-12-12", "office");
        let written = changed(
            PROJECT,
            &[Change::RecoveryMade {
                record: &first,
                by: "ada",
                signature: "ONE\n",
            }],
        )
        .expect("written");
        let used = RecoveryUse {
            on: "2027-03-01".parse().expect("a day"),
            admitted: "bert".to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
            admission: "SHA256:def".to_owned(),
        };
        let recorded = |source: &str, signature| {
            changed(
                source,
                &[Change::RecoveryUsed {
                    used: &used,
                    signature,
                }],
            )
        };
        let confirmed = |source: &str, index, (by, because)| {
            changed(
                source,
                &[Change::UseConfirmed {
                    index,
                    by,
                    because,
                    signature: "ACK\n",
                }],
            )
        };
        let once = recorded(&written, "USED\n").expect("recorded");
        assert!(
            once.ends_with(
                "  used:\n    - on: 2027-03-01\n      admitted: bert\n      fingerprint: \
                 SHA256:abc\n      admission: SHA256:def\n      signature: |\n        USED\n"
            ),
            "{once}"
        );
        let twice = recorded(&once, "AGAIN\n").expect("recorded");
        assert!(
            twice.ends_with(
                "        USED\n    - on: 2027-03-01\n      admitted: bert\n      \
                 fingerprint: SHA256:abc\n      admission: SHA256:def\n      \
                 signature: |\n        AGAIN\n"
            ),
            "{twice}"
        );
        // Confirmed, in the use's own record; a reason that reads as
        // text written plain, one that would not quoted.
        let first_confirmed = confirmed(&twice, 0, ("carl", "it's right")).expect("confirmed");
        assert!(
            first_confirmed.contains(
                "        USED\n      confirmed:\n        by: carl\n        because: it's \
                 right\n        signature: |\n          ACK\n    - on:"
            ),
            "{first_confirmed}"
        );
        let quoted = confirmed(&twice, 1, ("carl", "yes: really")).expect("confirmed");
        assert!(quoted.contains("because: 'yes: really'"), "{quoted}");
        assert!(matches!(
            confirmed(&twice, 2, ("carl", "x")),
            Err(Error::Uncounted {
                what: "use",
                index: 2
            })
        ));
        assert!(confirmed(PROJECT, 0, ("carl", "x")).is_err());
        assert_eq!(twice.matches("used:").count(), 1);
        // A use is recorded at the end of `used`, before a field after it.
        let spaced = format!("{once}\n  rotated:\n    - key: k\n");
        let after = recorded(&spaced, "AGAIN\n").expect("recorded");
        assert!(
            after.ends_with("        AGAIN\n\n  rotated:\n    - key: k\n"),
            "{after}"
        );
        assert!(recorded(PROJECT, "X").is_err());
    }

    /// Verifies: decision 0101, decision 0057. Technique: state transition. Oracle: specification.
    /// State transitions of a confirmation: signed anew in place by
    /// whoever gave it, withdrawn whole, withdrawing none a no-change, and
    /// signing one that is not there refused.
    #[test]
    fn a_confirmation_is_signed_anew_in_place_or_withdrawn() {
        let first = record("2026-12-12", "office");
        let used = RecoveryUse {
            on: "2027-03-01".parse().expect("a day"),
            admitted: "bert".to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
            admission: "SHA256:def".to_owned(),
        };
        let twice = changed(
            PROJECT,
            &[
                Change::RecoveryMade {
                    record: &first,
                    by: "ada",
                    signature: "ONE\n",
                },
                Change::RecoveryUsed {
                    used: &used,
                    signature: "USED\n",
                },
                Change::RecoveryUsed {
                    used: &used,
                    signature: "AGAIN\n",
                },
            ],
        )
        .expect("recorded");
        let first_confirmed = changed(
            &twice,
            &[Change::UseConfirmed {
                index: 0,
                by: "carl",
                because: "it's right",
                signature: "ACK\n",
            }],
        )
        .expect("confirmed");
        // Signed anew in place by whoever confirmed it, or withdrawn.
        let signed = changed(
            &first_confirmed,
            &[Change::ConfirmationSigned {
                index: 0,
                signature: "RENEWED\n",
            }],
        )
        .expect("signed anew");
        assert_eq!(signed, first_confirmed.replace("ACK\n", "RENEWED\n"));
        let withdrawn = changed(
            &first_confirmed,
            &[Change::ConfirmationWithdrawn { index: 0 }],
        )
        .expect("withdrawn");
        assert_eq!(withdrawn, twice);
        assert_eq!(
            changed(&twice, &[Change::ConfirmationWithdrawn { index: 0 }])
                .expect("none to withdraw"),
            twice
        );
        assert!(
            changed(
                &twice,
                &[Change::ConfirmationSigned {
                    index: 0,
                    signature: "X",
                }],
            )
            .is_err()
        );
    }

    /// Verifies: decision 0101, decision 0057. Technique: state transition. Oracle: specification.
    /// State transitions of the recovery key's replacements: the new key
    /// named and vouched for, the old kept at the end of `rotated`; a
    /// replacement signed anew in place; a block or field that is not there
    /// refused by name.
    #[test]
    fn a_key_rotated_names_the_new_and_keeps_the_old_under_rotated() {
        let old = record("2026-06-01", "office");
        // The project renamed between the two: each key keeps the scope it
        // was derived under.
        let new = record("2026-12-12", "home");
        let third = record("2026-12-20", "home");
        let rotated = |source: &str, (old, new), by, (signature, uses)| {
            changed(
                source,
                &[Change::RecoveryRotated {
                    old,
                    new,
                    by,
                    signature,
                    uses,
                    link: "LINK\n",
                }],
            )
        };
        let written = changed(
            PROJECT,
            &[Change::RecoveryMade {
                record: &old,
                by: "ada",
                signature: "ONE\n",
            }],
        )
        .expect("written");
        let once = rotated(&written, (&old, &new), "bert", ("TWO\n", 0)).expect("rotated");
        assert!(
            once.contains(&format!(
                "recovery:\n  key: {}\n  created: 2026-12-12\n  scope: home\n  made:\n    by: \
                 bert\n    signature: |\n      TWO\n  rotated:\n    - key: {}\n      created: \
                 2026-06-01\n      scope: office\n      replaced: 2026-12-12\n      uses: 0\n      \
                 by: bert\n      signature: |\n        LINK\n",
                new.key, old.key
            )),
            "{once}"
        );
        let again = rotated(&once, (&new, &third), "ada", ("THREE\n", 2)).expect("rotated");
        assert_eq!(again.matches("rotated:").count(), 1);
        assert!(
            again.contains(&format!(
                "        LINK\n    - key: {}\n      created: 2026-12-12\n      scope: home\n      \
                 replaced: 2026-12-20\n      uses: 2\n      by: ada\n",
                new.key
            )),
            "{again}"
        );
        // A replacement signed anew by the one who stands in.
        let vouched = changed(
            &once,
            &[Change::RotationVouched {
                index: 0,
                by: "carl",
                signature: "RELINK\n",
            }],
        )
        .expect("vouched for");
        assert!(
            vouched.contains("      uses: 0\n      by: carl\n      signature: |\n        RELINK\n"),
            "{vouched}"
        );
        assert!(matches!(
            changed(
                &once,
                &[Change::RotationVouched {
                    index: 1,
                    by: "carl",
                    signature: "X",
                }],
            ),
            Err(Error::Uncounted {
                what: "replacement",
                index: 1
            })
        ));
        assert!(rotated(PROJECT, (&old, &new), "bert", ("X", 0)).is_err());
        let keyless = written.replace(&format!("  key: {}\n", old.key), "");
        let said = rotated(&keyless, (&old, &new), "bert", ("X", 0))
            .expect_err("no key")
            .to_string();
        assert!(said.contains("has no key"), "{said}");
        let scopeless = written.replace("  scope: office\n", "");
        let said = rotated(&scopeless, (&old, &new), "bert", ("X", 0))
            .expect_err("no scope")
            .to_string();
        assert!(said.contains("has no scope"), "{said}");
    }

    /// Verifies: decision 0096, decision 0101. Technique: example. Oracle: specification.
    /// Specification-based: an appointment is written as the reference
    /// writes it -- `external` only for one who is, then `rights`, each
    /// right in the catalogue's order with where it is held, its names
    /// sorted -- and an owner's as `full` alone. Oracle: decision 0096 and
    /// the schema reference's administrators table.
    #[test]
    fn an_appointment_is_written_as_the_project_s_file_writes_it() {
        use atomos_vault::administrator::rights::{Grant, Right, Scope};

        let appointment = Appointment {
            mail: "anna@example.org".to_owned(),
            external: true,
            rights: Grants::new(vec![
                Grant {
                    right: Right::Lock,
                    scope: Scope::Sites(["hamburg".to_owned(), "berlin".to_owned()].into()),
                },
                Grant {
                    right: Right::Diagnostics,
                    scope: Scope::Project,
                },
                Grant {
                    right: Right::Rollout,
                    scope: Scope::Machines(["gw".to_owned()].into()),
                },
            ])
            .expect("grants"),
        };
        let grant = |right: &str, scope: Option<(&str, &[&str])>| {
            let mut granted = vec![("right", Value::text(right))];
            if let Some((kind, names)) = scope {
                let names = names.iter().map(|name| Value::text(name)).collect();
                granted.push((kind, Value::Sequence(names)));
            }
            Value::mapping(granted)
        };
        assert_eq!(
            appointed(&appointment),
            [
                ("external", Value::plain("true")),
                (
                    "rights",
                    Value::Sequence(vec![
                        grant("rollout", Some(("machines", &["gw"]))),
                        grant("diagnostics", None),
                        grant("lock", Some(("sites", &["berlin", "hamburg"]))),
                    ])
                ),
            ]
        );
        assert_eq!(
            appointed(&owner()),
            [("rights", Value::Sequence(vec![grant("full", None)]))]
        );
    }

    /// Verifies: decision 0101. Technique: state transition. Oracle: specification.
    /// Changes are made in order, on the file as the change before left it,
    /// and one refused leaves nothing of the others: the caller gets an
    /// error, never a file half changed.
    #[test]
    fn changes_are_made_in_order_and_one_refused_returns_no_file() {
        let nick = entry("nick");
        let both = changed(
            PROJECT,
            &[
                Change::Listed {
                    entry: &nick,
                    mail: "nick@example.org",
                    seeded: Some((seeded(), PROOF)),
                    admission: None,
                },
                Change::Removed { name: "nick" },
            ],
        )
        .expect("listed and removed");
        assert_eq!(both, format!("{PROJECT}\nadministrators: []\n"));
        assert!(
            changed(
                PROJECT,
                &[
                    Change::Listed {
                        entry: &nick,
                        mail: "nick@example.org",
                        seeded: Some((seeded(), PROOF)),
                        admission: None,
                    },
                    Change::Removed { name: "anna" },
                ],
            )
            .is_err()
        );
    }

    /// Verifies: REQ-STATUS-40. Technique: scenario. Oracle: specification.
    /// Each print of the emergency sheet at the end of the block's
    /// `printed`, the list begun at its place after `rotated`, a domain and
    /// a root the sheet does not say left out.
    #[test]
    fn each_print_of_the_sheet_is_written_after_the_last_with_what_it_says() {
        let first = record("2026-12-12", "office");
        let written = changed(
            PROJECT,
            &[Change::RecoveryMade {
                record: &first,
                by: "ada",
                signature: "ONE\n",
            }],
        )
        .expect("written");
        let bare = Sheet {
            key: "SHA256:abc".to_owned(),
            on: "2026-12-12".parse().expect("a day"),
            name: "office".to_owned(),
            domain: None,
            root: None,
        };
        let full = Sheet {
            on: "2027-01-02".parse().expect("a day"),
            domain: Some("office.example".to_owned()),
            root: Some("AB:CD".to_owned()),
            ..bare.clone()
        };
        let once = changed(
            &written,
            &[Change::SheetPrinted {
                printed: &bare,
                by: "ada",
                signature: "PRINTED\n",
            }],
        )
        .expect("recorded");
        assert!(
            once.ends_with(
                "      ONE\n  printed:\n    - on: 2026-12-12\n      by: ada\n      key: \
                 SHA256:abc\n      name: office\n      signature: |\n        PRINTED\n"
            ),
            "{once}"
        );
        let twice = changed(
            &once,
            &[Change::SheetPrinted {
                printed: &full,
                by: "bert",
                signature: "AGAIN\n",
            }],
        )
        .expect("recorded");
        assert!(
            twice.ends_with(
                "        PRINTED\n    - on: 2027-01-02\n      by: bert\n      key: \
                 SHA256:abc\n      name: office\n      domain: office.example\n      root: \
                 AB:CD\n      signature: |\n        AGAIN\n"
            ),
            "{twice}"
        );
        // Signed again in place, by the printer's renewed key, what follows
        // kept; a print that is not there refused.
        let again = changed(
            &twice,
            &[Change::PrintVouched {
                index: 0,
                signature: "RENEWED\n",
            }],
        )
        .expect("signed again");
        assert!(
            again.contains("      signature: |\n        RENEWED\n    - on: 2027-01-02\n")
                && !again.contains("PRINTED")
                && again.ends_with("        AGAIN\n"),
            "{again}"
        );
        assert!(matches!(
            changed(
                &twice,
                &[Change::PrintVouched {
                    index: 2,
                    signature: "X\n",
                }],
            ),
            Err(Error::Uncounted {
                what: "print",
                index: 2
            })
        ));
        assert!(matches!(
            changed(
                PROJECT,
                &[Change::SheetPrinted {
                    printed: &bare,
                    by: "ada",
                    signature: "X\n",
                }],
            ),
            Err(Error::NoRecoveryKey)
        ));
    }
}
