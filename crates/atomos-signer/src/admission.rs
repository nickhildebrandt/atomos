// SPDX-License-Identifier: Apache-2.0

//! Who may ask the signer for what: the image's admissions, each a unit of
//! the system's service manager and one operation of one purpose. The build
//! derives them from the units it writes and lays them in the image
//! ([`ADMISSIONS`]); the signer reads them as it starts and admits nobody
//! else -- the unit judged by the kernel's word (`atomos-peer`: the caller's
//! pidfd and its control group), never by what a caller says it is.
//!
//! One admission a line, the unit and the operation, one space between,
//! sorted, nothing else:
//!
//! ```text
//! atomos-journal-sealer.service journal-anchor.sign-boot-start
//! ```
//!
//! **A key is made at the installation alone** (D-20261227-1526-11; the
//! coordinator's ruling on block tpmsigner's review, 2026-12-30): an
//! operation that makes a key ([`Operation::creates`]) is admitted to
//! Setup's installation unit ([`INSTALLATION`]) and to no other, so no image
//! can let a running machine make one anew; [`Admission::new`] refuses any
//! other, and so does the reader of a list.

use std::collections::BTreeSet;

use crate::protocol::Operation;

/// Where the image keeps its admissions.
pub const ADMISSIONS: &str = "/usr/lib/atomos/signer/admitted";

/// Setup's installation unit, which installs the image onto the machine's
/// disks (`atomos-modules`' `setup`): the one unit an operation that makes
/// a key is admitted to.
pub const INSTALLATION: &str = "atomos-setup.service";

/// The longest unit name systemd takes (`UNIT_NAME_MAX`).
const LONGEST_UNIT: usize = 255;

/// The largest list read: a line is at most a unit and an operation, and an
/// image has a handful.
pub const LARGEST: usize = 64 << 10;

/// One admission: a unit of the system's service manager, and what it may
/// ask.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Admission {
    /// The unit, a service: `atomos-journal-sealer.service`.
    unit: String,
    /// The operation.
    operation: Operation,
}

impl Admission {
    /// `unit` admitted to `operation`.
    ///
    /// # Errors
    ///
    /// [`Refused::Unit`] where `unit` is no service's name systemd takes;
    /// [`Refused::Create`] where `operation` makes a key and `unit` is not
    /// Setup's installation unit ([`INSTALLATION`]).
    pub fn new(unit: &str, operation: Operation) -> Result<Self, Refused> {
        let named = unit.len() <= LONGEST_UNIT
            && unit.strip_suffix(".service").is_some_and(|stem| {
                !stem.is_empty()
                    && stem
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte))
            });
        if !named {
            return Err(Refused::Unit(unit.to_owned()));
        }
        if operation.creates() && unit != INSTALLATION {
            return Err(Refused::Create {
                unit: unit.to_owned(),
                operation,
            });
        }
        Ok(Self {
            unit: unit.to_owned(),
            operation,
        })
    }
}

/// The image's admissions.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Admissions(BTreeSet<Admission>);

impl Admissions {
    /// `admissions`, each once.
    #[must_use]
    pub fn of(admissions: impl IntoIterator<Item = Admission>) -> Self {
        Self(admissions.into_iter().collect())
    }

    /// Whether `unit` is admitted to `operation`.
    #[must_use]
    pub fn admits(&self, unit: &str, operation: Operation) -> bool {
        self.0
            .iter()
            .any(|admission| admission.unit == unit && admission.operation == operation)
    }

    /// Whether none is admitted: an image without a signer.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The list as the image keeps it.
    #[must_use]
    pub fn written(&self) -> String {
        let mut written = String::new();
        for admission in &self.0 {
            written.push_str(&admission.unit);
            written.push(' ');
            written.push_str(&admission.operation.to_string());
            written.push('\n');
        }
        written
    }

    /// The list `text` holds, as [`Self::written`] writes it.
    ///
    /// # Errors
    ///
    /// [`Refused`] for the first line that is no admission, or one out of
    /// order or twice -- which no build writes --, or a list larger than
    /// [`LARGEST`].
    pub fn read(text: &str) -> Result<Self, Refused> {
        if text.len() > LARGEST {
            return Err(Refused::Large(text.len()));
        }
        let mut admissions = BTreeSet::new();
        let mut last: Option<Admission> = None;
        for (index, line) in text.split_terminator('\n').enumerate() {
            let number = index + 1;
            let (unit, operation) = line.split_once(' ').ok_or(Refused::Line(number))?;
            let operation = Operation::named(operation)
                .ok_or_else(|| Refused::Operation(operation.to_owned()))?;
            let admission = Admission::new(unit, operation)?;
            if last.as_ref().is_some_and(|last| *last >= admission) {
                return Err(Refused::Order(number));
            }
            last = Some(admission.clone());
            admissions.insert(admission);
        }
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(Refused::Unterminated);
        }
        Ok(Self(admissions))
    }
}

atomos_error::error! {
    /// Why a list of admissions is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// It is larger than any.
        #[error("a list of {0} bytes, more than the {LARGEST} any is")]
        Large(usize),
        /// A line is not a unit and an operation.
        #[error("line {0} is not a unit and an operation, one space between")]
        Line(usize),
        /// A unit is no service's name.
        #[error("{0:?} is no service's name systemd takes")]
        Unit(String),
        /// An operation is none of the signer's.
        #[error("{0:?} is none of the signer's operations")]
        Operation(String),
        /// An operation that makes a key is admitted to another unit than
        /// Setup's installation unit.
        #[error(
            "{unit} is admitted to {operation}, which makes a key: only {INSTALLATION} makes keys, at the installation"
        )]
        Create {
            /// The unit.
            unit: String,
            /// The operation.
            operation: Operation,
        },
        /// A line is out of order, or says what one before said.
        #[error("line {0} is out of order or said twice, which no build writes")]
        Order(usize),
        /// The last line has no end.
        #[error("the last line has no end")]
        Unterminated,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Admission, Admissions, INSTALLATION, LARGEST, Refused};
    use crate::protocol::Operation;

    /// Verifies: REQ-TPM-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_is_admitted_to_the_operations_its_lines_name_alone() {
        let admissions = Admissions::read(
            "atomos-journal-sealer.service journal-anchor.check\n\
             atomos-journal-sealer.service journal-anchor.sign-boot-start\n\
             atomos-setup.service journal-anchor.create\n",
        )
        .expect("read");
        assert!(admissions.admits("atomos-journal-sealer.service", Operation::SignBootStart));
        assert!(admissions.admits(INSTALLATION, Operation::CreateJournalAnchor));
        assert!(!admissions.admits(
            "atomos-journal-sealer.service",
            Operation::CreateJournalAnchor
        ));
        assert!(!admissions.admits("atomos-journal-sealer.service", Operation::Quote));
        assert!(!admissions.admits("sshd.service", Operation::SignBootStart));
        assert!(Admissions::read("").expect("empty").is_empty());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-9. Technique: property. Oracle: relation.
        /// Any admissions are read back as written.
        #[test]
        fn admissions_read_back_as_written(
            rows in proptest::collection::vec(("[a-z][a-z0-9-]{0,20}", 0usize..3), 0..8),
        ) {
            let admissions = Admissions::of(rows.iter().map(|(stem, operation)| {
                let operation = Operation::ALL[*operation];
                let unit = if operation.creates() {
                    INSTALLATION.to_owned()
                } else {
                    format!("{stem}.service")
                };
                Admission::new(&unit, operation).expect("a unit")
            }));
            prop_assert_eq!(Admissions::read(&admissions.written()), Ok(admissions));
        }

        /// Verifies: REQ-TPM-9. Technique: property. Oracle: invariant.
        /// Any text is a list that is written back as itself, or refused.
        #[test]
        fn any_text_is_a_list_or_refused(text in "[a-z. \\n-]{0,80}") {
            if let Ok(admissions) = Admissions::read(&text) {
                prop_assert_eq!(admissions.written(), text);
            }
        }
    }

    /// Verifies: REQ-TPM-9. Technique: syntax. Oracle: specification.
    #[test]
    fn a_list_that_is_not_one_is_refused_naming_its_line() {
        let refused = |text: &str| Admissions::read(text).expect_err("refused");
        assert_eq!(refused("a.service"), Refused::Line(1));
        assert_eq!(
            refused("a.socket journal-anchor.check\n"),
            Refused::Unit("a.socket".to_owned())
        );
        assert_eq!(
            refused(".service journal-anchor.check\n"),
            Refused::Unit(".service".to_owned())
        );
        assert_eq!(
            refused("a/b.service journal-anchor.check\n"),
            Refused::Unit("a/b.service".to_owned())
        );
        assert_eq!(
            refused("a.service journal-anchor.sign\n"),
            Refused::Operation("journal-anchor.sign".to_owned())
        );
        assert_eq!(
            refused("b.service journal-anchor.check\na.service journal-anchor.check\n"),
            Refused::Order(2)
        );
        assert_eq!(
            refused("a.service journal-anchor.check\na.service journal-anchor.check\n"),
            Refused::Order(2)
        );
        assert_eq!(
            refused("a.service journal-anchor.check"),
            Refused::Unterminated
        );
        assert_eq!(
            refused(&" ".repeat(LARGEST + 1)),
            Refused::Large(LARGEST + 1)
        );
        let long = format!("{}.service", "a".repeat(250));
        assert_eq!(
            Admission::new(&long, Operation::CreateJournalAnchor),
            Err(Refused::Unit(long.clone()))
        );
    }

    /// Verifies: REQ-TPM-33. Technique: partition. Oracle: specification
    /// (D-20261227-1526-11: keys are made at the installation, never anew
    /// on a running machine). The breaker: every operation that makes a key,
    /// admitted to another unit than Setup's installation unit, is refused
    /// -- by the constructor and by the reader of a list -- naming the unit
    /// and the operation; the installation unit is admitted to it, and
    /// every other unit to every operation that makes none.
    #[test]
    fn an_operation_that_makes_a_key_is_admitted_to_setup_s_installation_alone() {
        let creating: Vec<Operation> = Operation::ALL
            .into_iter()
            .filter(|operation| operation.creates())
            .collect();
        assert_eq!(
            creating,
            [
                Operation::CreateJournalAnchor,
                Operation::CreateBrakeCheckpoint,
                Operation::CreateAttestation
            ]
        );
        for operation in Operation::ALL {
            let other = Admission::new("atomos-certificate.service", operation);
            if operation.creates() {
                assert_eq!(
                    other,
                    Err(Refused::Create {
                        unit: "atomos-certificate.service".to_owned(),
                        operation
                    })
                );
                assert_eq!(
                    Admissions::read(&format!("atomos-certificate.service {operation}\n")),
                    Err(Refused::Create {
                        unit: "atomos-certificate.service".to_owned(),
                        operation
                    })
                );
            } else {
                assert!(other.is_ok(), "{operation}");
            }
            assert!(
                Admission::new(INSTALLATION, operation).is_ok(),
                "{operation}"
            );
        }
        let said = Refused::Create {
            unit: "atomos-certificate.service".to_owned(),
            operation: Operation::CreateAttestation,
        }
        .to_string();
        assert_eq!(
            said,
            "atomos-certificate.service is admitted to attestation.create, which makes a key: \
             only atomos-setup.service makes keys, at the installation"
        );
    }
}
