// SPDX-License-Identifier: Apache-2.0

//! The virtual packages a package provides, as its `Provides` field lists
//! them (Debian Policy 7.5): names between commas, each at an exact
//! version or at none -- `mail-transport-agent, libfoo-abi (= 2)`. No
//! alternatives, no other operator and no architecture qualifier: dpkg
//! refuses each.

use crate::relation::{self, Operator};

atomos_error::error! {
    /// Why a field is not a list of what a package provides.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is not a list of relationships at all.
        #[error("not a list of packages")]
        Relation(#[source] relation::Error),
        /// A name with alternatives, a qualifier or a constraint that is not
        /// an exact version.
        #[error("{written:?}: a package provided is a name, at an exact version or none")]
        Provided {
            /// The entry, as relationships write it.
            written: String,
        },
    }
}

/// A virtual package provided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provided {
    /// Its name.
    pub name: String,
    /// The version it is provided at, where one is.
    pub version: Option<String>,
}

/// What `field` provides; nothing for an empty field.
///
/// # Errors
///
/// [`Error`], for the first entry that is not a name at an exact version
/// or at none.
pub fn read(field: &str) -> Result<Vec<Provided>, Error> {
    relation::read(field)
        .map_err(Error::Relation)?
        .into_iter()
        .map(|relation| {
            let written = relation.to_string();
            let refused = || Error::Provided {
                written: written.clone(),
            };
            let [one] = <[_; 1]>::try_from(relation.alternatives).map_err(|_| refused())?;
            if one.architecture.is_some() {
                return Err(refused());
            }
            let version = match one.constraint {
                Some(constraint) if constraint.operator == Operator::Equal => {
                    Some(constraint.version)
                }
                Some(_) => return Err(refused()),
                None => None,
            };
            Ok(Provided {
                name: one.name,
                version,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Error, Provided, read};
    use crate::relation;

    // Technique: equivalence classes of Policy 7.5's form and of what it
    // leaves out; oracle: the policy.

    #[test]
    fn a_package_provides_names_at_an_exact_version_or_none() {
        assert_eq!(
            read("mail-transport-agent, libfoo-abi (= 2)"),
            Ok(vec![
                Provided {
                    name: "mail-transport-agent".to_owned(),
                    version: None
                },
                Provided {
                    name: "libfoo-abi".to_owned(),
                    version: Some("2".to_owned())
                },
            ])
        );
        assert_eq!(read(""), Ok(Vec::new()));
    }

    #[test]
    fn what_a_package_cannot_provide_is_refused() {
        for (field, written) in [
            ("aa | bb", "aa | bb"),
            ("aa (>= 1)", "aa (>= 1)"),
            ("aa:any", "aa:any"),
        ] {
            assert_eq!(
                read(field),
                Err(Error::Provided {
                    written: written.to_owned()
                }),
                "{field}"
            );
        }
        assert_eq!(
            read("Aa"),
            Err(Error::Relation(relation::Error::Name {
                written: "Aa".to_owned()
            }))
        );
    }
}
