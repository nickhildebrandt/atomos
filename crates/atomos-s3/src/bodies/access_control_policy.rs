// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/xml/generated.rs`; only the grants of the two
//! canned ACLs atomos keeps are read.
//!
//! `PutObjectAcl`'s and `PutBucketAcl`'s body, `<AccessControlPolicy>`,
//! read as far as atomos serves it: an owner and the grants of one of the
//! two canned ACLs atomos keeps, `private` -- the owner's full control
//! alone -- and `public-read` -- that, and everyone's reading. Any other
//! grant is refused by name: atomos grants nothing else (roadmap M23.5),
//! and an ACL it accepted and did not keep would leave an object readable
//! that its owner believes closed (own-s3-gateway Part I section 2).
//! s3s's generated readers of `AccessControlPolicy`, `Owner`, `Grant` and
//! `Grantee` read every grant.
//!
//! The grants may be written in any order. A grantee's kind is its
//! `xsi:type`, in XML Schema's instance namespace, as S3 writes it:
//! `CanonicalUser` with an `<ID>`, or `Group` with a `<URI>`.

use super::{Error, Space, bounds, document, judged, once, required};

/// The group of everyone, as S3 names it.
pub const EVERYONE: &str = "http://acs.amazonaws.com/groups/global/AllUsers";

/// What may be read: S3 takes up to a hundred grants, each under 512
/// bytes with its markup, in 64 KiB; and six elements a grant -- so that
/// a policy atomos refuses is read far enough to say why.
const BOUNDS: atomos_xml::Bounds = bounds(64 * 1024, 1024);

/// The canned ACL a policy's grants amount to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canned {
    /// The owner's full control alone.
    Private,
    /// The owner's full control, and everyone's reading.
    PublicRead,
}

/// An `<AccessControlPolicy>` body, as atomos serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The owner's canonical ID: whether it is the bucket's owner is the
    /// caller's to judge.
    pub owner: String,
    /// The canned ACL the grants amount to.
    pub canned: Canned,
}

/// A grant as read: to whom, and what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grant<'a> {
    /// `FULL_CONTROL` to a canonical user.
    Full(&'a str),
    /// `READ` to everyone.
    EveryoneReads,
}

/// An `<AccessControlPolicy>` body.
///
/// # Errors
///
/// [`Error`]: no XML within the bounds, an element the shape does not
/// have, an owner without an ID or with an empty one, a grant other than the owner's full
/// control and everyone's reading ([`Error::Unserved`]), and grants that
/// do not include the owner's full control.
pub fn read(input: &[u8]) -> Result<Policy, Error> {
    let root = document(input, &BOUNDS, "AccessControlPolicy")?;
    judged(
        &root,
        "AccessControlPolicy",
        &["Owner", "AccessControlList"],
        &[],
    )?;
    let owner = once(&root, "AccessControlPolicy", "Owner")?.ok_or(Error::Missing {
        inside: "AccessControlPolicy",
        element: "Owner",
    })?;
    judged(owner, "Owner", &["ID", "DisplayName"], &[])?;
    let owner = required(owner, "Owner", "ID")?.trim();
    if owner.is_empty() {
        return Err(Error::Value { element: "ID" });
    }
    let list = once(&root, "AccessControlPolicy", "AccessControlList")?.ok_or(Error::Missing {
        inside: "AccessControlPolicy",
        element: "AccessControlList",
    })?;
    let grants = judged(list, "AccessControlList", &["Grant"], &[])?
        .iter()
        .map(grant)
        .collect::<Result<Vec<_>, _>>()?;
    let mut full = false;
    let mut everyone_reads = false;
    for granted in grants {
        match granted {
            Grant::Full(id) if id == owner && !full => full = true,
            Grant::EveryoneReads if !everyone_reads => everyone_reads = true,
            Grant::Full(_) | Grant::EveryoneReads => {
                return Err(Error::Unserved {
                    element: "Grant",
                    why: "atomos grants the owner's full control and everyone's reading, each once, and nothing else",
                });
            }
        }
    }
    if !full {
        return Err(Error::Unserved {
            element: "AccessControlList",
            why: "every ACL atomos keeps grants the owner full control",
        });
    }
    let canned = if everyone_reads {
        Canned::PublicRead
    } else {
        Canned::Private
    };
    Ok(Policy {
        owner: owner.to_owned(),
        canned,
    })
}

/// One `<Grant>`: its grantee and its permission.
fn grant(element: &atomos_xml::Element<Space>) -> Result<Grant<'_>, Error> {
    judged(element, "Grant", &["Grantee", "Permission"], &[])?;
    let grantee = once(element, "Grant", "Grantee")?.ok_or(Error::Missing {
        inside: "Grant",
        element: "Grantee",
    })?;
    let permission = required(element, "Grant", "Permission")?.trim();
    let kind = grantee
        .attributes
        .iter()
        .find(|attribute| attribute.space == Space::Instance && attribute.name == "type")
        .map(|attribute| attribute.value.as_str());
    judged(
        grantee,
        "Grantee",
        &["ID", "DisplayName", "URI"],
        &[("EmailAddress", "atomos grants nothing to an address")],
    )?;
    let unserved = Error::Unserved {
        element: "Grant",
        why: "atomos grants the owner's full control and everyone's reading, and nothing else",
    };
    match (kind, permission) {
        (Some("CanonicalUser"), "FULL_CONTROL") => {
            if once(grantee, "Grantee", "URI")?.is_some() {
                return Err(Error::Unknown {
                    inside: "Grantee",
                    element: "URI".to_owned(),
                });
            }
            Ok(Grant::Full(required(grantee, "Grantee", "ID")?.trim()))
        }
        (Some("Group"), "READ") => {
            if required(grantee, "Grantee", "URI")?.trim() == EVERYONE {
                Ok(Grant::EveryoneReads)
            } else {
                Err(unserved)
            }
        }
        (None, _) => Err(Error::Missing {
            inside: "Grantee",
            element: "xsi:type",
        }),
        _ => Err(unserved),
    }
}

#[cfg(test)]
mod tests {
    use super::{Canned, Policy, read};

    const OWNER: &str = "75aa57f09aa0c8caeab4f8c24e99d10f8e7faeebf76c078efc7c6caea54ba06a";

    fn policy(grants: &str) -> String {
        format!(
            r#"<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <Owner><ID>{OWNER}</ID><DisplayName>owner</DisplayName></Owner>
  <AccessControlList>{grants}</AccessControlList>
</AccessControlPolicy>"#
        )
    }

    fn full(id: &str) -> String {
        format!(
            "<Grant><Grantee xsi:type=\"CanonicalUser\"><ID>{id}</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant>"
        )
    }

    const EVERYONE_READS: &str = "<Grant><Grantee xsi:type=\"Group\"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant>";

    // Partition: the two canned ACLs, everyone's grant before or after the
    // owner's (oracle: the canned ACLs' grants in S3's user guide, "Access
    // control list (ACL) overview").
    #[test]
    fn the_grants_of_private_and_public_read_read_as_those_acls() {
        let owner = OWNER.to_owned();
        assert_eq!(
            read(policy(&full(OWNER)).as_bytes()).expect("read"),
            Policy {
                owner: owner.clone(),
                canned: Canned::Private
            }
        );
        for grants in [
            format!("{}{EVERYONE_READS}", full(OWNER)),
            format!("{EVERYONE_READS}{}", full(OWNER)),
        ] {
            assert_eq!(
                read(policy(&grants).as_bytes()).expect("read"),
                Policy {
                    owner: owner.clone(),
                    canned: Canned::PublicRead
                }
            );
        }
    }

    // Partition: every grant atomos does not keep is refused by name.
    #[test]
    fn grants_beyond_the_two_canned_acls_are_refused() {
        let refused = |grants: &str| {
            read(policy(grants).as_bytes())
                .expect_err("refused")
                .to_string()
        };
        let other = "<Grant><Grantee xsi:type=\"Group\"><URI>http://acs.amazonaws.com/groups/global/AuthenticatedUsers</URI></Grantee><Permission>READ</Permission></Grant>";
        let everyone_writes = EVERYONE_READS.replace(">READ<", ">WRITE<");
        let mail = "<Grant><Grantee xsi:type=\"AmazonCustomerByEmail\"><EmailAddress>a@b</EmailAddress></Grantee><Permission>READ</Permission></Grant>";
        let untyped = "<Grant><Grantee><ID>x</ID></Grantee><Permission>READ</Permission></Grant>";
        let grant =
            "atomos grants the owner's full control and everyone's reading, and nothing else";
        let once = "atomos grants the owner's full control and everyone's reading, each once, and nothing else";
        assert_eq!(
            refused(&format!("{}{other}", full(OWNER))),
            format!("<Grant> is not served: {grant}")
        );
        assert_eq!(
            refused(&format!("{}{everyone_writes}", full(OWNER))),
            format!("<Grant> is not served: {grant}")
        );
        assert_eq!(
            refused(&format!("{}{}", full(OWNER), full("another"))),
            format!("<Grant> is not served: {once}")
        );
        assert_eq!(
            refused(&format!("{}{}", full(OWNER), full(OWNER))),
            format!("<Grant> is not served: {once}")
        );
        assert_eq!(
            refused(&format!("{}{EVERYONE_READS}{EVERYONE_READS}", full(OWNER))),
            format!("<Grant> is not served: {once}")
        );
        assert_eq!(
            refused(mail),
            "<EmailAddress> is not served: atomos grants nothing to an address"
        );
        assert_eq!(refused(untyped), "<Grantee> holds no <xsi:type>");
        assert_eq!(
            refused(EVERYONE_READS),
            "<AccessControlList> is not served: every ACL atomos keeps grants the owner full control"
        );
        assert_eq!(
            refused(""),
            "<AccessControlList> is not served: every ACL atomos keeps grants the owner full control"
        );
        assert_eq!(
            refused(
                "<Grant><Grantee xsi:type=\"CanonicalUser\"><ID>x</ID><URI>u</URI></Grantee><Permission>FULL_CONTROL</Permission></Grant>"
            ),
            "<Grantee> holds <URI>, which it does not have"
        );
        assert_eq!(
            refused("<Grant><Permission>READ</Permission></Grant>"),
            "<Grant> holds no <Grantee>"
        );
    }

    // Partition: a policy without its owner or its list.
    #[test]
    fn a_policy_without_its_owner_or_its_list_is_refused() {
        let refused = |body: &str| read(body.as_bytes()).expect_err("refused").to_string();
        assert_eq!(
            refused("<AccessControlPolicy><AccessControlList/></AccessControlPolicy>"),
            "<AccessControlPolicy> holds no <Owner>"
        );
        assert_eq!(
            refused("<AccessControlPolicy><Owner><ID>x</ID></Owner></AccessControlPolicy>"),
            "<AccessControlPolicy> holds no <AccessControlList>"
        );
        assert_eq!(
            refused("<AccessControlPolicy><Owner/><AccessControlList/></AccessControlPolicy>"),
            "<Owner> holds no <ID>"
        );
        assert_eq!(
            refused(
                "<AccessControlPolicy><Owner><ID> </ID></Owner><AccessControlList/></AccessControlPolicy>"
            ),
            "<ID> holds a value it does not take"
        );
    }
}
