// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/xml/generated.rs`; a region's name bounded,
//! and what the model adds for directory buckets and tags refused.
//!
//! `CreateBucket`'s body, `<CreateBucketConfiguration>`: the region a
//! client asks its bucket to be in, as s3s's generated reader of
//! `CreateBucketConfiguration` reads it.
//!
//! The service has one region, fixed (roadmap M23.1); whether the region
//! asked for is it is the caller's to judge, against its own. What the
//! model adds for directory buckets -- a `<Location>`, a `<Bucket>` of a
//! zone -- and a new bucket's `<Tags>` are refused by name: atomos makes
//! general purpose buckets alone and tags none on creation.

use super::{Error, bounds, document, judged, text};

/// What may be read: a region's name in 16 KiB, and a few elements.
const BOUNDS: atomos_xml::Bounds = bounds(16 * 1024, 64);

/// The longest region name read, in bytes: AWS's longest is under thirty.
const LONGEST_REGION: usize = 64;

/// A `<CreateBucketConfiguration>` body: the region asked for, if any --
/// an empty `<LocationConstraint>` asks for none, as S3 reads it.
///
/// # Errors
///
/// [`Error`]: no XML within the bounds, an element the shape does not
/// have or one atomos does not serve, and a region that is no region's
/// name: one of letters, digits and `-`, at most 64 bytes -- letters of
/// either case, since S3 still takes its first region's old name, `EU`.
pub fn read(input: &[u8]) -> Result<Option<String>, Error> {
    let root = document(input, &BOUNDS, "CreateBucketConfiguration")?;
    judged(
        &root,
        "CreateBucketConfiguration",
        &["LocationConstraint"],
        &[
            ("Location", "atomos makes no directory buckets"),
            ("Bucket", "atomos makes no directory buckets"),
            ("Tags", "atomos tags no bucket as it makes it"),
        ],
    )?;
    let Some(region) = text(&root, "CreateBucketConfiguration", "LocationConstraint")?
        .map(str::trim)
        .filter(|region| !region.is_empty())
    else {
        return Ok(None);
    };
    let named = region.len() <= LONGEST_REGION
        && region
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    if !named {
        return Err(Error::Value {
            element: "LocationConstraint",
        });
    }
    Ok(Some(region.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::read;

    // Partition: S3's documented example, an empty constraint and none
    // (oracle: the CreateBucket API reference).
    #[test]
    fn a_configuration_reads_as_the_region_it_asks_for() {
        let body = br#"<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <LocationConstraint>eu-west-1</LocationConstraint>
</CreateBucketConfiguration>"#;
        assert_eq!(read(body).expect("read").as_deref(), Some("eu-west-1"));
        assert_eq!(
            read(b"<CreateBucketConfiguration><LocationConstraint/></CreateBucketConfiguration>")
                .expect("read"),
            None
        );
        assert_eq!(read(b"<CreateBucketConfiguration/>").expect("read"), None);
    }

    // Partition and boundary: what atomos does not serve, and region names.
    #[test]
    fn directory_buckets_tags_and_names_that_are_no_region_are_refused() {
        let refused = |body: &[u8]| read(body).expect_err("refused").to_string();
        assert_eq!(
            refused(b"<CreateBucketConfiguration><Location><Type>AvailabilityZone</Type></Location></CreateBucketConfiguration>"),
            "<Location> is not served: atomos makes no directory buckets"
        );
        assert_eq!(
            refused(b"<CreateBucketConfiguration><Tags/></CreateBucketConfiguration>"),
            "<Tags> is not served: atomos tags no bucket as it makes it"
        );
        for region in ["eu west", "eu_west", &"a".repeat(65)] {
            let body = format!(
                "<CreateBucketConfiguration><LocationConstraint>{region}</LocationConstraint></CreateBucketConfiguration>"
            );
            assert_eq!(
                read(body.as_bytes()).expect_err("refused").to_string(),
                "<LocationConstraint> holds a value it does not take"
            );
        }
        let longest = format!(
            "<CreateBucketConfiguration><LocationConstraint>{}</LocationConstraint></CreateBucketConfiguration>",
            "a".repeat(64)
        );
        assert!(read(longest.as_bytes()).is_ok());
        let old = b"<CreateBucketConfiguration><LocationConstraint>EU</LocationConstraint></CreateBucketConfiguration>";
        assert_eq!(read(old).expect("read").as_deref(), Some("EU"));
    }
}
