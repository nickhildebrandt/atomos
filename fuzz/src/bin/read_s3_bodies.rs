// SPDX-License-Identifier: Apache-2.0

//! The XML bodies atomos-s3 reads (§7: every parser boundary; decision
//! 0348, roadmap M23.1), the body the input's first byte names -- a
//! completion, a deletion, a tagging, an access control policy, a
//! bucket's configuration -- read from the rest through the one XML
//! reader, or refused, never a panic. What is read stays within S3's
//! bounds: one to 10,000 parts numbered 1 to 10,000, one to 1,000
//! objects, at most ten tags with no key twice, an owner's full control
//! in every policy, and a region of letters, digits and `-`.
//!
//! Checksums: none: a body is read where its request is anonymous or its
//! payload unsigned, and the SHA-256 a signed request names of it is
//! checked by its caller as it comes, not by this reader.

use atomos_s3::bodies::{
    access_control_policy, bucket_configuration, completion, deletion, tagging,
};

/// One run: the body's kind, then the body.
fn exercise(data: &[u8]) {
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    match kind % 5 {
        0 => {
            if let Ok(parts) = completion::read(body) {
                assert!((1..=completion::MOST_PARTS).contains(&parts.len()));
                assert!(parts.iter().all(|part| (1..=10_000).contains(&part.number)));
            }
        }
        1 => {
            if let Ok(deletion) = deletion::read(body) {
                assert!((1..=deletion::MOST_OBJECTS).contains(&deletion.objects.len()));
            }
        }
        2 => {
            if let Ok(tags) = tagging::read(body) {
                assert!(tags.len() <= tagging::MOST_TAGS);
                for (at, tag) in tags.iter().enumerate() {
                    assert!(!tag.key.is_empty() && !tag.key.starts_with("aws:"));
                    assert!(
                        tags[..at].iter().all(|before| before.key != tag.key),
                        "no key twice"
                    );
                }
            }
        }
        3 => {
            if let Ok(policy) = access_control_policy::read(body) {
                assert!(!policy.owner.is_empty(), "a policy names its owner");
            }
        }
        _ => {
            if let Ok(Some(region)) = bucket_configuration::read(body) {
                assert!(!region.is_empty() && region.len() <= 64);
                assert!(
                    region
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
