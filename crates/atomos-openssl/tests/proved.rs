// SPDX-License-Identifier: Apache-2.0

//! The algorithms this crate fetches from OpenSSL by their names, each
//! held to its known answer by the base line's proof of OpenSSL (roadmap
//! M24.92): the names read from the crate's code, the proof's program read
//! from where the base line keeps it.

use std::collections::{BTreeMap, BTreeSet};

/// The base line's proof of OpenSSL's algorithms, as the line compiles and
/// runs it against the OpenSSL it builds.
const PROOF: &str = include_str!("../../atomos-base-line/data/proofs/openssl/algorithms.c");

/// The algorithms a file of this crate names to OpenSSL: each C string
/// of capitals, digits and dashes, beginning with a capital, that its code
/// writes -- outside a comment line and before its tests, the
/// `#[cfg(test)] mod tests {` that ends each of the crate's files that
/// holds one. A name its other test-only code writes counts too, the
/// stricter side.
fn algorithms_named(source: &str) -> BTreeSet<&str> {
    let mut names = BTreeSet::new();
    let mut lines = source.lines().map(str::trim).peekable();
    while let Some(line) = lines.next() {
        if line == "#[cfg(test)]" && lines.peek() == Some(&"mod tests {") {
            break;
        }
        if line.starts_with("//") {
            continue;
        }
        for (before, after) in line.split("c\"").zip(line.split("c\"").skip(1)) {
            let name = after.split('"').next().unwrap_or_default();
            if !before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                && name.starts_with(|c: char| c.is_ascii_uppercase())
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
            {
                names.insert(name);
            }
        }
    }
    names
}

/// The names of `named` that `proof`'s code -- its text outside its
/// comments -- does not write as a C string: an algorithm with no known
/// answer.
fn unproved<'a>(named: &BTreeSet<&'a str>, proof: &str) -> Vec<&'a str> {
    let code: String = proof
        .split("/*")
        .enumerate()
        .map(|(at, part)| {
            if at == 0 {
                part
            } else {
                part.split_once("*/").map_or("", |(_, code)| code)
            }
        })
        .collect();
    (named.iter())
        .filter(|name| !code.contains(&format!("\"{name}\"")))
        .copied()
        .collect()
}

/// Every file of this crate's sources but its tests' own, `tests.rs`.
fn sources(directory: &std::path::Path, into: &mut BTreeMap<String, String>) {
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)))
        .map(|entry| entry.expect("an entry of the crate's sources").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            sources(&path, into);
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && path.file_name().is_some_and(|name| name != "tests.rs")
        {
            let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            into.insert(path.display().to_string(), text);
        }
    }
}

/// Verifies: REQ-BUILD-755. Technique: exhaustive. Oracle: specification.
///
/// Every algorithm this crate fetches by its name, as its code names it,
/// has its known answer in the base line's proof of OpenSSL,
/// `algorithms.c`: a name added here without its answer there is red.
#[test]
fn every_algorithm_atomos_openssl_fetches_by_name_has_its_known_answer() {
    let mut read = BTreeMap::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut read,
    );
    let written: BTreeSet<&str> = read
        .values()
        .flat_map(|source| algorithms_named(source))
        .collect();
    // The C strings of capitals the crate writes that name no algorithm:
    // the label a TPM credential's seed is encrypted under (TPM 2.0 Part
    // 1, Annex B.10.3), handed to OpenSSL as data. Each is written still.
    let labels: BTreeSet<&str> = ["IDENTITY"].into();
    assert!(
        labels.is_subset(&written),
        "a label no longer written: {:?}",
        labels.difference(&written).collect::<Vec<_>>()
    );
    // The algorithm of the crate's own provider (`raw/forwarding/`), which no
    // provider of OpenSSL has, so that no proof of OpenSSL can hold it: what
    // it answers is its holder's signature, which the provider's tests
    // verify. It is written still.
    let own: BTreeSet<&str> = ["ATOMOS-FORWARDED-ECDSA"].into();
    assert!(
        own.is_subset(&written),
        "an own algorithm no longer written: {:?}",
        own.difference(&written).collect::<Vec<_>>()
    );
    let named: BTreeSet<&str> = written
        .difference(&labels)
        .filter(|name| !own.contains(*name))
        .copied()
        .collect();
    let expected: BTreeSet<&str> = [
        "AES-256-GCM-SIV",
        "AES-128-SIV",
        "AES-256-SIV",
        "AES-128-GCM",
        "AES-256-GCM",
        "AES-128-ECB",
        "AES-256-ECB",
        "AES-128-CFB",
        "AES-256-CFB",
        "AES-128-CBC",
        "AES-256-CBC",
        "RC4",
        "SHA1",
        "SHA2-224",
        "SHA2-256",
        "SHA2-384",
        "SHA2-512",
        "SHA3-256",
        "SHAKE-256",
        "MD5",
        "HMAC",
        "HKDF",
        "TLS13-KDF",
        "ARGON2ID",
        "ML-KEM-1024",
        "ML-DSA-87",
        "DH",
        "EC",
        "RSA",
    ]
    .into();
    assert_eq!(named, expected, "the names read are the ones fetched");
    assert_eq!(
        unproved(&named, PROOF),
        [] as [&str; 0],
        "fetched by name without a known answer"
    );
}

/// Verifies: REQ-BUILD-755. Technique: partition. Oracle: specification.
///
/// The check's two halves on what it must tell apart: a name written in
/// code, in a fetch, a key type or a constant, is read, and one in a
/// comment, in a parameter's name or in the tests is not; a name the
/// proof writes in code is proved, one only in its comments is not.
#[test]
fn a_name_fetched_without_its_answer_is_reported() {
    let source = concat!(
        "//! let ecb = Cipher::fetch(c\"AES-192-ECB\");\n",
        "const KEY: &CStr = c\"key\";\n",
        "    Self::fetch(c\"SM4-CBC\")\n",
        "pub const K: KeyType = KeyType(c\"SLH-DSA-SHA2-128S\"); kdf_digest(c\"SSHKDF\", p)\n",
        "let b = abc\"XY\";\n",
        "#[cfg(test)]\n",
        "fn helper() { Cipher::fetch(c\"CAMELLIA-128-ECB\"); }\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    Cipher::fetch(c\"AES-128-CBC\")\n",
        "}\n",
    );
    let named = algorithms_named(source);
    assert_eq!(
        named,
        ["CAMELLIA-128-ECB", "SLH-DSA-SHA2-128S", "SM4-CBC", "SSHKDF"].into()
    );
    let proof = "/* SM4-CBC and \"SSHKDF\" */ fetch(\"SM4-CBC\"); /* \"CAMELLIA-128-ECB\" */ x(\"SLH-DSA-SHA2-128S\");";
    assert_eq!(unproved(&named, proof), ["CAMELLIA-128-ECB", "SSHKDF"]);
}
