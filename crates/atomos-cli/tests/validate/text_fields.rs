// SPDX-License-Identifier: Apache-2.0

//! A private key or a token written into a field of text of the office --
//! a description, a reason -- refused by `atomos validate` at its line,
//! and nothing of it said on either stream.

use atomos_testkit::withheld::twin;

use super::broken::office_broken;

/// Verifies: REQ-CONFIG-734. Technique: partition, end to end -- a private
/// key in the gateway's `description:` as a block and on one line, and a
/// private key and a token in its acknowledgement's `because:`. Oracle:
/// specification -- `atomos validate` exits 1 with the refusal at the
/// field's line, the secret's kind named -- and differential: a twin of the
/// secret, of its kind and length and every byte of its body other, draws
/// both streams byte for byte the same, so that nothing of it is said.
pub(super) fn a_secret_in_a_field_of_text_is_refused_at_its_line_and_said_nowhere() {
    let (begin, end) = ("-----BEGIN", "-----END");
    let body = [
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
        "QyNTUxOQAAACBvZXhhbXBsZWtleWRvbm90dXNlYW55d2hlcmVyZWFsAAAAkGV4YW1wbGVr",
    ];
    let key = |body: [&str; 2], indent: &str| {
        format!(
            "{indent}{begin} OPENSSH PRIVATE KEY-----\n{indent}{}\n{indent}{}\n{indent}{end} \
             OPENSSH PRIVATE KEY-----\n",
            body[0], body[1]
        )
    };
    let line = |body: [&str; 2]| {
        format!(
            "\"{begin} OPENSSH PRIVATE KEY----- {} {} {end} OPENSSH PRIVATE KEY-----\"",
            body[0], body[1]
        )
    };
    let token = |body: &str| ["gh", "p_", body].concat();
    let description = "description: Gateway for the Berlin office\n";
    let because = "    because: the office has no machine that holds backups yet; /srv is mirrored on two disks\n";
    let other = [twin(body[0]), twin(body[1])];
    let other = [other[0].as_str(), other[1].as_str()];
    let tokens = ["A1b2".repeat(9), twin(&"A1b2".repeat(9))];
    let cases: [(&str, &str, [String; 2], &str, &str); 4] = [
        (
            "a block in the description",
            description,
            [body, other].map(|body| format!("description: |\n{}", key(body, "  "))),
            "gw01.atomos.yaml:8:",
            "an OpenSSH private key",
        ),
        (
            "a line in the description",
            description,
            [body, other].map(|body| format!("description: {}\n", line(body))),
            "gw01.atomos.yaml:8:",
            "an OpenSSH private key",
        ),
        (
            "a key in a reason",
            because,
            [body, other].map(|body| format!("    because: |\n{}", key(body, "      "))),
            "gw01.atomos.yaml:13:",
            "an OpenSSH private key",
        ),
        (
            "a token in a reason",
            because,
            [&tokens[0], &tokens[1]].map(|body| {
                format!(
                    "    because: the old token {} expired, ask the desk\n",
                    token(body.as_str())
                )
            }),
            "gw01.atomos.yaml:13:",
            "a GitHub token",
        ),
    ];
    for (case, written, [secret, other], at, kind) in &cases {
        let (status, said) =
            office_broken(case, &[("gw01.atomos.yaml", *written, secret.as_str())]);
        assert_eq!(status.code(), Some(1), "{case}: {said}");
        assert!(said.contains(*at), "{case}: not at its line:\n{said}");
        assert!(said.contains("this holds a"), "{case}:\n{said}");
        assert!(said.contains(*kind), "{case}:\n{said}");
        for fragment in [&body[0][..24], &body[1][..24], &tokens[0][..24]] {
            assert!(!said.contains(fragment), "{case}: said:\n{said}");
        }
        let (_, twin_said) = office_broken(case, &[("gw01.atomos.yaml", *written, other.as_str())]);
        assert_eq!(said, twin_said, "{case}");
    }
}
