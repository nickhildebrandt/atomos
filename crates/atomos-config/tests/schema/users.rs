// SPDX-License-Identifier: Apache-2.0

//! The accounts a file declares: names, keys, shells and groups.

use atomos_config::error::Error;
use indoc::indoc;

use super::{SERVED, SERVING, on_served};
use crate::common::projects::{alone, on};
use crate::common::refusals::{expect_invalid, expect_invalid_on};

/// A network the machine joins, which somebody else runs.
const LAN: &str = "networks:\n  - name: lan\n    internet: none\n";

const EXAMPLE_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUseAnywhereReal nick@workstation";

#[test]
fn a_user_with_a_key_and_a_group_is_accepted() {
    // A key needs something to serve it, or the file is incoherent -- see the
    // coherence tests. This one is a level-one fixture, so it is made whole.
    let config = on_served(&format!(
        "users:\n  - name: nick\n    service: false\n    shell: /bin/bash\n    groups: [sudo]\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         ssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {EXAMPLE_KEY}\n"
    ))
    .expect("should parse");
    let user = &config.users[0];
    assert_eq!(user.name.value, "nick");
    assert_eq!(user.login_shell(), "/bin/bash");
}

#[test]
fn login_names_that_tools_disagree_about_are_rejected() {
    for bad in ["Nick", "1nick", "nick.h", "nick@host", "", &"n".repeat(33)] {
        let invalid = expect_invalid(&format!("users:\n  - name: {bad:?}\n    service: false\n"));
        assert_eq!(invalid.field, "users.name", "for {bad:?}");
    }
}

#[test]
fn the_same_account_declared_twice_is_rejected() {
    let invalid = expect_invalid(
        "users:\n  - name: nick\n    service: false\n  - name: nick\n    service: false\n",
    );
    assert_eq!(invalid.field, "users.name");
    assert!(invalid.problem.contains("twice"), "{}", invalid.problem);
}

#[test]
fn a_private_key_is_called_out_as_such() {
    // Pasting a private key here is a mistake with consequences, and the
    // message has to say so rather than report a malformed public key.
    let source = indoc! {"
        users:
          - name: nick
            service: false
        ssh:
          reachable_from: [lan]
          users:
            - user: nick
              keys:
                - |
                  -----BEGIN OPENSSH PRIVATE KEY-----
                  b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB
                  -----END OPENSSH PRIVATE KEY-----
    "};
    let Error::Invalid(invalid) = alone(source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert!(
        invalid.problem.contains("private key"),
        "{}",
        invalid.problem
    );
    assert!(
        invalid.remedy.contains("compromised"),
        "the remedy must say the key is burned: {}",
        invalid.remedy
    );
    // Where a key of this field belongs, said first, then what every field
    // of text says of a key pasted into it.
    assert_eq!(
        invalid.remedy,
        "the private key belongs on the machine you connect *from*; the key is now in this \
         file: treat it as compromised and make a new pair; your shell's history may hold it too"
    );
}

/// Verifies: REQ-CONFIG-734. Technique: example. Oracle: specification --
/// a token pasted where a public key belongs is refused as a field of text
/// refuses it, by its kind, before it is read as a public key.
#[test]
fn a_token_pasted_as_a_key_is_called_out_as_a_token() {
    let token = ["gh", "p_", &"A1b2".repeat(9)].concat();
    let invalid = expect_invalid(&format!(
        "users:\n  - name: ada\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    \
         - user: ada\n      keys:\n        - {token:?}\n"
    ));
    assert_eq!(invalid.field, "ssh.users.keys");
    assert_eq!(invalid.problem, "this holds a token");
    assert_eq!(invalid.found, "a GitHub token");
    assert_eq!(invalid.expected, "a public key, as found in a .pub file");
}

/// Verifies: REQ-SEC-256. Technique: equivalence classes of what is
/// pasted where a public key's line belongs -- an armour folded onto one
/// line, one after a public key's comment, an age identity, OpenPGP's
/// secret key, a line that only names the words, a public key whose comment
/// names them. Oracle: the one judgement of a private key
/// (`atomos_secret_patterns::private_key`) -- each key called out by its
/// kind, the words alone no key: refused as the public key they are not, or
/// accepted in a public key's comment.
#[test]
fn a_private_key_of_any_kind_is_called_out_by_its_kind_and_the_words_alone_are_not_one() {
    let source = |key: &str| {
        format!(
            "users:\n  - name: ada\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        - {key:?}\n"
        )
    };
    let (begin, end) = ("-----BEGIN", "-----END");
    let body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
    let age = ["AGE-SECRET", "-KEY-1", &"Q".repeat(58)].concat();
    for (key, kind) in [
        (
            format!("{begin} OPENSSH PRIVATE KEY----- {body} {end} OPENSSH PRIVATE KEY-----"),
            "an OpenSSH private key",
        ),
        (
            format!("{EXAMPLE_KEY} {begin} OPENSSH PRIVATE KEY----- {body}"),
            "an OpenSSH private key",
        ),
        (age, "an age identity"),
        (
            format!("{begin} PGP PRIVATE KEY BLOCK-----\nlQOYBF\n{end} PGP PRIVATE KEY BLOCK-----"),
            "an OpenPGP secret key",
        ),
    ] {
        let invalid = expect_invalid(&source(&key));
        assert_eq!(invalid.problem, "this holds a private key", "{key}");
        assert_eq!(invalid.found, kind, "{key}");
        assert!(!invalid.found.contains("b3Bl"), "the key is not said");
    }
    let named = expect_invalid(&source("ssh-ed25519 PRIVATE KEY"));
    assert_eq!(named.field, "ssh.users.keys");
    assert_ne!(
        named.problem, "this holds a private key",
        "{}",
        named.problem
    );
    on_served(&format!(
        "users:\n  - name: ada\n    service: false\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         ssh:\n  reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        - \"{EXAMPLE_KEY} PRIVATE KEY\"\n"
    ))
    .expect("a public key whose comment names the words is accepted");
}

#[test]
fn keys_that_are_not_keys_are_rejected() {
    // A type sshd takes with a body that is not a key is a line pasted
    // badly, and is told so -- not told to make another kind of key.
    for bad in [
        "ssh-ed25519",
        "not-a-type AAAAB3Nza",
        "ssh-ed25519 short",
        "ssh-ed25519 !!!!!!!!!!!!!!!!!!",
    ] {
        let invalid = expect_invalid(&format!(
            "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {bad:?}\n"
        ));
        assert_eq!(invalid.field, "ssh.users.keys", "for {bad:?}");
        assert!(
            invalid.remedy.starts_with("paste the whole single line"),
            "for {bad:?}: {}",
            invalid.remedy
        );
    }
}

/// An RSA key of 3072 bits, as `ssh-keygen -t rsa -b 3072` made it: as long
/// as the BSI asks of RSA, and refused all the same.
const RSA_3072: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDFHunt468J1JRLcWk/Ue1ZBhMNkOUCyPwYNaWTrAhIKDAtAyXMPLajrdRWiPoFMqNKyo9LIwufCEQU8DKdpButRZCqtrityj9/amW7rzzqfUHN/xl1z05WnVYkWZDZtPiQaHU9swhw76gDhjKuRnbsSpjcm0daOqsSKPcw852gALzDGeCgY2qhuuRO9J6CrwWg69r/hxWgWUwpRjBdrKvxlJTsIYUw3Chkzi9tSi6HxEyUm4r77q4NHYbjt8D6i6QX2wm3RATOs6LQ1yE5iElSZ1GAqiCfb85hpYmZrxOJ0PkYG+Tdnmy3CfBPn6p9+vEThWDy0hnr6yezqmz4Uy3sKFmuUAOZfR4ACJi0pnfQCqoLOBgJ678OM1XPk51lXtQjo10kk6enpS8phhGhydUrZENse3Hd2f10jKjGLNHlPgGOzkE6fohjTQuo6fmA5OMWB32SQElGTe7roV2TcWUCJnJWolIT4wXj2h23iBG4Xv2P4tVLJIWVULW7Kuwgbd8= long@example";

/// The machine's file granting `nick` the one key `key`, on its ninth
/// line.
fn the_machine_granting(key: &str) -> String {
    format!(
        "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    \
         - user: nick\n      keys:\n        - {key:?}\n"
    )
}

/// Verifies: REQ-SEC-15. Technique: partition. Oracle: specification.
///
/// Over the key types OpenSSH writes in a .pub file: each type sshd on the
/// machine is told to refuse is a partition of its own, refused at its line
/// (the file's ninth) with its own reason -- RSA's naming the owner's
/// decision of 2026-12-24 -- and with the two ways that do sign in and the
/// commands that make them. A key the check passed and sshd then refused
/// would be a login that fails on the machine, with nothing at build time
/// saying why.
#[test]
fn every_key_type_but_ed25519_s_two_is_refused_at_its_line_with_why_and_what_signs_in() {
    for (key, why) in [
        (
            RSA_3072,
            "an RSA key, which atomos does not take for signing in",
        ),
        (
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=",
            "an ECDSA key on P-256",
        ),
        (
            "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ=",
            "an ECDSA key on P-384",
        ),
        (
            "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjE=",
            "an ECDSA key on P-521",
        ),
        (
            "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTY=",
            "a security key's ECDSA key on P-256",
        ),
        ("ssh-dss AAAAB3NzaC1kc3MAAACBAP", "a DSA key"),
    ] {
        let invalid = expect_invalid(&the_machine_granting(key));
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            ("ssh.users.keys", 9),
            "for {key}"
        );
        assert!(
            invalid.problem.starts_with(why),
            "for {key}: {}",
            invalid.problem
        );
        assert_eq!(
            invalid.remedy,
            "sign in with an Ed25519 key, made with `ssh-keygen -t ed25519`, or with a FIDO2 \
             security key's Ed25519 key (`sk-ssh-ed25519`), made with `ssh-keygen -t \
             ed25519-sk`, and give its .pub line here",
            "for {key}"
        );
        assert_eq!(
            invalid.expected,
            "one of ssh-ed25519, sk-ssh-ed25519@openssh.com, then a base64 body"
        );
    }
    let rsa = expect_invalid(&the_machine_granting(RSA_3072));
    assert!(
        rsa.problem.ends_with(
            "whoever has an RSA key makes a new one (the owner's decision of 2026-12-24, \
             D-20261224-0120-6)"
        ),
        "{}",
        rsa.problem
    );
}

/// Verifies: REQ-SEC-15. Technique: partition. Oracle: specification.
///
/// The accepted partition beside the refused ones above: the same grant,
/// an Ed25519 key as a .pub file holds it.
#[test]
fn an_ed25519_key_signs_in() {
    let source = format!(
        "users:\n  - name: nick\n    service: false\nnetworks:\n  - network: lan\n\
         ssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - \
         {EXAMPLE_KEY:?}\n"
    );
    if let Err(error) = on(LAN, &source) {
        panic!("{}", atomos_error::said(&error));
    }
}

#[test]
fn a_security_key_is_accepted() {
    // Ed25519 on a FIDO token: the private key never leaves it (Q-087).
    let source = format!(
        "{SERVING}{}",
        indoc! {"
            users:
              - name: nick
                service: false
            ssh:
              reachable_from: [lan]
              users:
                - user: nick
                  keys:
                    - sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA== nick@token
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
        "}
    );
    on(SERVED, &source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
fn a_relative_shell_is_rejected() {
    let invalid = expect_invalid("users:\n  - name: nick\n    service: false\n    shell: bash\n");
    assert_eq!(invalid.field, "users.shell");
}

#[test]
fn a_shell_that_would_end_its_field_or_its_account_is_rejected() {
    // A newline in the shell is a second line in /etc/passwd: an account of
    // its own, with whatever id it says and an empty password field.
    for bad in [
        "/bin/bash\nevil::0:0::/:/bin/sh",
        "/bin/bash:extra",
        "/bin/ba\tsh",
    ] {
        let invalid = expect_invalid(&format!(
            "users:\n  - name: nick\n    service: false\n    shell: {bad:?}\n"
        ));
        assert_eq!(invalid.field, "users.shell", "for {bad:?}");
        assert!(invalid.problem.contains("colon"), "{}", invalid.problem);
    }
}

#[test]
fn an_address_with_a_sign_in_front_is_not_an_address() {
    // Read as numbers, `+9` is 9 -- but what goes into Kea, Unbound and
    // nftables is the text, and each refuses it there.
    for address in ["+192.168.10.1/24", "192.168.10.1/+24", "192.+168.10.1/24"] {
        let invalid = expect_invalid_on(
            LAN,
            &format!("networks:\n  - network: lan\n    address: \"{address}\"\n"),
        );
        assert_eq!(invalid.field, "networks.address", "for {address}");
    }
    let invalid = expect_invalid("dns:\n  upstream: [\"+9.9.9.9\", 149.112.112.112]\n");
    assert_eq!(invalid.field, "dns.upstream");
}

#[test]
fn root_is_not_an_account_to_declare() {
    let invalid = expect_invalid("users:\n  - name: root\n    service: false\n");
    assert_eq!(invalid.field, "users.name");
    assert!(
        invalid.problem.contains("every image"),
        "{}",
        invalid.problem
    );
}

#[test]
fn a_key_on_more_than_one_line_is_rejected() {
    // authorized_keys is read a line at a time: the second line would be one
    // nothing here checked, options and a refused key type included.
    // `\n` inside double quotes, which YAML reads as a newline.
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyBodyForTestingOnly c\\n\
               from=* ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY";
    let invalid = expect_invalid(&format!(
        "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - \"{key}\"\n"
    ));
    assert_eq!(invalid.field, "ssh.users.keys");
    assert!(
        invalid.problem.contains("more than one line"),
        "{}",
        invalid.problem
    );
}

#[test]
fn nologin_is_a_perfectly_good_shell() {
    alone("users:\n  - name: svc\n    service: false\n    shell: /usr/sbin/nologin\n")
        .expect("a service account is still an account");
}

#[test]
fn a_bad_group_name_is_rejected_and_names_the_group_field() {
    for bad in ["Sudo", "2wheel", "sudo group", "sudo:x"] {
        let invalid = expect_invalid(&format!(
            "users:\n  - name: nick\n    service: false\n    groups: [{bad:?}]\n"
        ));
        assert_eq!(invalid.field, "users.groups", "for {bad:?}");
        assert!(invalid.remedy.contains("numeric id"), "{}", invalid.remedy);
    }
}

/// Technique: equivalence partitioning of groups -- the one that opens the
/// cards, and one beside it -- for a person and a program. Oracle:
/// decision 0293's rule 1, no account granted a card's primary node, a
/// service's no more than a person's (the coordinator, 2026-12-25); the
/// refusal names everything else the group opens, cameras and framebuffer
/// devices, and the way a service reaches a camera instead (Q-593).
#[test]
fn no_account_joins_the_group_that_opens_the_graphics_cards() {
    for service in [false, true] {
        let invalid = expect_invalid(&format!(
            "users:\n  - name: ada\n    service: {service}\n    groups: [sudo, video]\n"
        ));
        assert_eq!(invalid.field, "users.groups");
        assert_eq!(invalid.found, "\"video\"");
        for named in [
            "a person's or a service's",
            "whenever no session holds the card",
            "decision 0293, rule 1",
            "camera's V4L2 node (/dev/video*)",
            "framebuffer device (/dev/fb*)",
        ] {
            assert!(
                invalid.problem.contains(named),
                "{named}: {}",
                invalid.problem
            );
        }
        assert_eq!(
            invalid.expected,
            "a group that grants no graphics card, camera or framebuffer device"
        );
        assert!(
            invalid.remedy.starts_with("leave it out: "),
            "{}",
            invalid.remedy
        );
        assert!(
            invalid
                .remedy
                .ends_with("takes it from PipeWire, never from /dev/video* (Q-593, decision 0223)"),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn a_long_bad_key_is_truncated_in_the_error() {
    // The `found` field goes into a message a person reads; a 400-character
    // key body would bury everything around it.
    let long = format!("ssh-bogus {}", "A".repeat(400));
    let invalid = expect_invalid(&format!(
        "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {long:?}\n"
    ));
    assert!(
        invalid.found.contains("..."),
        "not truncated: {}",
        invalid.found
    );
    assert!(
        invalid.found.len() < 80,
        "still too long: {}",
        invalid.found.len()
    );
}
