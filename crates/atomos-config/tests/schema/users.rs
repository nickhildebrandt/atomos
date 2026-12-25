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

#[test]
fn a_key_sshd_is_told_to_refuse_is_refused_here_and_says_what_to_use() {
    // The server accepts Ed25519 and RSA with SHA-2. A key the check passed
    // and sshd then refused would be a login that fails on the machine, with
    // nothing at build time saying why.
    for refused in [
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=",
        "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTY=",
    ] {
        let invalid = expect_invalid(&format!(
            "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {refused:?}\n"
        ));
        assert!(
            invalid
                .problem
                .contains("a key type sshd on this machine is told not to accept"),
            "for {refused}: {}",
            invalid.problem
        );
        assert!(
            invalid.remedy.contains("ssh-keygen -t ed25519"),
            "{}",
            invalid.remedy
        );
    }
}

/// An RSA key of 2048 bits and one of 3072, as `ssh-keygen` made them.
const RSA_2048: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDbSoGj0TYRfRlZ128MBppPBHFMKdrPC2wuPeUmDAMn1xFmGb1bwD0ZCjDIrkyZh5YnkBSiCXnfrYILyi1pkwNz1nZk04zAV+pNlaYw58/Yn8zs+M+UT2XW8rv7+0M0gVz2n26h0Ipw7qkNfb+FXePESUc6+WssQLBx2vEVu+ImVpSUFTv8QreG/8g3y0AdR5TnvYCAMn+60UPrvEIpfZ/CQxzZj9G9WxXWdVGrq3xDTikUTXlcU6fVEbVFBZj0ZkMr9NPZKYPttRZzDojrTKTkTcvWihpdfNhrnIMTVliqk1pUsY6OcBVEFluAwYM8uG262krtYrFmRO1dII16sotd short@example";

const RSA_3072: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDFHunt468J1JRLcWk/Ue1ZBhMNkOUCyPwYNaWTrAhIKDAtAyXMPLajrdRWiPoFMqNKyo9LIwufCEQU8DKdpButRZCqtrityj9/amW7rzzqfUHN/xl1z05WnVYkWZDZtPiQaHU9swhw76gDhjKuRnbsSpjcm0daOqsSKPcw852gALzDGeCgY2qhuuRO9J6CrwWg69r/hxWgWUwpRjBdrKvxlJTsIYUw3Chkzi9tSi6HxEyUm4r77q4NHYbjt8D6i6QX2wm3RATOs6LQ1yE5iElSZ1GAqiCfb85hpYmZrxOJ0PkYG+Tdnmy3CfBPn6p9+vEThWDy0hnr6yezqmz4Uy3sKFmuUAOZfR4ACJi0pnfQCqoLOBgJ678OM1XPk51lXtQjo10kk6enpS8phhGhydUrZENse3Hd2f10jKjGLNHlPgGOzkE6fohjTQuo6fmA5OMWB32SQElGTe7roV2TcWUCJnJWolIT4wXj2h23iBG4Xv2P4tVLJIWVULW7Kuwgbd8= long@example";

#[test]
fn an_rsa_key_shorter_than_the_bsi_s_three_thousand_bits_is_refused_by_its_length() {
    // sshd on the machine refuses it (`RequiredRSASize 3072`): refused here
    // first, with its length and what to make instead.
    let granted = |key: &str| {
        format!(
            "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {key:?}\n"
        )
    };
    let invalid = expect_invalid(&granted(RSA_2048));
    assert_eq!(invalid.field, "ssh.users.keys");
    assert!(
        invalid.problem.contains("an RSA key of 2048 bits"),
        "{}",
        invalid.problem
    );
    assert!(
        invalid.remedy.contains("ssh-keygen -t rsa -b 4096"),
        "{}",
        invalid.remedy
    );
    // Bodies that are not an RSA key, under RSA's name: an Ed25519 key's,
    // which is base64 of another type; one that is not whole base64; one
    // with more padding than base64 has.
    for body in [
        "AAAAC3NzaC1lZDI1NTE5AAAAIOwGdMk1zxzW4kpdvTSxQkrHpz5bb4iRl8gz8ZNkoub1",
        "AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse",
        "AAAAAAAAAAAA====",
    ] {
        let invalid = expect_invalid(&granted(&format!("ssh-rsa {body}")));
        assert!(
            invalid.problem.contains("not an RSA public key"),
            "{body}: {}",
            invalid.problem
        );
    }
}

#[test]
fn an_rsa_key_of_three_thousand_and_seventy_two_bits_is_accepted() {
    // Granted, as a key on an account has to be: the ssh block names it --
    // and one of 4096, whose body ends in two characters of padding.
    for key in [RSA_3072, RSA_4096] {
        let source = format!(
            "users:\n  - name: nick\n    service: false\nnetworks:\n  - network: lan\n\
             ssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {key:?}\n"
        );
        if let Err(error) = on(LAN, &source) {
            panic!("{key} was refused: {}", atomos_error::said(&error));
        }
    }
}

/// RSA keys of 3070 bits, whose modulus has no zero byte in front of it as a
/// key of a multiple of eight has, and of 4096, as `ssh-keygen` made them.
const RSA_3070: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgDYrm9kLBFglvhFYLda7iISOmagbWfBL9VYS5320uzhuUP9nWPYqAG8ZCqlF+vsTe3A7IeHjTYU8MB1a7iG2Vd0+9GMecYiJGVT6ZpD3UqBBsJ0qcN7Y4Fo+0u+A9PeergT17QUhsKZzmHhft2yax08Hg8yCHwSGOyKJxK9sASI8K5ZZ4GNliCA+fnwkGi2vPkqOgbIyfqvxOnWlZZEsZJ+ZHo2VEYOcBLy+VmzMp1FUP6qiBGJc0g7+2ntVZJK5wyBh8km9SJycUn36dd76UBbJ4KPOxW4kpucDpOacaOugvxEG1iSNvPSux2Yhp/HCMyVnqHPhG9BFtth/ohKJd/Qj09FJk6L6i+hb8p90yGAsucNAnEBTtIiso5oXFwMQaE8r3wCvPRlmgT+2FCloh3Gjsz5W63PPiRuLQvfhveEefID/w1AfFzLS9pV8CUw7bpP0srQkD+2EZPmLfa9x7hndGbgnP+Anr1ySYnuCKwuXjaULigroRlQe+hPxrWg+yw== odd@example";

const RSA_4096: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQCt/B8brK+p82JFJulW/dSnLBFS2JZVBY6GBKz8Nt/Q6cv9zxGqju0yN9iMasjkAjHbLk9oEWML+HbxoWrqni6UDyrK7XiEmSmvaZOuNGwAeCuRspeuxFZ+plCLyxY2WI3vH7A68DluHvX5IWejv1EeKLPnVsPUY+1CuO8gKL4I/B1fmtSoyh9FrXc5tlcuhTlstxl3G5i5mKo+Lc+gwHV95rheCDStmHtUoMnyy3M51uByVeE79aizsLfwCyLYIKro194cwLtunrfMVxwM1m0OSRVWXTsfj42ZFbCbwaxt4p2flfIBe+++48AUG5JveM1YmRVzhSyFGDHBIe0hRbyPS8HcwUacJ+EwOE2Kd0z05LR0MNLX95husvagc4txYdfG2XAQ81zlvyws6w77sSs8PlsKIG6IgfcAFeUp4h7YS2h8g2KPzQTBwUZ7r8JAPm5e/zf9XifZ9Y7seP6tml6F064VxppIqHaOKSWu5qc37lMpRt5xjL24FEXnxQuJcvDCoHw6/7aufIcpr8S1a7CkRlm8/EkokLegfSoOKfsuw9nksgWpQ6l+EHw7YgLX4VbLfqNu8kmxahVWJ0kc9OFgtzrc35bnRC7Fr/hFlunCce7uqI9dwn7qPAMvlN24+z2Vqt7VyH1ilUOUAuIb+M5dA5XzsHvnOWIA9t5N02kPuw== four@example";

#[test]
fn an_rsa_key_s_length_is_counted_to_the_bit() {
    let invalid = expect_invalid(&format!(
        "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {RSA_3070:?}\n"
    ));
    assert!(
        invalid.problem.contains("an RSA key of 3070 bits"),
        "{}",
        invalid.problem
    );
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
