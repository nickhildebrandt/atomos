// SPDX-License-Identifier: Apache-2.0

//! What `sshd` and the login it opens are told: keys alone, no forwarding,
//! the register's algorithms, the accounts the block names, and the PAM
//! stack whose last writer of the session's environment is the command
//! line's locale.

use super::common::{self, files::text};
use super::{
    CERTIFICATE, CLIENT_CONFIGURATION, CONFIGURATION, DEBIANS_STACK, GRANTED, OpensshPackaging,
    PROJECT, REVOKED, Stack, certified,
};

/// Verifies: REQ-CLI-297. Technique: partition. Oracle: specification (Debian's
/// `/etc/pam.d/sshd` of openssh-server 1:10.0p1-7+deb13u4; decision 0413
/// point 6).
#[test]
fn a_login_s_last_writer_of_its_environment_is_the_command_line_s_locale() {
    // sshd's stack is Debian's, its lines in their order, but for its read
    // of the machine's /etc/default/locale: the command line's locale is
    // the last line that writes the session's environment -- after
    // pam_systemd, which Debian's sessions hold, and Debian's pam_env --
    // and only pam_selinux's opening, which writes none, and the password
    // stack come after it.
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    let stack = text(&image, "/etc/pam.d/sshd");
    let lines: Vec<String> = stack
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let rule = line.split_once(" #").map_or(line, |(rule, _)| rule);
            rule.split_whitespace().collect::<Vec<_>>().join(" ")
        })
        .collect();
    assert_eq!(
        lines,
        [
            "@include common-auth",
            "account required pam_nologin.so",
            "@include common-account",
            "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so \
             close",
            "session required pam_loginuid.so",
            "session optional pam_keyinit.so force revoke",
            "@include common-session",
            "session optional pam_motd.so motd=/run/motd.dynamic",
            "session optional pam_motd.so noupdate",
            "session optional pam_mail.so standard noenv",
            "session required pam_limits.so",
            "session required pam_env.so",
            "session required pam_env.so readenv=0 user_readenv=0 \
             conffile=/etc/security/command-line-locale.conf",
            "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so \
             open",
            "@include common-password",
        ]
    );
}

/// Verifies: REQ-CLI-297. Technique: partition. Oracle: specification (Debian's
/// `/etc/pam.d/sshd` of openssh-server 1:10.0p1-7+deb13u4, read off a Debian
/// 13 machine).
#[test]
fn a_login_s_stack_is_debian_s_but_for_the_locale_it_reads() {
    // atomos's stack is Debian's as the package left it, every line in its
    // place, comments too: but for Debian's read of /etc/default/locale and
    // the two lines that say why, and the command line's locale with its two
    // in their place.
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    let ours = text(&image, "/etc/pam.d/sshd");
    let dropped = [
        "# In Debian 4.0 (etch), locale-related environment variables were moved to",
        "# /etc/default/locale, so read that as well.",
        "session    required     pam_env.so envfile=/etc/default/locale",
    ];
    let added = [
        "# The command line's locale (decision 0413 point 6), the last writer of the",
        "# session's environment.",
        "session\trequired\tpam_env.so readenv=0 user_readenv=0 \
         conffile=/etc/security/command-line-locale.conf",
    ];
    let debians: Vec<&str> = DEBIANS_STACK.lines().collect();
    let at = debians
        .iter()
        .position(|line| *line == dropped[0])
        .unwrap_or_else(|| panic!("Debian's stack reads the locale:\n{DEBIANS_STACK}"));
    assert_eq!(debians[at..at + 3], dropped, "{DEBIANS_STACK}");
    let mut expected = debians;
    expected.splice(at..at + 3, added);
    // atomos's header of comments above it, and nothing else.
    let lines: Vec<&str> = ours.lines().collect();
    let header = lines
        .len()
        .checked_sub(expected.len())
        .unwrap_or_else(|| panic!("atomos's stack is shorter than Debian's:\n{ours}"));
    assert!(
        lines[..header].iter().all(|line| line.starts_with('#')),
        "{ours}"
    );
    assert_eq!(lines[header..], expected, "{ours}");
}

/// Verifies: REQ-CLI-297. Technique: partition -- Debian's stack changed in
/// its place, moved to the vendor's directory. Oracle: specification (the
/// review of commandlinelocale, finding 3: atomos's stack, written whole,
/// drops what it does not know).
#[test]
fn a_package_whose_sshd_stack_is_not_debian_s_is_refused() {
    for (stack, packaged) in [
        (Stack::Changed, "/etc/pam.d/sshd"),
        (Stack::Vendor, "/usr/lib/pam.d/sshd"),
    ] {
        let mut image = common::image();
        let sandbox = OpensshPackaging {
            stack,
            ..OpensshPackaging::default()
        };
        let Err(why) = common::try_build_into(&mut image, &common::on(PROJECT, GRANTED), &sandbox)
        else {
            panic!("a stack atomos's would drop lines of was written over: {packaged}");
        };
        assert!(
            why.contains(&format!(
                "the package's sshd stack, {packaged}, is not Debian's of openssh-server \
                 1:10.0p1-7+deb13u4"
            )),
            "{why}"
        );
    }
}

/// Verifies: REQ-CLI-297. Technique: partition -- the stack a package
/// keeps that is atomos's own. Oracle: specification (the interdiff review
/// of commandlinelocale, finding 3: the allowance `run0`'s stack has).
#[test]
fn a_package_that_kept_atomos_s_own_sshd_stack_is_built_as_before() {
    // dpkg keeps a conffile changed since it was installed: an image whose
    // server was installed with atomos's stack in place still holds it, and
    // the step writes the same stack again rather than refusing its own.
    let ours = text(
        &common::build_on(PROJECT, GRANTED, &OpensshPackaging::default()),
        "/etc/pam.d/sshd",
    );
    let sandbox = OpensshPackaging {
        kept: Some(ours.clone()),
        ..OpensshPackaging::default()
    };
    let image = common::build_on(PROJECT, GRANTED, &sandbox);
    assert_eq!(text(&image, "/etc/pam.d/sshd"), ours);
}

#[test]
fn keys_are_the_only_way_in() {
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);

    for line in [
        "PubkeyAuthentication yes",
        "AuthenticationMethods publickey",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "PermitEmptyPasswords no",
        // One file of keys, root's, the one `users` writes: never the
        // account's home, and not `authorized_keys2`.
        "AuthorizedKeysFile /etc/atomos/ssh/%u\n",
        "PermitRootLogin no",
    ] {
        assert!(written.contains(line), "{line} is missing:\n{written}");
    }
}

#[test]
fn nothing_is_carried_through_the_connection_but_the_session() {
    // A forwarded port is a way into a network for something that was only
    // allowed a shell.
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);

    for line in [
        "AllowTcpForwarding no",
        "AllowAgentForwarding no",
        "AllowStreamLocalForwarding no",
        "GatewayPorts no",
        "PermitTunnel no",
        "X11Forwarding no",
        "PermitUserEnvironment no",
        "DisableForwarding yes",
        "GSSAPIAuthentication no",
        "HostbasedAuthentication no",
        "IgnoreRhosts yes",
        "UsePAM yes",
        "MaxStartups 10:30:60",
        "PerSourcePenalties yes",
        "LogLevel VERBOSE",
        "Compression no",
    ] {
        assert!(written.contains(line), "{line} is missing:\n{written}");
    }
}

/// Verifies: REQ-SEC-253. Technique: partition. Oracle: specification.
///
/// Each list of algorithms `sshd` is told, as the cryptography register's
/// SSH rows say it, whole and once:
/// written out rather than left to the distribution -- "whatever this build
/// of OpenSSH defaults to" is not something anybody can check, and it is
/// not the same on two distributions.
#[test]
fn the_algorithms_are_the_register_s_written_out() {
    use atomos_cryptography::policy::SSH;
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);
    for (keyword, list) in [
        ("KexAlgorithms", SSH.key_exchange),
        ("Ciphers", SSH.ciphers),
        ("MACs", SSH.macs),
        ("HostKeyAlgorithms", SSH.host_keys),
        ("PubkeyAcceptedAlgorithms", SSH.person_keys),
        ("CASignatureAlgorithms", SSH.authorities),
    ] {
        let line = format!("{keyword} {list}");
        assert_eq!(
            written
                .lines()
                .filter(|said| said.starts_with(&format!("{keyword} ")))
                .collect::<Vec<_>>(),
            [line.as_str()],
            "{written}"
        );
    }
    assert!(written.contains("RekeyLimit 1G 1h"), "{written}");
    // A security key only when it is touched (Q-087).
    assert!(
        written.contains("PubkeyAuthOptions touch-required"),
        "{written}"
    );
}

/// Verifies: REQ-SEC-15. Technique: partition. Oracle: specification.
///
/// Each list of algorithms a key is judged by, as the server and the
/// machine's own client are told it, whole: a person's key, a host key and
/// an authority's signature, Ed25519 each, on a security key or not.
#[test]
fn the_server_and_its_client_offer_ed25519_alone() {
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);
    for line in [
        "PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,\
         sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com\n",
        "HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519\n",
        "CASignatureAlgorithms ssh-ed25519\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    let image = common::build_config(
        &certified(Some(CERTIFICATE), &[REVOKED]),
        &OpensshPackaging::default(),
    );
    let client = text(&image, CLIENT_CONFIGURATION);
    assert!(
        client.contains(
            "\n    StrictHostKeyChecking yes\n    HostKeyAlgorithms \
             ssh-ed25519-cert-v01@openssh.com,ssh-ed25519\n    CASignatureAlgorithms \
             ssh-ed25519\n    PubkeyAcceptedAlgorithms ssh-ed25519,\
             ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,\
             sk-ssh-ed25519-cert-v01@openssh.com\n    KexAlgorithms \
             mlkem768x25519-sha256\n    Ciphers aes256-gcm@openssh.com\n    MACs \
             hmac-sha2-512-etm@openssh.com\n"
        ),
        "{client}"
    );
}

/// Verifies: REQ-SEC-253. Technique: partition. Oracle: specification.
///
/// The machine's own client, in its `Host` block of the project's machines,
/// asks for the cryptography register's key exchange, cipher and MAC alone:
/// between atomos's machines the highest key exchange alone
/// (D-20261227-1555-8), each list once, as the register says it.
#[test]
fn the_machine_s_own_client_asks_a_project_s_machine_for_the_register_s_lists() {
    use atomos_cryptography::policy::SSH;
    let image = common::build_config(
        &certified(Some(CERTIFICATE), &[REVOKED]),
        &OpensshPackaging::default(),
    );
    let client = text(&image, CLIENT_CONFIGURATION);
    // The first `Host` block, to the blank line after it.
    let block = client
        .split_once("\nHost ")
        .and_then(|(_, block)| block.split_once("\n\n"))
        .map_or_else(|| panic!("no Host block:\n{client}"), |(block, _)| block);
    for (keyword, list) in [
        ("KexAlgorithms", SSH.key_exchange),
        ("Ciphers", SSH.ciphers),
        ("MACs", SSH.macs),
    ] {
        let said: Vec<&str> = block
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix(&format!("{keyword} ")))
            .collect();
        assert_eq!(said, [list], "{keyword} in:\n{client}");
    }
}

#[test]
fn only_the_accounts_the_block_names_may_log_in() {
    // `archivist` is an account with a key on it, which is exactly the situation
    // this is about: a key is not a permission.
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);

    assert!(written.contains("AllowUsers nick"), "{written}");
    assert!(
        !written.contains("archivist"),
        "an account with keys and no grant stays out:\n{written}"
    );
}
