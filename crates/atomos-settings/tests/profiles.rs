// SPDX-License-Identifier: Apache-2.0

//! The profiles a machine's networks become (Q-052, Q-060): what the image
//! declares, bound by what the settings say, and nothing else.

use atomos_settings::{Address, Declared, Settings, Unbound, profiles};

/// A gateway's three networks: one it runs on a socket of its own, a guest
/// network tagged on the same socket, and a wireless one it joins and routes
/// out of.
fn declared() -> Vec<Declared> {
    vec![
        Declared {
            name: "private".to_owned(),
            address: Address::Manual("192.168.10.1/24".to_owned()),
            vlan: Some(10),
            public: false,
            wlan: None,
        },
        Declared {
            name: "guests".to_owned(),
            address: Address::Manual("192.168.40.1/24".to_owned()),
            vlan: Some(40),
            public: false,
            wlan: None,
        },
        Declared {
            name: "office".to_owned(),
            address: Address::Dhcp,
            vlan: None,
            public: true,
            wlan: Some("Office 5GHz".to_owned()),
        },
    ]
}

fn settings(hostname: &str) -> Settings {
    Settings::read(&format!(
        "settings: 1\nhostname: {hostname}\nnetworks:\n  - name: private\n    port: \
         a4:bb:6d:00:1f:02\n    tagged: false\n  - name: guests\n    port: a4:bb:6d:00:1f:02\n    \
         tagged: true\n  - name: office\n    port: a4:bb:6d:00:1f:09\n    tagged: false\nvault:\n  \
         unlock: tpm\n"
    ))
    .expect("settings")
}

fn file<'a>(files: &'a [atomos_settings::File], path: &str) -> &'a atomos_settings::File {
    files
        .iter()
        .find(|file| file.path == path)
        .unwrap_or_else(|| {
            panic!(
                "no {path} among {:?}",
                files.iter().map(|f| &f.path).collect::<Vec<_>>()
            )
        })
}

#[test]
fn every_socket_gets_its_name_and_every_network_its_profile() {
    let files = profiles(&declared(), &settings("gw01")).expect("bound");
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "etc/NetworkManager/system-connections/guests.nmconnection",
            "etc/NetworkManager/system-connections/office.nmconnection",
            "etc/NetworkManager/system-connections/private.nmconnection",
            "etc/systemd/network/10-atomos-office.link",
            "etc/systemd/network/10-atomos-private.link",
        ],
        "a link per socket, by its untagged network, and a profile per network"
    );

    let link = &file(&files, "etc/systemd/network/10-atomos-private.link").contents;
    assert!(
        link.contains("[Match]\nMACAddress=a4:bb:6d:00:1f:02\n"),
        "{link}"
    );
    assert!(link.contains("[Link]\nName=private\n"), "{link}");

    let private = file(
        &files,
        "etc/NetworkManager/system-connections/private.nmconnection",
    );
    assert_eq!(
        private.mode, 0o600,
        "NetworkManager refuses one anybody can read"
    );
    for line in [
        "id=private\n",
        "type=ethernet\n",
        "interface-name=private\n",
        "method=manual\naddress1=192.168.10.1/24\nnever-default=true\n",
        "[ipv6]\nmethod=disabled\n",
    ] {
        assert!(
            private.contents.contains(line),
            "{line:?} in:\n{}",
            private.contents
        );
    }

    let guests = &file(
        &files,
        "etc/NetworkManager/system-connections/guests.nmconnection",
    )
    .contents;
    assert!(
        guests.contains("type=vlan\n")
            && guests.contains("[vlan]\nid=40\nparent=private\nflags=1\n"),
        "a VLAN device on the socket's untagged network:\n{guests}"
    );

    let office = &file(
        &files,
        "etc/NetworkManager/system-connections/office.nmconnection",
    )
    .contents;
    for line in [
        "type=wifi\n",
        "ssid=Office 5GHz\n",
        "psk-flags=1\n",
        "method=auto\n",
    ] {
        assert!(office.contains(line), "{line:?} in:\n{office}");
    }
    assert!(
        !office.contains("never-default"),
        "the way out is the public network's:\n{office}"
    );
    assert!(
        !office.contains("psk="),
        "no secret in a profile:\n{office}"
    );
}

#[test]
fn a_network_keeps_its_identity_on_its_machine_and_nowhere_else() {
    let uuid = |hostname: &str, network: &str| -> String {
        let files = profiles(&declared(), &settings(hostname)).expect("bound");
        let contents = &file(
            &files,
            &format!("etc/NetworkManager/system-connections/{network}.nmconnection"),
        )
        .contents;
        contents
            .lines()
            .find_map(|line| line.strip_prefix("uuid="))
            .expect("a uuid")
            .to_owned()
    };
    assert_eq!(uuid("gw01", "private"), uuid("gw01", "private"), "§13");
    assert_ne!(uuid("gw01", "private"), uuid("gw01", "guests"));
    assert_ne!(uuid("gw01", "private"), uuid("gw02", "private"));
    let shape: Vec<usize> = uuid("gw01", "private").split('-').map(str::len).collect();
    assert_eq!(shape, [8, 4, 4, 4, 12]);
}

#[test]
fn a_binding_that_does_not_fit_the_image_is_refused() {
    let mut fewer = declared();
    fewer.retain(|network| network.name != "office");
    assert_eq!(
        profiles(&fewer, &settings("gw01")),
        Err(Unbound::NotDeclared("office".to_owned()))
    );

    let mut more = declared();
    more.push(Declared {
        name: "lab".to_owned(),
        address: Address::Dhcp,
        vlan: None,
        public: false,
        wlan: None,
    });
    assert_eq!(
        profiles(&more, &settings("gw01")),
        Err(Unbound::NotBound("lab".to_owned()))
    );

    let mut idless = declared();
    idless[1].vlan = None;
    assert_eq!(
        profiles(&idless, &settings("gw01")),
        Err(Unbound::TaggedWithoutId("guests".to_owned()))
    );

    let mut wireless = declared();
    wireless[1].wlan = Some("Guests".to_owned());
    assert_eq!(
        profiles(&wireless, &settings("gw01")),
        Err(Unbound::TaggedWireless("guests".to_owned()))
    );

    let mut pppoe = declared();
    pppoe[2].address = Address::Pppoe {
        username: "isp-user".to_owned(),
    };
    pppoe[2].wlan = None;
    let refused = profiles(&pppoe, &settings("gw01")).expect_err("Q-112");
    assert!(refused.to_string().contains("Q-112"), "{refused}");
}

/// What NetworkManager makes of a keyfile: its own, as `nmcli --offline`
/// writes it back -- every key and value of ours has to be in it, so that a
/// value it dropped or changed is one this test does not let through.
#[test]
#[ignore = "an oracle: needs nmcli, and the mechanism stage runs it"]
fn nmcli_reads_every_profile_as_written() {
    use std::io::Write as _;
    let files = profiles(&declared(), &settings("gw01")).expect("bound");
    for profile in files
        .iter()
        .filter(|file| file.path.ends_with(".nmconnection"))
    {
        let mut nmcli = std::process::Command::new("nmcli")
            .args(["--offline", "connection", "modify", "connection.zone", ""])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("nmcli runs");
        nmcli
            .stdin
            .take()
            .expect("its input")
            .write_all(profile.contents.as_bytes())
            .expect("written");
        let read = nmcli.wait_with_output().expect("it answers");
        let theirs = String::from_utf8_lossy(&read.stdout);
        assert!(
            read.status.success(),
            "{}: {}{theirs}",
            profile.path,
            String::from_utf8_lossy(&read.stderr)
        );
        let pairs = |text: &str| -> Vec<(String, String)> {
            let mut section = String::new();
            text.lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .filter_map(|line| {
                    if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                        section = name.to_owned();
                        return None;
                    }
                    let (key, value) = line.split_once('=')?;
                    Some((format!("{section}.{key}"), value.to_owned()))
                })
                .collect()
        };
        let theirs = pairs(&theirs);
        for pair in pairs(&profile.contents) {
            assert!(
                theirs.contains(&pair),
                "{}: NetworkManager does not keep {pair:?}; it wrote back {theirs:?}",
                profile.path
            );
        }
    }
}
