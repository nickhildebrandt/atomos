// SPDX-License-Identifier: Apache-2.0

//! A person's profiles (roadmap M21.31's first part): each kind written as
//! its golden file says and read back the same -- the goldens the fuzz
//! target `read_profile` starts from; every bound and every secret in the
//! wrong place refused naming why; a tunnel's private key printed as its
//! kind alone and equal to its text alone; what the plan declares left to
//! nobody (T0); and the directory they are kept in -- written whole and readable
//! by the reconciler alone, listed in order with a broken file said and
//! leftovers passed over, bounded, and a profile taken away.

use std::os::unix::fs::PermissionsExt as _;

use atomos_network_manager::profile::store::{self, Profiles, Unread};
use atomos_network_manager::profile::{
    self, Error, Kind, MOST_PROFILES, Owner, PrivateKey, Profile, Refusal, Wired, Wireguard, Wlan,
    admit, read,
};
use atomos_network_manager::supplicant::network::{Block, KeyManagement, Passphrase, Protection};
use atomos_network_manager::wifi::security::Proven;
use atomos_network_plan::{InterfaceName, Link, LinkKind, Peer, Plan, Prefix, SecretReference};
use proptest::prelude::{ProptestConfig, prop_assert, proptest};

/// A `WireGuard` key of zeros, as `wg` prints one: no key anybody holds.
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn named(name: &str) -> InterfaceName {
    InterfaceName::try_from(name.to_owned()).expect("a link's name")
}

fn prefix(text: &str) -> Prefix {
    serde_json::from_value(serde_json::Value::String(text.to_owned())).expect("a prefix")
}

fn wlan() -> Profile {
    Profile {
        name: "Home".to_owned(),
        owner: Owner::User(1000),
        autoconnect: true,
        kind: Kind::Wlan(Wlan {
            ssid: "686f6d65".to_owned(),
            hidden: false,
            proven: Proven::Sae,
            frequencies: vec![5180, 2412],
            passphrase: None,
        }),
    }
}

fn wired() -> Profile {
    Profile {
        name: "Dock".to_owned(),
        owner: Owner::User(1000),
        autoconnect: true,
        kind: Kind::Wired(Wired {
            card: named("enp0s31f6"),
        }),
    }
}

fn wireguard() -> Profile {
    Profile {
        name: "Office tunnel".to_owned(),
        owner: Owner::Everyone,
        autoconnect: false,
        kind: Kind::Wireguard(Wireguard {
            link: named("wg-office"),
            addresses: vec![prefix("10.8.0.2/32")],
            peer: Peer {
                public: KEY.to_owned(),
                allowed: vec![prefix("10.8.0.0/24")],
                endpoint: Some("vpn.example.org:51820".to_owned()),
                keepalive: Some(25),
            },
            private_key: Some(PrivateKey::new(KEY.to_owned())),
        }),
    }
}

/// The golden file `name` of the profiles: what `made` writes. Written
/// with `ATOMOS_BLESS=1`; the fuzz target's seed of the same name is the
/// same file.
fn golden(name: &str, made: &Profile) {
    let root = env!("CARGO_MANIFEST_DIR");
    let path = format!("{root}/tests/fixtures/profiles/{name}");
    let seed = format!("{root}/../../fuzz/corpus/read_profile/{name}");
    let written = String::from_utf8(made.json().expose_secret().clone()).expect("text");
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::write(&path, &written).expect("the golden written");
        std::fs::write(&seed, &written).expect("the seed written");
    }
    let kept = std::fs::read_to_string(&path).expect("the golden");
    assert_eq!(kept, written, "{name}: bless it with ATOMOS_BLESS=1");
    assert_eq!(std::fs::read_to_string(&seed).expect("the seed"), written);
    assert_eq!(read(kept.as_bytes()).expect("the golden read"), *made);
}

#[test]
fn each_kind_is_written_as_its_golden_file_and_read_back_the_same() {
    golden("wlan.json", &wlan());
    golden("wired.json", &wired());
    golden("wireguard.json", &wireguard());
}

/// `profile` with its kind changed by `change`.
fn altered(mut profile: Profile, change: impl FnOnce(&mut Kind)) -> Profile {
    change(&mut profile.kind);
    profile
}

/// A change of a `WireGuard` client, and what its refusal says.
type Breach = (fn(&mut Wireguard), &'static str);

/// Why `profile`, written and read, is refused.
fn refusal_of(profile: &Profile) -> String {
    read(profile.json().expose_secret())
        .expect_err("refused")
        .to_string()
}

#[test]
fn every_bound_is_held_and_its_breach_named() {
    let mut nameless = wlan();
    nameless.name = String::new();
    let mut long = wlan();
    long.name = "x".repeat(65);
    let mut control = wlan();
    control.name = "a\u{7}b".to_owned();
    for profile in [nameless, long, control] {
        assert_eq!(
            refusal_of(&profile),
            "the profile's name is 1 to 64 bytes, no control character among them"
        );
    }
    for ssid in ["", "686f6d6", "486F6D65", "zz", &"61".repeat(33)] {
        let profile = altered(wlan(), |kind| {
            if let Kind::Wlan(wlan) = kind {
                wlan.ssid = ssid.to_owned();
            }
        });
        assert_eq!(
            refusal_of(&profile),
            "the profile's ssid is 1 to 32 bytes, in lowercase hexadecimal",
            "{ssid}"
        );
    }
    let mut everyone = wlan();
    everyone.owner = Owner::Everyone;
    let unspeakable = altered(everyone, |kind| {
        if let Kind::Wlan(wlan) = kind {
            wlan.passphrase = Some(Passphrase::new("a\nb".to_owned()));
        }
    });
    assert_eq!(
        refusal_of(&unspeakable),
        "the profile's passphrase is 1 to 128 characters, no control character among them"
    );
    let cases: [Breach; 7] = [
        (
            |tunnel| tunnel.addresses.clear(),
            "the profile's addresses are 1 to 64 prefixes",
        ),
        (
            |tunnel| tunnel.addresses = vec![tunnel.addresses[0]; 65],
            "the profile's addresses are 1 to 64 prefixes",
        ),
        (
            |tunnel| tunnel.peer.public = "AAAA".to_owned(),
            "the profile's peer's public key is 32 bytes in base64, as wg prints it",
        ),
        (
            |tunnel| tunnel.peer.allowed.clear(),
            "the profile's peer's allowed prefixes are 1 to 64 prefixes",
        ),
        (
            |tunnel| tunnel.peer.endpoint = None,
            "the profile's peer's endpoint is <host>:<port>, a client's server",
        ),
        (
            |tunnel| tunnel.peer.endpoint = Some("vpn.example.org:0".to_owned()),
            "the profile's peer's endpoint is <host>:<port>, a client's server",
        ),
        (
            |tunnel| tunnel.private_key = Some(PrivateKey::new(format!("{}B=", &KEY[..42]))),
            "the profile's private key is 32 bytes in base64, as wg prints it",
        ),
    ];
    for (change, said) in cases {
        let profile = altered(wireguard(), |kind| {
            if let Kind::Wireguard(tunnel) = kind {
                change(tunnel);
            }
        });
        assert_eq!(refusal_of(&profile), said);
    }
    let long = "x".repeat(usize::try_from(profile::LONGEST_FILE).unwrap() + 1);
    assert!(matches!(read(long.as_bytes()), Err(Error::TooLong)));
    assert_eq!(
        read(b"{}").unwrap_err().to_string(),
        "the profile is not one: it is no JSON of a profile's form, from line 1, column 2"
    );
    // A field no profile has refuses it whole.
    let extra = String::from_utf8(wlan().json().expose_secret().clone())
        .expect("text")
        .replacen("\"autoconnect\"", "\"metered\": true, \"autoconnect\"", 1);
    assert!(matches!(
        read(extra.as_bytes()),
        Err(Error::Malformed { .. })
    ));
}

#[test]
fn a_wireless_profile_s_frequencies_are_bounded_and_their_breach_named() {
    // The frequencies a station remembers: four at most, each heard on a
    // channel -- above nought, within 16 bits -- and each once (boundary
    // values on each side).
    let with_frequencies = |frequencies: Vec<u32>| {
        altered(wlan(), |kind| {
            if let Kind::Wlan(wlan) = kind {
                wlan.frequencies = frequencies;
            }
        })
    };
    for held in [vec![], vec![1], vec![65_535, 2412, 5180, 5955]] {
        let profile = with_frequencies(held.clone());
        assert_eq!(
            read(profile.json().expose_secret()).expect("read"),
            profile,
            "{held:?}"
        );
    }
    for breach in [
        vec![0],
        vec![65_536],
        vec![2412, 2412],
        vec![2412, 2437, 2462, 5180, 5200],
    ] {
        assert_eq!(
            refusal_of(&with_frequencies(breach.clone())),
            "the profile's frequencies are at most 4 frequencies in MHz, each heard on a channel \
             and each once",
            "{breach:?}"
        );
    }
}

#[test]
fn a_endpoint_and_a_key_are_read_by_their_grammar() {
    let endpoint = |text: &str| {
        let profile = altered(wireguard(), |kind| {
            if let Kind::Wireguard(tunnel) = kind {
                tunnel.peer.endpoint = Some(text.to_owned());
            }
        });
        read(profile.json().expose_secret()).is_ok()
    };
    for good in [
        "vpn.example.org:51820",
        "192.0.2.1:1",
        "[2001:db8::1]:65535",
    ] {
        assert!(endpoint(good), "{good}");
    }
    for bad in [
        "vpn.example.org",
        ":51820",
        "vpn example:51820",
        "[2001:db8::g]:51820",
        "vpn.example.org:65536",
        &format!("{}:1", "a".repeat(258)),
    ] {
        assert!(!endpoint(bad), "{bad}");
    }
    let key = |text: &str| {
        let profile = altered(wireguard(), |kind| {
            if let Kind::Wireguard(tunnel) = kind {
                tunnel.peer.public = text.to_owned();
            }
        });
        read(profile.json().expose_secret()).is_ok()
    };
    assert!(key("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="));
    for bad in [
        // A last character carrying bits past the key's 256.
        "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmB=",
        "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk",
        "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBm!=",
        "yAnz5TF_lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
    ] {
        assert!(!key(bad), "{bad}");
    }
}

#[test]
fn a_person_s_own_profile_never_holds_their_secret() {
    let secretive = altered(wlan(), |kind| {
        if let Kind::Wlan(wlan) = kind {
            wlan.passphrase = Some(Passphrase::new("correct horse".to_owned()));
        }
    });
    assert_eq!(
        refusal_of(&secretive),
        "the profile is a person's own and holds its passphrase: a person's secret is kept by \
         their Secret Service, never here"
    );
    let mut tunnel = wireguard();
    tunnel.owner = Owner::User(1000);
    let keyless = altered(tunnel.clone(), |kind| {
        if let Kind::Wireguard(tunnel) = kind {
            tunnel.private_key = None;
        }
    });
    assert_eq!(read(keyless.json().expose_secret()).unwrap(), keyless);
    assert_eq!(
        refusal_of(&tunnel),
        "the profile is a person's own and holds its private key: a person's secret is kept by \
         their Secret Service, never here"
    );
    // Everyone's holds it, and the station is given it; a person's own is
    // given what their Secret Service holds.
    let mut everyone = secretive.clone();
    everyone.owner = Owner::Everyone;
    let read = read(everyone.json().expose_secret()).unwrap();
    let Kind::Wlan(network) = &read.kind else {
        panic!("a wireless network");
    };
    let joined = network.station(Some(Passphrase::new("ignored".to_owned())));
    assert_eq!(joined.ssid, b"home");
    assert!(joined.proven == Proven::Sae && !joined.declared && !joined.hidden);
    assert_eq!(
        joined.passphrase,
        Some(Passphrase::new("correct horse".to_owned()))
    );
    let Kind::Wlan(own) = wlan().kind else {
        panic!("a wireless network");
    };
    let given = Passphrase::new("from the keyring".to_owned());
    assert_eq!(own.station(Some(given.clone())).passphrase, Some(given));
    assert_eq!(own.station(None).passphrase, None);
}

#[test]
fn a_tunnel_s_private_key_is_printed_as_its_kind_alone_and_equals_its_text_alone() {
    let private = "c2VjcmV0IGtleSBvZiB0aGUgb2ZmaWNlIHR1bm5lbCE=";
    let key = PrivateKey::new(private.to_owned());
    assert_eq!(format!("{key:?}"), "PrivateKey(..)");
    assert_eq!(key.expose_secret(), private);
    // Equal to the same text alone.
    assert_eq!(key, PrivateKey::new(private.to_owned()));
    assert_ne!(key, PrivateKey::new(KEY.to_owned()));
    assert_ne!(key, PrivateKey::new(private[..43].to_owned()));
    let tunnel = altered(wireguard(), |kind| {
        if let Kind::Wireguard(tunnel) = kind {
            tunnel.private_key = Some(key.clone());
        }
    });
    let printed = format!("{tunnel:?}");
    assert!(
        printed.contains("private_key: Some(PrivateKey(..))") && !printed.contains(private),
        "{printed}"
    );
    // Written and read back, it is the same key.
    let Kind::Wireguard(kept) = read(tunnel.json().expose_secret()).unwrap().kind else {
        panic!("a tunnel");
    };
    assert_eq!(kept.private_key, Some(key));
}

/// A plan with a wired card, a wireless one, and the wireless network
/// `office` on it.
fn plan() -> Plan {
    let card = |name: &str, kind| Link {
        name: named(name),
        kind,
        master: None,
    };
    Plan {
        machine: "laptop".to_owned(),
        links: vec![
            card("eth0", LinkKind::Ethernet),
            card("wlan0", LinkKind::Wireless),
        ],
        wlans: vec![atomos_network_plan::Wlan {
            network: named("office"),
            link: named("wlan0"),
            ssid: "office".to_owned(),
            passphrase: SecretReference::try_from("office-passphrase".to_owned())
                .expect("a vault entry"),
        }],
        ..Plan::default()
    }
}

#[test]
fn what_the_plan_declares_is_left_to_nobody() {
    let plan = plan();
    assert_eq!(admit(&wlan(), &plan), Ok(()));
    assert_eq!(admit(&wired(), &plan), Ok(()));
    assert_eq!(admit(&wireguard(), &plan), Ok(()));
    let declared = altered(wlan(), |kind| {
        if let Kind::Wlan(wlan) = kind {
            // "office"
            wlan.ssid = "6f6666696365".to_owned();
        }
    });
    assert_eq!(
        admit(&declared, &plan),
        Err(Refusal::DeclaredNetwork {
            ssid: "office".to_owned()
        })
    );
    let card = altered(wired(), |kind| {
        *kind = Kind::Wired(Wired {
            card: named("eth0"),
        });
    });
    let tunnel = altered(wireguard(), |kind| {
        if let Kind::Wireguard(tunnel) = kind {
            tunnel.link = named("wlan0");
        }
    });
    for (profile, link) in [(card, "eth0"), (tunnel, "wlan0")] {
        let refused = admit(&profile, &plan).unwrap_err();
        assert_eq!(
            refused,
            Refusal::DeclaredLink {
                link: link.to_owned()
            }
        );
        assert_eq!(
            refused.to_string(),
            format!("the plan declares the link {link}: what is on it is the plan's")
        );
    }
    assert_eq!(
        admit(&declared, &plan).unwrap_err().to_string(),
        "the plan declares the wireless network office: it is joined as the plan says"
    );
}

#[test]
fn a_tunnel_s_address_in_a_network_the_plan_declares_is_refused() {
    // Partition of a tunnel's address against the plan's networks: inside
    // a network the plan is on, holding it, adjacent to it, disjoint, and
    // inside a route's destination; the default route, which every address
    // is in, excepted. The oracle is the brief's T0 rule: no profile
    // changes a declared or served network.
    let mut plan = plan();
    plan.addresses.push(atomos_network_plan::Address {
        link: named("eth0"),
        local: prefix("192.168.1.1/24"),
    });
    for (destination, gateway) in [
        ("10.20.0.0/16", "192.168.1.254"),
        ("0.0.0.0/0", "192.168.1.254"),
    ] {
        plan.routes.push(atomos_network_plan::Route {
            destination: prefix(destination),
            gateway: Some(gateway.parse().expect("an address")),
            link: named("eth0"),
            table: 254,
            metric: 0,
        });
    }
    let addressed = |address: &str| {
        altered(wireguard(), |kind| {
            if let Kind::Wireguard(tunnel) = kind {
                tunnel.addresses = vec![prefix("10.8.0.2/32"), prefix(address)];
            }
        })
    };
    for (address, declared) in [
        ("192.168.1.2/32", "192.168.1.0/24"),
        ("192.168.0.2/16", "192.168.1.0/24"),
        ("10.20.3.4/32", "10.20.0.0/16"),
    ] {
        assert_eq!(
            admit(&addressed(address), &plan),
            Err(Refusal::DeclaredPrefix {
                address: prefix(address),
                declared: prefix(declared),
            }),
            "{address}"
        );
    }
    for apart in [
        "192.168.2.1/24",
        "192.168.0.255/32",
        "10.21.0.1/32",
        "172.16.0.2/32",
    ] {
        assert_eq!(admit(&addressed(apart), &plan), Ok(()), "{apart}");
    }
    assert_eq!(
        Refusal::DeclaredPrefix {
            address: prefix("192.168.1.2/32"),
            declared: prefix("192.168.1.0/24"),
        }
        .to_string(),
        "the tunnel's address 192.168.1.2/32 overlaps 192.168.1.0/24, which the plan declares: \
         what is in it is the plan's"
    );
}

#[test]
fn a_profile_is_kept_whole_and_readable_by_the_reconciler_alone() {
    let directory = tempfile::tempdir().expect("a directory");
    let profiles = Profiles::new(directory.path());
    assert!(profiles.list().unwrap().is_empty());
    profiles.save(&wireguard()).unwrap();
    profiles.save(&wlan()).unwrap();
    profiles.save(&wired()).unwrap();
    let file = directory.path().join(wlan().file_name());
    assert_eq!(wlan().file_name(), "1000-486f6d65.json");
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Kept again: replaced, not added.
    let mut renamed = wlan();
    renamed.autoconnect = false;
    profiles.save(&renamed).unwrap();
    let listed: Vec<(String, Profile)> = profiles
        .list()
        .unwrap()
        .into_iter()
        .map(|kept| (kept.file, kept.profile.unwrap()))
        .collect();
    assert_eq!(
        listed,
        [
            (wired().file_name(), wired()),
            (renamed.file_name(), renamed),
            (wireguard().file_name(), wireguard()),
        ]
    );
    assert_eq!(
        wireguard().file_name(),
        "everyone-4f66666963652074756e6e656c.json"
    );
    // Nothing left beside them.
    let mut files: Vec<String> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files.len(), 3, "{files:?}");
    profiles.remove(Owner::User(1000), "Home").unwrap();
    profiles.remove(Owner::User(1000), "Home").unwrap();
    assert_eq!(profiles.list().unwrap().len(), 2);
}

#[test]
fn a_partial_file_a_crash_left_is_never_written_through() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().expect("a directory");
    let profiles = Profiles::new(directory.path());
    let everyone = wireguard();
    let partial = directory
        .path()
        .join(format!(".{}.partial", everyone.file_name()));
    // Left readable by all: the secret is not written into it.
    std::fs::write(&partial, "left").unwrap();
    std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o644)).unwrap();
    profiles.save(&everyone).unwrap();
    let kept = directory.path().join(everyone.file_name());
    let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // A link in its place: the file it names is left as it is.
    let elsewhere = tempfile::tempdir().expect("a directory");
    let target = elsewhere.path().join("target");
    std::fs::write(&target, "untouched").unwrap();
    std::os::unix::fs::symlink(&target, &partial).unwrap();
    profiles.save(&everyone).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!partial.exists() && std::fs::symlink_metadata(&partial).is_err());
}

#[test]
fn a_listing_says_a_broken_file_and_passes_over_what_is_no_profile() {
    let directory = tempfile::tempdir().expect("a directory");
    let profiles = Profiles::new(directory.path());
    profiles.save(&wired()).unwrap();
    std::fs::write(directory.path().join("1000-00.json"), "{").unwrap();
    std::fs::write(directory.path().join(".1000-01.json.partial"), "{").unwrap();
    std::fs::write(directory.path().join("notes.txt"), "{").unwrap();
    std::fs::create_dir(directory.path().join("1000-02.json")).unwrap();
    let listed = profiles.list().unwrap();
    let files: Vec<&str> = listed.iter().map(|kept| kept.file.as_str()).collect();
    assert_eq!(
        files,
        ["1000-00.json", "1000-02.json", wired().file_name().as_str()]
    );
    assert!(matches!(
        listed[0].profile,
        Err(Unread::Profile(Error::Malformed { .. }))
    ));
    assert!(matches!(listed[1].profile, Err(Unread::File(_))));
    assert_eq!(
        listed[1].profile.as_ref().unwrap_err().to_string(),
        "the profile's file could not be read"
    );
    assert_eq!(listed[2].profile.as_ref().unwrap(), &wired());
}

#[test]
fn the_directory_is_bounded_and_its_failures_named() {
    let directory = tempfile::tempdir().expect("a directory");
    let profiles = Profiles::new(directory.path());
    for n in 0..MOST_PROFILES {
        let mut each = wired();
        each.name = format!("dock {n}");
        profiles.save(&each).unwrap();
    }
    assert_eq!(profiles.list().unwrap().len(), MOST_PROFILES);
    let full = profiles.save(&wlan()).unwrap_err();
    assert!(matches!(full, store::Error::Full));
    assert_eq!(
        full.to_string(),
        format!("the profiles' directory holds {MOST_PROFILES} profiles already")
    );
    // One kept already is still kept again.
    let mut first = wired();
    first.name = "dock 0".to_owned();
    profiles.save(&first).unwrap();
    // A directory that is not there.
    let gone = Profiles::new(&directory.path().join("gone"));
    let failed = gone.list().unwrap_err();
    assert!(matches!(failed, store::Error::Io { .. }));
    assert!(failed.to_string().starts_with("the profiles' directory "));
    assert!(matches!(gone.save(&wlan()), Err(store::Error::Io { .. })));
    // A file that cannot be written: a directory where its partial goes.
    let partial = directory
        .path()
        .join(format!(".{}.partial", wlan().file_name()));
    std::fs::create_dir(&partial).unwrap();
    let mut first = wired();
    first.name = "dock 1".to_owned();
    let blocked = profiles.save(&wlan());
    assert!(matches!(blocked, Err(store::Error::Full)));
    std::fs::remove_file(directory.path().join(first.file_name())).unwrap();
    let blocked = profiles.save(&wlan()).unwrap_err();
    assert!(
        matches!(&blocked, store::Error::Io { path, .. } if *path == partial),
        "{blocked:?}"
    );
    std::fs::remove_dir(&partial).unwrap();
    // A file that cannot be removed: a directory in its place.
    let blocked = Profiles::new(directory.path());
    std::fs::create_dir(directory.path().join(wlan().file_name())).unwrap();
    assert!(matches!(
        blocked.remove(Owner::User(1000), "Home"),
        Err(store::Error::Io { .. })
    ));
}

#[test]
fn a_profile_s_owner_and_file_name_say_whose_it_is() {
    assert_eq!(
        profile::file_name(Owner::Everyone, "a/../b"),
        "everyone-612f2e2e2f62.json"
    );
    assert_eq!(profile::file_name(Owner::User(0), ""), "0-.json");
}

/// Each way `secret` is rendered where it may be read: the profile and the
/// station's profile and block made of it, printed; what reading the file
/// answers -- the profile, or its refusal printed and said with every cause
/// under it -- for everyone's profile, a person's own (which may hold no
/// secret), a `WireGuard` client's key, and the secret in a field of
/// another type, where serde would quote what it found.
fn renderings(secret: &str) -> Vec<String> {
    let mut rendered = Vec::new();
    let mut render = |profile: &Profile| {
        rendered.push(format!("{profile:?}"));
        let json = profile.json();
        match read(json.expose_secret()) {
            Ok(read) => rendered.push(format!("{read:?}")),
            Err(error) => {
                rendered.push(format!("{error:?}"));
                rendered.push(atomos_error::said(&error));
            }
        }
        json
    };
    let mut everyone = wlan();
    everyone.owner = Owner::Everyone;
    let everyone = altered(everyone, |kind| {
        if let Kind::Wlan(wlan) = kind {
            wlan.passphrase = Some(Passphrase::new(secret.to_owned()));
        }
    });
    let json = render(&everyone);
    let mut own = everyone.clone();
    own.owner = Owner::User(1000);
    render(&own);
    let tunnel = altered(wireguard(), |kind| {
        if let Kind::Wireguard(tunnel) = kind {
            tunnel.private_key = Some(PrivateKey::new(secret.to_owned()));
        }
    });
    render(&tunnel);
    let misplaced = String::from_utf8(json.expose_secret().clone())
        .expect("text")
        .replacen(
            "\"hidden\": false",
            &format!(
                "\"hidden\": {}",
                serde_json::to_string(secret).expect("JSON")
            ),
            1,
        );
    let error = read(misplaced.as_bytes()).expect_err("no profile");
    rendered.push(format!("{error:?}"));
    rendered.push(atomos_error::said(&error));
    let Kind::Wlan(network) = &everyone.kind else {
        unreachable!("a wireless network");
    };
    let station = network.station(None);
    rendered.push(format!("{station:?}"));
    for management in [KeyManagement::WpaPsk, KeyManagement::Sae] {
        let block = Block::new(
            network.ssid(),
            vec![management],
            Protection::Optional,
            station.passphrase.clone(),
            false,
        );
        rendered.push(format!("{block:?}"));
        if let Err(error) = block {
            rendered.push(atomos_error::said(&error));
        }
    }
    rendered
}

proptest! {
    // Requirement (the coordinator, 2026-12-22, decision 0156): a Wi-Fi
    // secret is never rendered. Oracle: the secret's text is in no
    // rendering; secrets of 12 or more characters, which no rendering
    // holds by chance, printable or of any script.
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_wi_fi_secret_is_never_rendered(secret in "[!-~]{12,63}|\\PC{12,40}") {
        for rendering in renderings(&secret) {
            prop_assert!(!rendering.contains(&secret), "{rendering}");
        }
    }
}
