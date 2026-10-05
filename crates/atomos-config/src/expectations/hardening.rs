// SPDX-License-Identifier: Apache-2.0

//! Kernel hardening, claimed rather than assumed.
//!
//! None of this is configurable — §12 says hardening is the default and not
//! switchable, so there is no field here to derive from. What there is, is a
//! set of promises the project makes about every image, and an unchecked
//! promise is a sentence in a document.
//!
//! One of them does depend on the configuration: **forwarding is on only when
//! this machine runs a network of its own.** A consumer-only machine that
//! forwards is a router nobody asked for, and the negative half of that claim
//! is the one that catches it.
//!
//! Two are not settings at all. **Nothing periodic tries to administer this
//! machine**: Debian's presets enable a daily `apt` upgrade and a daily backup
//! of the package database, and an image that updates by being replaced can do
//! neither — so they are off, and the machine is asked whether they are.
//!
//! And **no image carries private key material.**
//! It used to be asked only of an image with a generated key, which is the one
//! case somebody would have thought of — but a key in an image is the same
//! fault whoever put it there, and a machine that has to look for it is worth
//! more than a rule that says nobody should.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Config, Role};

/// Settings that hold on every image, whatever it is for.
///
/// `rp_filter` is the strict mode here. It breaks asymmetric routing, which
/// is what `WireGuard` alongside an ordinary network produces — so `WireGuard`
/// interfaces will need the loose mode, and that exception belongs with
/// `WireGuard` rather than as a weakening of this list.
const ALWAYS: &[(&str, &str, &str)] = &[
    ("syncookies", "net.ipv4.tcp_syncookies", "1"),
    ("rp_filter/all", "net.ipv4.conf.all.rp_filter", "1"),
    ("rp_filter/default", "net.ipv4.conf.default.rp_filter", "1"),
    ("arp_filter/all", "net.ipv4.conf.all.arp_filter", "1"),
    (
        "arp_filter/default",
        "net.ipv4.conf.default.arp_filter",
        "1",
    ),
    (
        "redirects/accept",
        "net.ipv4.conf.all.accept_redirects",
        "0",
    ),
    ("redirects/send", "net.ipv4.conf.all.send_redirects", "0"),
    ("source_route", "net.ipv4.conf.all.accept_source_route", "0"),
    ("martians", "net.ipv4.conf.all.log_martians", "1"),
    ("aslr", "kernel.randomize_va_space", "2"),
    ("kptr", "kernel.kptr_restrict", "2"),
    ("dmesg", "kernel.dmesg_restrict", "1"),
    // IPv6 is not partially supported. It is off, and "off" is checkable.
    ("ipv6/all", "net.ipv6.conf.all.disable_ipv6", "1"),
    ("ipv6/default", "net.ipv6.conf.default.disable_ipv6", "1"),
];

/// The standing promises, plus the one that follows from the role.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = ALWAYS
        .iter()
        .map(|(facet, key, value)| Expectation {
            id: format!("hardening:{facet}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: sysctl(key),
                needle: (*value).to_owned(),
            },
        })
        .collect();

    // And on every interface, not only `all`: the kernel sends a redirect when
    // `all` or the interface says so, and the interfaces that exist at boot
    // were made before any setting was read. `lo` is always one of them.
    for direction in ["accept", "send"] {
        out.push(Expectation {
            id: format!("hardening:redirects/{direction}/everywhere"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputExcludes {
                argv: vec![
                    "sysctl".to_owned(),
                    "--all".to_owned(),
                    "--pattern".to_owned(),
                    format!("^net\\.ipv4\\.conf\\..*\\.{direction}_redirects$"),
                ],
                needle: "= 1".to_owned(),
            },
        });
    }

    // Forwarding is the one setting the configuration decides, and it decides
    // it without a field: a machine that runs a network of its own is a
    // router, and one that does not is not.
    let router = config
        .networks
        .iter()
        .find(|n| n.role.value == Role::Provider);

    // Not settings either: the periodic jobs a machine built rather than
    // administered cannot use. Asked of the machine, because a link removed
    // from a `.wants` directory is exactly what `systemctl is-enabled` reads.
    for unit in [
        "apt-daily.timer",
        "apt-daily-upgrade.timer",
        "dpkg-db-backup.timer",
    ] {
        out.push(Expectation {
            id: format!("hardening:not_periodic/{unit}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: vec![
                    "systemctl".to_owned(),
                    "is-enabled".to_owned(),
                    unit.to_owned(),
                ],
                needle: "disabled".to_owned(),
            },
        });
    }

    // Not a setting: a promise. A private key in the image is the same key on
    // every machine built from one configuration, whether a module left it
    // there, a package shipped it as an example, or somebody copied it in with
    // `files`. The machine looks, which is the only way any of those is found.
    out.push(Expectation {
        id: "hardening:no_private_keys".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::NoPrivateKeyMaterial {
            root: "/".to_owned(),
        },
    });

    out.extend(modules());

    out.push(Expectation {
        id: "hardening:ip_forward".to_owned(),
        level: Level::Three,
        origin: Origin::written(
            "networks.role",
            router.map(|network| network.role.defined.line()),
        ),
        check: Check::CommandOutputContains {
            argv: sysctl("net.ipv4.ip_forward"),
            needle: if router.is_some() { "1" } else { "0" }.to_owned(),
        },
    });

    out
}

fn sysctl(key: &str) -> Vec<String> {
    vec!["sysctl".to_owned(), "-n".to_owned(), key.to_owned()]
}

/// Which kernel modules may load, asked of the kernel and of `modprobe`.
///
/// Module loading is open, deliberately (§12, Q-064), and what replaces the
/// lock is two things the running machine can be asked about: the kernel
/// refuses anything unsigned, and `modprobe` refuses what the blocklist names.
/// One module per category of the blocklist, because the claim is that the
/// category is closed; the oracle over the file checks every name in it.
///
/// And the one that must stay loadable, because the owner said so and because
/// the image is one: `squashfs`.
fn modules() -> Vec<Expectation> {
    let mut out = vec![
        Expectation {
            id: "hardening:modules/signed_only".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::FileContains {
                path: "/sys/module/module/parameters/sig_enforce".to_owned(),
                needle: "Y".to_owned(),
            },
        },
        Expectation {
            id: "hardening:modules/lockdown".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::FileContains {
                path: "/sys/kernel/security/lockdown".to_owned(),
                // The kernel lists every mode and brackets the active one.
                needle: "[integrity]".to_owned(),
            },
        },
    ];

    for (category, module) in [
        ("protocols", "dccp"),
        ("firewire", "firewire-core"),
        ("filesystems", "hfsplus"),
        ("test_drivers", "vivid"),
    ] {
        out.push(Expectation {
            id: format!("hardening:blocked/{category}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: modprobe(module),
                needle: "install /bin/false".to_owned(),
            },
        });
    }

    // Not `modprobe --dry-run`: for a module already loaded it prints nothing
    // at all, and the root filesystem is a squashfs, so it always is -- an
    // `install squashfs /bin/false` line would have passed. What modprobe is
    // configured to do is asked instead, which a loaded module does not hide.
    out.push(Expectation {
        id: "hardening:blocked/not_squashfs".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "configured=$(/usr/sbin/modprobe --showconfig) && ! printf '%s\\n' \"$configured\" \
                 | grep -qE '^(install|blacklist) squashfs( |$)'"
                    .to_owned(),
            ],
        },
    });
    out
}

/// What `modprobe` would do for a module, without doing it.
fn modprobe(module: &str) -> Vec<String> {
    vec![
        "/usr/sbin/modprobe".to_owned(),
        "--dry-run".to_owned(),
        "--verbose".to_owned(),
        module.to_owned(),
    ]
}
