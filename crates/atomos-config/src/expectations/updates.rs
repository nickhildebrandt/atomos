// SPDX-License-Identifier: Apache-2.0

//! The claims of a machine on a disk about the slot it runs from and the
//! version in it (decision 0061): what an update needs of the running
//! machine, and whether the version it booted is the one that stays.
//!
//! - `updates:slot`: the version the machine says it runs, `IMAGE_VERSION`
//!   in `/etc/os-release`, is the name of the slot's partition the command
//!   line reads the system from, and systemd is told that partition is the
//!   disk the root was laid over (`/run/systemd/volatile-root`) -- the two
//!   an update reads to leave the running slot alone and find the other.
//! - `updates:blessed`: the version booted is marked good. A version an
//!   update wrote starts with its boots counted in its UKI's name;
//!   `systemd-bless-boot` takes the count off once the boot completed with
//!   no unit failed, and the claim waits for that, up to two minutes. One
//!   installed, which nothing counted, is good as it is. Either way the
//!   version's UKI lies on the ESP the machine started from, under its own
//!   name: what systemd-boot starts, and an update keeps. A claim that does
//!   not hold says which of these it found otherwise.

use super::delivery::THE_COMMAND_LINE;
use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::Config;

/// The claims, for every machine: each is on a disk.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let origin = config.target.as_ref().map_or_else(
        || Origin::defaulted("target"),
        |target| Origin::declared("target", target.defined.line()),
    );
    vec![
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /run/systemd/volatile-root /run/atomos-broken-volatile-root".to_owned(),
                mends: "mv /run/atomos-broken-volatile-root /run/systemd/volatile-root".to_owned(),
            },
            id: "updates:slot".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            check: bash(
                ". /etc/os-release && [ -n \"$IMAGE_VERSION\" ] && \
                 slot=$(basename \"$(readlink -f /dev/disk/by-partuuid/$data)\") && \
                 grep -qx \"PARTNAME=atomos_$IMAGE_VERSION\" /sys/class/block/$slot/uevent && \
                 [ \"$(readlink /run/systemd/volatile-root)\" = \
                 \"/dev/block/$(cat /sys/class/block/$slot/dev)\" ]",
            ),
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: ". /etc/os-release && mv /efi/EFI/Linux/atomos_$IMAGE_VERSION.efi \
                         /efi/EFI/Linux/atomos_$IMAGE_VERSION+0-3.efi"
                    .to_owned(),
                mends: ". /etc/os-release && mv /efi/EFI/Linux/atomos_$IMAGE_VERSION+0-3.efi \
                        /efi/EFI/Linux/atomos_$IMAGE_VERSION.efi"
                    .to_owned(),
            },
            id: "updates:blessed".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: blessed(&ON_THE_MACHINE),
            },
        },
    ]
}

/// Where the claim `updates:blessed` asks what it asks, and how long it
/// waits for a counted boot to be marked: the machine's own in an image,
/// stand-ins of a test's in its tests.
struct Asked<'a> {
    /// What the machine says it runs: `IMAGE_VERSION`, which `atomos-init`
    /// writes from the slot's name.
    os_release: &'a str,
    /// The program that says whether the boot is counted, and how.
    bless_boot: &'a str,
    /// Where the ESP the machine started from is mounted
    /// (`atomos-init`'s `/efi`).
    esp: &'a str,
    /// How long a boot still counted is waited for, in seconds.
    seconds: u32,
}

/// Where a machine has them: two minutes for a boot to complete.
const ON_THE_MACHINE: Asked<'static> = Asked {
    os_release: "/etc/os-release",
    bless_boot: "/usr/lib/systemd/systemd-bless-boot",
    esp: "/efi",
    seconds: 120,
};

/// The command that holds where the version booted is marked good, or
/// clean, and its UKI is on the ESP under its own name -- and otherwise says
/// which it found: no version, a boot still counted with the units that
/// failed, a boot marked bad, the program's failure, or the ESP's
/// `EFI/Linux/` without the UKI. Under `timeout`, ten seconds past its wait,
/// which the daemon waits out (testd's `patience_of`).
fn blessed(asked: &Asked<'_>) -> Vec<String> {
    let Asked {
        os_release,
        bless_boot,
        esp,
        seconds,
    } = asked;
    let script = format!(
        "{{ . {os_release} && [ -n \"$IMAGE_VERSION\" ]; }} || \
         {{ echo \"{os_release} names no IMAGE_VERSION, which atomos-init writes from the \
         slot's name\"; exit 1; }}; \
         uki={esp}/EFI/Linux/atomos_$IMAGE_VERSION.efi; \
         deadline=$((SECONDS + {seconds})); \
         while :; do \
         state=$({bless_boot} status) || \
         {{ echo \"{bless_boot} status failed\"; exit 1; }}; \
         [ \"$state\" = indeterminate ] && [ $SECONDS -lt $deadline ] || break; \
         sleep 1; done; \
         case $state in \
         good | clean) ;; \
         indeterminate) echo \"the boot of $IMAGE_VERSION is still counted after {seconds} s: \
         boot-complete.target was not reached; failed: \
         $(systemctl --failed --plain --no-legend 2>&1 | tr '\\n' ' ')\"; exit 1;; \
         *) echo \"{bless_boot} status says the boot of $IMAGE_VERSION is $state\"; exit 1;; \
         esac; \
         [ -f \"$uki\" ] || {{ echo \"the boot is $state, but $uki, the version's UKI under \
         its own name, is not there; {esp}/EFI/Linux holds: \
         $(ls {esp}/EFI/Linux 2>&1 | tr '\\n' ' ')\"; exit 1; }}"
    );
    vec![
        "timeout".to_owned(),
        (seconds + 10).to_string(),
        "bash".to_owned(),
        "-c".to_owned(),
        script,
    ]
}

/// `script` run by `bash` after the words of the command line are read
/// ([`THE_COMMAND_LINE`]).
fn bash(script: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "bash".to_owned(),
            "-c".to_owned(),
            format!("{THE_COMMAND_LINE}{script}"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::Command;

    use super::{Asked, ON_THE_MACHINE, blessed};

    /// The version the machine in these tests says it runs.
    const VERSION: &str = "20261213T0900Z";

    #[test]
    fn the_blessed_claim_waits_under_a_timeout_the_daemon_waits_out() {
        let argv = blessed(&ON_THE_MACHINE);
        assert_eq!(argv[..4], ["timeout", "130", "bash", "-c"]);
        for asked in [
            "/etc/os-release",
            "/usr/lib/systemd/systemd-bless-boot status",
            "/efi/EFI/Linux/atomos_$IMAGE_VERSION.efi",
            "deadline=$((SECONDS + 120))",
        ] {
            assert!(argv[4].contains(asked), "{asked}: {}", argv[4]);
        }
    }

    /// What the claim says on a machine whose `systemd-bless-boot` answers
    /// `states` in turn -- `fails` for one that fails -- and whose ESP's
    /// `EFI/Linux/` holds `on_the_esp`: whether it held, and what it said.
    fn asked(states: &[&str], on_the_esp: &[&str], version: bool) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let os_release = at.join("os-release");
        let line = if version {
            format!("IMAGE_VERSION={VERSION}\n")
        } else {
            String::new()
        };
        std::fs::write(&os_release, format!("ID=debian\n{line}")).expect("written");
        // A stand-in that answers the next of `states` each time it is run.
        let answers = states.join("\n") + "\n";
        std::fs::write(at.join("answers"), answers).expect("written");
        let bless_boot = at.join("systemd-bless-boot");
        std::fs::write(
            &bless_boot,
            format!(
                "#!/bin/sh\n\
                 state=$(head -n 1 {answers})\n\
                 [ \"$(wc -l < {answers})\" -gt 1 ] && sed -i 1d {answers}\n\
                 [ \"$state\" = fails ] && {{ echo 'Failed to read LoaderBootCountPath' >&2; \
                 exit 1; }}\n\
                 echo \"$state\"\n",
                answers = at.join("answers").display()
            ),
        )
        .expect("written");
        std::fs::set_permissions(&bless_boot, std::fs::Permissions::from_mode(0o755))
            .expect("executable");
        let esp = at.join("esp");
        std::fs::create_dir_all(esp.join("EFI/Linux")).expect("an ESP");
        for name in on_the_esp {
            std::fs::write(esp.join("EFI/Linux").join(name), b"MZ").expect("written");
        }
        let text = |path: &Path| path.display().to_string();
        let argv = blessed(&Asked {
            os_release: &text(&os_release),
            bless_boot: &text(&bless_boot),
            esp: &text(&esp),
            seconds: 2,
        });
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("timeout runs");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    #[test]
    #[ignore = "an oracle: needs bash, timeout, sh, head, wc, sed, ls and tr, and the mechanism stage runs it"]
    fn the_blessed_claim_holds_where_the_boot_is_good_or_clean_and_its_uki_is_named_for_it() {
        let named = format!("atomos_{VERSION}.efi");
        // Installed, which nothing counted: clean.
        assert_eq!(asked(&["clean"], &[&named], true), (true, String::new()));
        // Updated, its boots counted, and marked good while the claim waits.
        assert_eq!(
            asked(&["indeterminate", "good"], &[&named], true),
            (true, String::new())
        );
    }

    #[test]
    #[ignore = "an oracle: needs bash, timeout, sh, head, wc, sed, ls and tr, and the mechanism stage runs it"]
    fn the_blessed_claim_says_which_state_or_file_it_found_where_it_does_not_hold() {
        let named = format!("atomos_{VERSION}.efi");
        let counted = format!("atomos_{VERSION}+2-1.efi");
        for (states, on_the_esp, version, says) in [
            // A boot still counted when the wait is over.
            (
                &["indeterminate"][..],
                &[counted.as_str()][..],
                true,
                format!("the boot of {VERSION} is still counted after 2 s"),
            ),
            // One counted and marked bad.
            (
                &["bad"],
                &[],
                true,
                format!("status says the boot of {VERSION} is bad"),
            ),
            // The program that says it, failing: its own words, and that.
            (&["fails"], &[], true, "status failed".to_owned()),
            // Clean, as a boot that started the UKI at the fallback path
            // is: no UKI under its own name on the ESP it started from.
            (
                &["clean"],
                &[],
                true,
                format!("atomos_{VERSION}.efi, the version's UKI under its own name, is not there"),
            ),
            // Clean, but the UKI renamed as one with no tries left: the
            // breaker's.
            (
                &["clean"],
                &[format!("atomos_{VERSION}+0-3.efi").as_str()][..],
                true,
                format!("holds: atomos_{VERSION}+0-3.efi"),
            ),
            // No version at all.
            (
                &["good"],
                &[named.as_str()][..],
                false,
                "names no IMAGE_VERSION".to_owned(),
            ),
        ] {
            let (held, said) = asked(states, on_the_esp, version);
            assert!(!held, "{states:?} held");
            assert!(said.contains(&says), "{states:?}: {said}");
        }
        let (_, said) = asked(&["fails"], &[], true);
        assert!(
            said.contains("Failed to read LoaderBootCountPath"),
            "{said}"
        );
    }
}
