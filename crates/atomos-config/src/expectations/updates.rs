// SPDX-License-Identifier: Apache-2.0

//! The claims of a machine on a disk about the slot it runs from and the
//! version in it (decision 0061): what an update needs of the running
//! machine, and whether the version it booted is the one that stays.
//!
//! - `updates:slot`: the version the machine says it runs, `IMAGE_VERSION`
//!   in `/etc/os-release`, is the name of the UKI systemd-boot says it
//!   started (`LoaderEntrySelected`), and systemd is told the slot's system
//!   partition the verified root reads is the disk the root was laid over
//!   (`/run/systemd/volatile-root`).
//! - `updates:blessed`: the version booted is marked good. A version an
//!   update wrote starts with its boots counted in its UKI's name;
//!   `systemd-bless-boot` takes the count off once the boot completed with
//!   no unit failed, and the claim waits for that, up to two minutes. One
//!   installed, which nothing counted, is good as it is. Either way the
//!   version's UKI lies on the ESP the machine started from, under its own
//!   name: what systemd-boot starts, and an update keeps. A claim that does
//!   not hold says which of these it found otherwise.
//! - `updates:fetcher`, for a machine that takes its updates from an
//!   address (decision 0067): the fetcher, which alone of the updater's
//!   parts reaches the network, runs as a user of its own, without a device,
//!   a capability or a way to gain one.
//! - `updates:writer`: the writer, which alone writes the disk, reaches no
//!   network -- a namespace of its own with nothing in it, and Unix sockets
//!   alone, the fetcher's -- and no device but its slot's two partitions,
//!   and the clock's to read, which systemd allows every unit it gives
//!   `ProtectClock=` (`char-rtc r`). Claimed of slot A's instance, as every
//!   instance is the template's.
//! - `updates:writer_unreached`: what runs in the writer's sandbox, as
//!   root, cannot ask systemd anything -- `/run` holds no socket but the
//!   fetcher's, none of systemd's or of the bus, and `systemctl` reaches no
//!   manager. Asked of what reaches, not of what is
//!   configured: an instance of the writer started with its commands
//!   replaced by the asking, its confinement the template's
//!   (decision 0067).
//! - `updates:writer_alone`: nor can it signal any process of the
//!   machine's -- PID 1, which stops, starts and reboots on signals, or
//!   another root process: it is PID 1 of a PID namespace of its own, and
//!   a signal to every process it may signal reaches none. Asked the same
//!   way.
//! - `updates:writer_dev_read_only`: nor write `/dev`, where udev's links
//!   are -- the slots' among them, which every instance of the writer is
//!   allowed its partitions by. Asked the same way, and broken by a drop-in
//!   that takes back the read-only bind over `/dev`.
//! - `updates:units`: every unit of the updater's is loaded, and so is
//!   every unit each requires or wants -- one the image does not carry
//!   fails each start of the unit that requires it -- and chrony says it
//!   set the clock, as the starter asks it before a writer judges a
//!   manifest's day. The names `systemctl show` says are read as the shell
//!   reads them: it quotes one with a character the shell would read
//!   otherwise, as the slice of the writer's instances,
//!   `system-atomos\x2dupdate\x2dwrite.slice`, is. Broken by a drop-in
//!   requiring a unit there is none of.

use super::delivery::THE_COMMAND_LINE;
use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::Config;
use crate::schema::update::{
    FALLBACK, FALLBACK_TIMER, FETCHER, SLOT_LINKS, SOCKET, STARTER, TIMER, WRITER,
};

/// What the fetcher's unit is confined by, as `systemctl show` says it.
const FETCHER_CONFINED: &[&str] = &[
    "DynamicUser=yes",
    "PrivateDevices=yes",
    "DevicePolicy=closed",
    "CapabilityBoundingSet=",
    "NoNewPrivileges=yes",
];

/// And the writer's, beside its slot's devices: the real-time clock's, to
/// read, among them, which systemd allows every unit whose device policy is
/// closed and which it gives `ProtectClock=` -- the clock is its to read
/// and no other's to set.
const WRITER_CONFINED: &[&str] = &[
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "DevicePolicy=closed",
    "DeviceAllow=char-rtc r",
];

/// What the writer's sandbox is asked, in it: that `/run` holds no socket
/// but the fetcher's, and that `systemctl` reaches no manager.
const UNREACHED: &str = "[ -S /run/atomos-update/fetch ] && \
     [ -z \"$(find /run -type s ! -path /run/atomos-update/fetch)\" ] && \
     ! /usr/bin/systemctl list-units --no-legend >/dev/null 2>&1";

/// What the writer's sandbox is asked, in it: that it is PID 1 of a PID
/// namespace of its own, and that a signal to every process it may signal
/// -- `kill(-1)`, which spares PID 1, itself there -- reaches none.
const ALONE: &str = "[ $$ = 1 ] && ! kill -s 0 -- -1 2>/dev/null";

/// And that `/dev` is read-only to it.
const DEV_READ_ONLY: &str = "[ ! -w /dev ] && [ ! -w /dev/disk ]";

/// Where a machine has chrony's client.
const CHRONYC: &str = "/usr/bin/chronyc";

/// What `updates:units` asks: each of the updater's units, and each unit
/// one of them requires or wants, loaded -- the first that is not said --
/// and the starter's question of the clock answered, `chronyc` asked a while
/// at most. The names `systemctl show` says are read back by the shell
/// (`eval`), as systemd quotes them for it: a name with a backslash in
/// it, as a template's slice has, is said in double quotes.
fn resolved(chronyc: &str) -> String {
    let units: Vec<String> = [TIMER, STARTER, SOCKET, FALLBACK_TIMER, FALLBACK]
        .into_iter()
        .map(str::to_owned)
        .chain(["a", "b"].map(|slot| WRITER.replace("@.", &format!("@{slot}."))))
        .collect();
    format!(
        "for unit in {}; do \
         eval \"set -- \\\"\\$unit\\\" $(systemctl show -P Requires \"$unit\") \
         $(systemctl show -P Wants \"$unit\")\"; \
         for needed; do \
         state=$(systemctl show -P LoadState \"$needed\"); \
         [ \"$state\" = loaded ] || {{ echo \"$unit needs $needed, which is $state\"; exit 1; }}; \
         done; done; \
         {chronyc} -n waitsync 12 0 0 10 >/dev/null || \
         {{ echo 'chrony did not set the clock within two minutes'; exit 1; }}",
        units.join(" ")
    )
}

/// The claim `updates:units` ([`resolved`]), under a timeout the daemon
/// waits out: broken by a drop-in on the starter requiring a unit there is
/// none of.
fn units(origin: Origin) -> Expectation {
    Expectation {
        breaker: super::dropped_in(
            STARTER,
            super::Section::Unit,
            "Requires=atomos-update-nothing.service\n",
        ),
        id: "updates:units".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "timeout".to_owned(),
                "150".to_owned(),
                "bash".to_owned(),
                "-c".to_owned(),
                resolved(CHRONYC),
            ],
        },
    }
}

/// The claims, for every machine: each is on a disk.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let origin = config.target.as_ref().map_or_else(
        || Origin::defaulted("target"),
        |target| Origin::declared("target", target.defined.line()),
    );
    let mut claims = vec![
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /run/systemd/volatile-root /run/atomos-broken-volatile-root".to_owned(),
                mends: "mv /run/atomos-broken-volatile-root /run/systemd/volatile-root".to_owned(),
            },
            id: "updates:slot".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            check: bash(&format!(
                ". /etc/os-release && [ -n \"$data\" ] && {} && \
                 [ \"$(readlink /run/systemd/volatile-root)\" = \
                 \"/dev/block/$(cat /sys/class/block/$data/dev)\" ]",
                selected(&format!(
                    "{EFIVARS}/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
                ))
            )),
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
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: blessed(&ON_THE_MACHINE),
            },
        },
        pinned_to_nothing(origin),
    ];
    if let Some(published) = &config.published {
        let origin = Origin::declared("update.from", published.at.line);
        let instance = FETCHER.replace("@.", "@claim.");
        claims.push(confined(
            "updates:fetcher",
            (&instance, FETCHER),
            FETCHER_CONFINED,
            "PrivateDevices=no\n",
            origin.clone(),
        ));
        let instance = WRITER.replace("@.", "@a.");
        let devices = [
            format!("DeviceAllow={SLOT_LINKS}/a rw"),
            format!("DeviceAllow={SLOT_LINKS}/a-verity rw"),
        ];
        let lines: Vec<&str> = WRITER_CONFINED
            .iter()
            .copied()
            .chain(devices.iter().map(String::as_str))
            .collect();
        claims.push(confined(
            "updates:writer",
            (&instance, WRITER),
            &lines,
            "PrivateNetwork=no\n",
            origin.clone(),
        ));
        for (id, instance, script, undone) in [
            (
                "updates:writer_unreached",
                "claim",
                UNREACHED,
                "TemporaryFileSystem=\n",
            ),
            ("updates:writer_alone", "alone", ALONE, "PrivatePIDs=no\n"),
            (
                "updates:writer_dev_read_only",
                "dev",
                DEV_READ_ONLY,
                "BindReadOnlyPaths=\n",
            ),
        ] {
            claims.push(in_the_sandbox(
                id,
                (instance, script),
                undone,
                origin.clone(),
            ));
        }
        claims.push(units(origin));
    }
    claims
}

/// The claim `id` that `script` holds in the writer's sandbox: an instance
/// of the writer, `instance` -- each claim's its own -- started with its
/// commands replaced by `script`, a drop-in of the claim's own taken away
/// again, passes where its start succeeds. Broken by a drop-in that takes
/// back what the template is confined by, `undone`.
fn in_the_sandbox(
    id: &str,
    (instance, script): (&str, &str),
    undone: &str,
    origin: Origin,
) -> Expectation {
    let instance = WRITER.replace("@.", &format!("@{instance}."));
    // The drop-in written as a breaker's is, on the claim's own instance.
    let asked = format!(
        "ExecCondition=\nExecStart=\nExecStartPost=\nExecStart=/bin/sh -c {}\n",
        // A dollar doubled, as systemd reads one it is not to expand.
        super::quoted(&script.replace('$', "$$"))
    );
    let (dropped, taken) = super::drop_in(&instance, &[(super::Section::Service, &asked)]);
    Expectation {
        breaker: super::dropped_in(WRITER, super::Section::Service, undone),
        id: id.to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "bash".to_owned(),
                "-c".to_owned(),
                format!(
                    "{dropped} && systemctl start {instance}; reached=$?; {taken}; exit $reached"
                ),
            ],
        },
    }
}

/// The claim `id` that the unit `unit` -- an instance of `file` where it is
/// a template's -- is confined by each of `lines`, as `systemctl show` says
/// it: broken by a drop-in whose service section takes it back, `undone`.
fn confined(
    id: &str,
    (unit, file): (&str, &str),
    lines: &[&str],
    undone: &str,
    origin: Origin,
) -> Expectation {
    let mut properties: Vec<&str> = Vec::new();
    for name in lines
        .iter()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
    {
        if !properties.contains(&name) {
            properties.push(name);
        }
    }
    let expected = lines.join("\n") + "\n";
    Expectation {
        breaker: super::dropped_in(file, super::Section::Service, undone),
        id: id.to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "bash".to_owned(),
                "-c".to_owned(),
                format!(
                    "[ \"$(systemctl show --all --property={} {unit} | sort)\" = \"$(printf '{}' | \
                     sort)\" ]",
                    properties.join(","),
                    expected.replace('\n', "\\n")
                ),
            ],
        },
    }
}

/// Where the firmware's variables are on a machine: efivarfs.
const EFIVARS: &str = "/sys/firmware/efi/efivars";

/// The shell that says what the firmware's variable in `file` holds, its
/// text without the attributes before it or the noughts of its UTF-16:
/// read whole by `cat` and cut in a pipe, never by `tail` from the file,
/// which seeks past the attributes -- and efivarfs refuses a seek (Linux
/// 6.12, `ESPIPE`), so `updates:slot` failed on every machine (stage 3 of
/// 88c6e7ca, the first boot that reached it).
fn variable(file: &str) -> String {
    format!("cat \"{file}\" | tail -c +5 | tr -d '\\000'")
}

/// The shell that holds where the entry systemd-boot says it started, in
/// the variable `file`, is the version `IMAGE_VERSION` names -- counted or
/// not -- in any case: systemd-boot gives an entry's name in small letters,
/// and a version is a moment written in capitals (`atomos-init`'s
/// `slot::version` reads it so), so `updates:slot` failed on every machine
/// (stage 3 of 88c6e7ca, the first boot that reached it).
fn selected(file: &str) -> String {
    format!(
        "[ -n \"$IMAGE_VERSION\" ] && entry=$({} | tr '[:upper:]' '[:lower:]') && \
         case \"$entry\" in \"atomos_${{IMAGE_VERSION,,}}.efi\"|\"atomos_${{IMAGE_VERSION,,}}+\"*.efi) ;; \
         *) false;; esac",
        variable(file)
    )
}

/// What `updates:unpinned` asks, the firmware's variables under `efivars`
/// and the ESP at `esp`: that nothing tells systemd-boot to start an entry
/// by its name rather than the newest version by itself -- no
/// `LoaderEntryOneShot` nor `LoaderEntryDefault` but one empty or naming
/// every version, and no `default` in its `loader.conf` but such a one. A
/// pin left from long ago would keep every version written from being
/// started, or kept; the writer refuses to write while there is one, and
/// this says so on the first version already. What it found, said.
fn unpinned(efivars: &str, esp: &str) -> String {
    format!(
        "for name in LoaderEntryOneShot LoaderEntryDefault; do \
         file={efivars}/$name-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f; \
         [ -e \"$file\" ] || continue; \
         entry=$({}); \
         case \"$entry\" in ''|'*'|'atomos_*') ;; \
         *) echo \"$name names $entry, which the boot loader starts rather than the newest \
         version\"; exit 1;; esac; done; \
         entry=$(sed -n 's/^[[:space:]]*default[[:space:]]*//p' {esp}/loader/loader.conf \
         2>/dev/null | tail -n 1); \
         case \"$entry\" in '*'|'atomos_*') ;; \
         '') ! grep -qs '^[[:space:]]*default' {esp}/loader/loader.conf || \
         {{ echo 'loader.conf names an empty default'; exit 1; }};; \
         *) echo \"loader.conf names $entry as the default, which the boot loader starts \
         rather than the newest version\"; exit 1;; esac",
        variable("$file")
    )
}

/// The claim `updates:unpinned` ([`unpinned`]), on the machine's own: broken
/// by a `loader.conf` that pins the entry chosen last.
fn pinned_to_nothing(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: "[ ! -e /efi/loader/loader.conf ] && mkdir -p /efi/loader && \
                     echo 'default @saved' > /efi/loader/loader.conf"
                .to_owned(),
            mends: "rm /efi/loader/loader.conf".to_owned(),
        },
        id: "updates:unpinned".to_owned(),
        level: Level::Two,
        origin,
        check: bash(&unpinned(EFIVARS, "/efi")),
    }
}

/// Where the claim `updates:blessed` asks what it asks, and how long it
/// waits for a counted boot to be marked: the machine's own in an image,
/// stand-ins of a test's in its tests.
struct Asked<'a> {
    /// What the machine says it runs: `IMAGE_VERSION`, which `atomos-init`
    /// writes from the name of the UKI systemd-boot started.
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
         name of the UKI it started\"; exit 1; }}; \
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
    use std::path::Path;
    use std::process::Command;

    use super::super::{Breaker, Check};
    use super::{Asked, ON_THE_MACHINE, blessed};
    use crate::schema::update::Published;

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
        atomos_testkit::executable::write(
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
            0o755,
        );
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

    #[test]
    #[ignore = "an oracle: needs bash, cat, tail and tr, and the mechanism stage runs it"]
    fn the_entry_started_is_the_version_named_in_whatever_case_it_is_given() {
        // systemd-boot names the entry in small letters; the version is
        // written in capitals. The entry of another version, or of none,
        // is not it.
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("LoaderEntrySelected-4a67b082");
        let path = file.display().to_string();
        let held = |entry: &str, version: &str| {
            let mut variable = vec![6, 0, 0, 0];
            for unit in entry.encode_utf16().chain([0]) {
                variable.extend_from_slice(&unit.to_le_bytes());
            }
            std::fs::write(&file, variable).expect("written");
            Command::new("bash")
                .args(["-c", &super::selected(&path)])
                .env("IMAGE_VERSION", version)
                .status()
                .expect("bash runs")
                .success()
        };
        for entry in [
            "atomos_20261214t0900z.efi",
            "atomos_20261214T0900Z.efi",
            "atomos_20261214t0900z+2-1.efi",
        ] {
            assert!(held(entry, "20261214T0900Z"), "{entry}");
        }
        for (entry, version) in [
            ("atomos_20261213t0900z.efi", "20261214T0900Z"),
            ("other.efi", "20261214T0900Z"),
            ("atomos_20261214t0900z.efi", ""),
        ] {
            assert!(!held(entry, version), "{entry} {version}");
        }
    }

    #[test]
    #[ignore = "an oracle: needs bash, cat, tail and tr, and the mechanism stage runs it"]
    fn a_firmware_variable_is_read_whole_and_cut_in_a_pipe() {
        // efivarfs refuses a seek (Linux 6.12, `ESPIPE`): `tail` handed the
        // file seeks past its four bytes of attributes and fails, as
        // `updates:slot` did on every machine in stage 3. The file is read
        // whole by `cat`, and only the pipe is cut.
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("LoaderEntrySelected-4a67b082");
        let mut held = vec![6, 0, 0, 0];
        for unit in "atomos_20261214T0900Z+2-1.efi".encode_utf16().chain([0]) {
            held.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&file, held).expect("written");
        let path = file.display().to_string();
        let script = super::variable(&path);
        assert!(
            script.starts_with(&format!("cat \"{path}\" | ")),
            "{script}"
        );
        let out = Command::new("bash")
            .args(["-c", &script])
            .output()
            .expect("bash runs");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "atomos_20261214T0900Z+2-1.efi"
        );
    }

    /// What `updates:unpinned` says, asked of `variables` -- each by its
    /// name, with what it holds -- and of a `loader.conf` holding `conf`:
    /// whether it holds, and what it said.
    fn pinned(variables: &[(&str, &str)], conf: Option<&str>) -> (bool, String) {
        let temporary = tempfile::tempdir().expect("a directory");
        let (efivars, esp) = (temporary.path().join("vars"), temporary.path().join("esp"));
        std::fs::create_dir_all(&efivars).expect("made");
        std::fs::create_dir_all(esp.join("loader")).expect("made");
        for (name, entry) in variables {
            let mut held = vec![7, 0, 0, 0];
            for unit in entry.encode_utf16().chain([0]) {
                held.extend_from_slice(&unit.to_le_bytes());
            }
            std::fs::write(
                efivars.join(format!("{name}-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")),
                held,
            )
            .expect("written");
        }
        if let Some(conf) = conf {
            std::fs::write(esp.join("loader/loader.conf"), conf).expect("written");
        }
        let text = |path: &Path| path.display().to_string();
        let out = Command::new("bash")
            .args(["-c", &super::unpinned(&text(&efivars), &text(&esp))])
            .output()
            .expect("bash runs");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    #[test]
    #[ignore = "an oracle: needs bash, tail, tr, sed and grep, and the mechanism stage runs it"]
    fn the_unpinned_claim_fails_where_the_boot_loader_is_told_to_start_an_entry() {
        // Nothing named, or the newest version by itself: holds.
        for (variables, conf) in [
            (&[][..], None),
            (&[("LoaderEntryDefault", "")][..], Some("timeout 3\n")),
            (
                &[("LoaderEntryDefault", "atomos_*")][..],
                Some("default atomos_*\n"),
            ),
            (&[("LoaderEntryOneShot", "*")][..], Some("default *\n")),
        ] {
            assert_eq!(
                pinned(variables, conf),
                (true, String::new()),
                "{variables:?} {conf:?}"
            );
        }
        // A version's entry, or anything else, named: fails, and says what.
        for (variables, conf, says) in [
            (
                &[("LoaderEntryDefault", "atomos_20261201T0800Z.efi")][..],
                None,
                "LoaderEntryDefault names atomos_20261201T0800Z.efi",
            ),
            (
                &[("LoaderEntryOneShot", "windows.conf")][..],
                None,
                "LoaderEntryOneShot names windows.conf",
            ),
            (
                &[][..],
                Some("default @saved\n"),
                "names @saved as the default",
            ),
            (&[][..], Some("default\n"), "names an empty default"),
        ] {
            let (held, said) = pinned(variables, conf);
            assert!(!held, "{variables:?} {conf:?} held");
            assert!(said.contains(says), "{said}");
        }
    }

    #[test]
    fn a_machine_that_takes_updates_claims_its_fetcher_and_writer_confined() {
        let mut config = crate::project::alone("gw.atomos.yaml", "gw", "").expect("parses");
        let ids = |config: &crate::schema::Config| -> Vec<String> {
            super::derive(config)
                .into_iter()
                .map(|claim| claim.id)
                .collect()
        };
        assert_eq!(
            ids(&config),
            ["updates:slot", "updates:blessed", "updates:unpinned"]
        );
        config.published = Some(Published {
            project: "office".to_owned(),
            from: "https://images.example.net/office/".to_owned(),
            at: crate::error::Location { line: 7, column: 3 },
            administrators: Vec::new(),
        });
        let claims = super::derive(&config);
        let fetcher = &claims[3];
        assert_eq!(fetcher.id, "updates:fetcher");
        assert_eq!(fetcher.origin.field, "update.from");
        assert_eq!(fetcher.origin.line, Some(7));
        let Check::CommandSucceeds { argv } = &fetcher.check else {
            panic!("{:?}", fetcher.check);
        };
        assert_eq!(
            argv[2],
            "[ \"$(systemctl show --all \
             --property=DynamicUser,PrivateDevices,DevicePolicy,CapabilityBoundingSet,\
             NoNewPrivileges atomos-update-fetch@claim.service | sort)\" = \"$(printf \
             'DynamicUser=yes\\nPrivateDevices=yes\\nDevicePolicy=closed\\nCapabilityBoundingSet=\\n\
             NoNewPrivileges=yes\\n' | sort)\" ]"
        );
        let writer = &claims[4];
        assert_eq!(writer.id, "updates:writer");
        let Breaker::Commands { breaks, mends } = &writer.breaker else {
            panic!("{:?}", writer.breaker);
        };
        // Its drop-in, written as every breaker's is, takes the namespace
        // back.
        assert!(
            breaks.starts_with("mkdir -p '/run/systemd/system/atomos-update-write@.service.d' && "),
            "{breaks}"
        );
        assert!(breaks.contains("PrivateNetwork=no\n' > "), "{breaks}");
        assert_eq!(
            mends,
            "rm '/run/systemd/system/atomos-update-write@.service.d'/atomos-broken.conf && \
             systemctl daemon-reload"
        );
        let Check::CommandSucceeds { argv } = &writer.check else {
            panic!("{:?}", writer.check);
        };
        assert!(
            argv[2].contains(
                "--property=PrivateNetwork,RestrictAddressFamilies,DevicePolicy,DeviceAllow \
                 atomos-update-write@a.service | sort"
            ),
            "{}",
            argv[2]
        );
        assert!(
            argv[2].contains(
                "DevicePolicy=closed\\nDeviceAllow=char-rtc r\\n\
                 DeviceAllow=/dev/disk/atomos/a rw\\nDeviceAllow=/dev/disk/atomos/a-verity rw\\n"
            ),
            "{}",
            argv[2]
        );
        // What reaches, asked in the writer's own sandbox: started with its
        // commands replaced, and the drop-in taken away whatever came of it.
        let unreached = &claims[5];
        assert_eq!(unreached.id, "updates:writer_unreached");
        let Check::CommandSucceeds { argv } = &unreached.check else {
            panic!("{:?}", unreached.check);
        };
        let script = &argv[2];
        assert!(
            script.starts_with(
                "mkdir -p '/run/systemd/system/atomos-update-write@claim.service.d' && printf %s "
            ),
            "{script}"
        );
        assert!(
            script.contains("ExecCondition=\nExecStart=\nExecStartPost=\n"),
            "{script}"
        );
        // Each dollar doubled, as systemd reads one it is not to expand.
        assert!(script.contains("\"$$(find /run -type s "), "{script}");
        assert!(
            script.ends_with(
                "systemctl start atomos-update-write@claim.service; reached=$?; rm \
                 '/run/systemd/system/atomos-update-write@claim.service.d'/atomos-broken.conf && \
                 systemctl daemon-reload; exit $reached"
            ),
            "{script}"
        );
        let Breaker::Commands { breaks, .. } = &unreached.breaker else {
            panic!("{:?}", unreached.breaker);
        };
        assert!(breaks.contains("TemporaryFileSystem=\n"), "{breaks}");
        assert!(
            breaks.starts_with("mkdir -p '/run/systemd/system/atomos-update-write@.service.d'"),
            "{breaks}"
        );
    }

    /// What `updates:units` says on a machine whose `systemctl` says what
    /// systemd 257 says -- each writer's instance requiring its template's
    /// slice, a name with backslashes, which it quotes for the shell -- and
    /// knows the units `loaded` alone: whether it held, and what it said.
    fn units_asked(loaded: &[&str]) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let known = at.join("loaded");
        std::fs::write(&known, loaded.join("\n") + "\n").expect("written");
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!(
                "#!/bin/sh\n\
                 [ \"$1 $2\" = 'show -P' ] || exit 2\n\
                 case $3 in\n\
                 Requires) case $4 in\n\
                 atomos-update-write@*) echo '\"system-atomos\\\\x2dupdate\\\\x2dwrite.slice\" \
                 sysinit.target';;\n\
                 *) echo sysinit.target;;\n\
                 esac;;\n\
                 Wants) echo;;\n\
                 LoadState) if grep -qxF -- \"$4\" {known}; then echo loaded; \
                 else echo not-found; fi;;\n\
                 *) exit 2;;\n\
                 esac\n",
                known = known.display()
            ),
            0o755,
        );
        let chronyc = at.join("chronyc");
        atomos_testkit::executable::write(&chronyc, "#!/bin/sh\nexit 0\n", 0o755);
        let path = format!(
            "{}:{}",
            at.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new("bash")
            .args(["-c", &super::resolved(&chronyc.display().to_string())])
            .env("PATH", path)
            .output()
            .expect("bash runs");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    #[test]
    #[ignore = "an oracle: needs bash, sh and grep, and the mechanism stage runs it"]
    fn the_units_claim_reads_a_quoted_name_as_the_unit_it_names() {
        // Every unit there, the slice among them, which systemd quotes:
        // holds -- read word by word, its quotes and doubled backslashes
        // were taken for the name, which no unit has (stage 3 at 0ee0371e).
        let mut loaded = vec![
            "atomos-update.timer",
            "atomos-update.service",
            "atomos-update-fetch.socket",
            "atomos-update-fallback.timer",
            "atomos-update-fallback.service",
            "atomos-update-write@a.service",
            "atomos-update-write@b.service",
            "sysinit.target",
            "system-atomos\\x2dupdate\\x2dwrite.slice",
        ];
        assert_eq!(units_asked(&loaded), (true, String::new()));
        // The slice gone: fails, and says which unit needs which.
        loaded.pop();
        let (held, said) = units_asked(&loaded);
        assert!(!held, "{said}");
        assert_eq!(
            said,
            "atomos-update-write@a.service needs system-atomos\\x2dupdate\\x2dwrite.slice, \
             which is not-found\n"
        );
    }

    #[test]
    fn the_writer_is_claimed_alone_and_dev_read_only_in_its_own_sandbox() {
        let mut config = crate::project::alone("gw.atomos.yaml", "gw", "").expect("parses");
        config.published = Some(Published {
            project: "office".to_owned(),
            from: "https://images.example.net/office/".to_owned(),
            at: crate::error::Location { line: 7, column: 3 },
            administrators: Vec::new(),
        });
        let claims = super::derive(&config);
        // Alone in its PID namespace, and /dev read-only: each asked in an
        // instance of its own, each broken by taking back what holds it.
        for (claim, id, instance, asked, undone) in [
            (
                &claims[6],
                "updates:writer_alone",
                "alone",
                "[ $$$$ = 1 ] && ! kill -s 0 -- -1 2>/dev/null",
                "PrivatePIDs=no\n",
            ),
            (
                &claims[7],
                "updates:writer_dev_read_only",
                "dev",
                "[ ! -w /dev ] && [ ! -w /dev/disk ]",
                "BindReadOnlyPaths=\n",
            ),
        ] {
            assert_eq!(claim.id, id);
            let Check::CommandSucceeds { argv } = &claim.check else {
                panic!("{:?}", claim.check);
            };
            assert!(
                argv[2].contains(&format!("atomos-update-write@{instance}.service.d")),
                "{}",
                argv[2]
            );
            assert!(argv[2].contains(asked), "{}", argv[2]);
            let Breaker::Commands { breaks, .. } = &claim.breaker else {
                panic!("{:?}", claim.breaker);
            };
            assert!(breaks.contains(undone), "{breaks}");
        }
        // Every unit of the updater's, and what each needs, loaded; and
        // the writer's question of the clock answered, under a timeout the
        // daemon waits out.
        let units = &claims[8];
        assert_eq!(units.id, "updates:units");
        let Check::CommandSucceeds { argv } = &units.check else {
            panic!("{:?}", units.check);
        };
        assert_eq!(argv[..4], ["timeout", "150", "bash", "-c"]);
        assert!(
            argv[4].starts_with(
                "for unit in atomos-update.timer atomos-update.service \
                 atomos-update-fetch.socket atomos-update-fallback.timer \
                 atomos-update-fallback.service atomos-update-write@a.service \
                 atomos-update-write@b.service; do "
            ),
            "{}",
            argv[4]
        );
        assert!(
            argv[4].contains("chronyc -n waitsync 12 0 0 10"),
            "{}",
            argv[4]
        );
        let Breaker::Commands { breaks, .. } = &units.breaker else {
            panic!("{:?}", units.breaker);
        };
        assert!(
            breaks.contains("atomos-update.service.d")
                && breaks.contains("Requires=atomos-update-nothing.service"),
            "{breaks}"
        );
        assert_eq!(claims.len(), 9);
    }
}
