// SPDX-License-Identifier: Apache-2.0

//! `update` (decision 0067, Q-406): where the project's machines take a
//! newer version of themselves from -- the project's update address, HTTPS,
//! under which each machine's versions lie in a directory of its own name,
//! as `atomos release` writes them.
//!
//! ```yaml
//! update:
//!   from: https://images.example.net/office/
//! ```
//!
//! A machine takes a version from there only as one of the project's
//! administrators signed it (decision 0057), so a project that says where
//! its updates come from lists an administrator who can sign one. Absent,
//! no machine of the project looks for an update: a project with a
//! Management Server takes its address as the default once there is one
//! (roadmap M9.2).

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::Error;

/// Where an image carries `atomos-update`, which writes a newer version into
/// the machine's free slot.
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-update";

/// Where the build tells it the project, the machine and the address.
pub const SETTINGS: &str = "/etc/atomos/update";

/// Where the build lists the administrators whose signature it takes.
pub const ADMINISTRATORS: &str = "/etc/atomos/administrators";

/// The template of the writer, which writes a newer version into the free
/// slot: an instance for each slot, `a` and `b`, each allowed its own
/// slot's partitions alone ([`SLOT_LINKS`]), and started by systemd only
/// for the free one; [`REBOOT`] starts the machine again into it.
pub const WRITER: &str = "atomos-update-write@.service";

/// The template that starts the machine again once the writer of its
/// instance's slot wrote a version: the writer's `OnSuccess=`, which systemd
/// starts after a pass a condition skipped as well, so it asks the writer's
/// result first. The writer itself cannot ask systemd, nor can a `+`
/// command of its unit.
pub const REBOOT: &str = "atomos-update-reboot@.service";

/// The slots, by where they lie on the disk: the writer's instances, and
/// the names their partitions are linked by under [`SLOT_LINKS`].
pub const SLOTS: [&str; 2] = ["a", "b"];

/// The unit the timer starts, which asks systemd for both slots' writers:
/// the free slot's alone runs.
pub const STARTER: &str = "atomos-update.service";

/// Where udev links the disk the machine started from, `disk`, and each
/// slot's partitions, `a`, `a-verity`, `b` and `b-verity`, as
/// `atomos-update slot-of` names them: the device names the writer's
/// instances are allowed.
pub const SLOT_LINKS: &str = "/dev/disk/atomos";

/// The udev rules that make those links.
pub const SLOT_RULES: &str = "/etc/udev/rules.d/70-atomos-slots.rules";

/// The template of the fetcher, one for each file the writer asks for: the
/// connection to [`SOCKET`] its standard input and output.
pub const FETCHER: &str = "atomos-update-fetch@.service";

/// The socket the writer asks the fetcher at.
pub const SOCKET: &str = "atomos-update-fetch.socket";

/// Where that socket listens.
pub const FETCHING_AT: &str = "/run/atomos-update/fetch";

/// The timer that starts [`STARTER`].
pub const TIMER: &str = "atomos-update.timer";

/// The unit that starts the machine again where the version that runs is on
/// trial and its boot did not complete: a try of it counted off each time,
/// until systemd-boot starts the version before -- no person needed.
/// Started by its timer for a boot that hangs, and at once by a check of
/// the boot's assessment that failed ([`CHECK_FALLS_BACK`]).
pub const FALLBACK: &str = "atomos-update-fallback.service";

/// The drop-in, under each check of the boot's assessment, that starts
/// [`FALLBACK`] where the check fails for good (`OnFailure=`): a version on
/// trial falls back at once (decision 0078).
pub const CHECK_FALLS_BACK: &str = "20-atomos-check-falls-back.conf";

/// The timer that starts [`FALLBACK`], once, a while after the vault is
/// open -- a person typing its passphrase may take any time.
pub const FALLBACK_TIMER: &str = "atomos-update-fallback.timer";

/// The unit that reads the minimum version the machine's TPM holds
/// (decision 0078) -- defining the counter on a machine whose TPM has none
/// -- and holds the version that runs to it: one of the checks
/// `boot-complete.target` waits for, so that a version that cannot read the
/// minimum, which no update is written without, falls back.
pub const FLOOR: &str = "atomos-update-floor.service";

/// The unit that raises the minimum to the version that runs, once
/// `systemd-bless-boot` marked it good: on every boot that is not on trial.
pub const RAISE: &str = "atomos-update-raise.service";

/// How long [`RAISE`] may take, in seconds, as its `TimeoutStartSec=`
/// says: five minutes for the clock, five of tries for the record and five
/// for the counting, and five to spare. What the claims that read the
/// counter and the record wait for it at the most, its end not seen.
pub const RAISE_TIMEOUT: u32 = 1200;

/// The NV index of the TPM's counter, `atomos_image::floor::INDEX`, which
/// this crate cannot reach: the claim reads the counter by it, and the
/// engine's test holds the two to each other.
pub const FLOOR_INDEX: u32 = 0x01A7_0001;

/// The NV index of the record beside the counter of the last version proven
/// and marked good, `atomos_image::floor::proven::INDEX` (decision 0094),
/// held to it the same way.
pub const PROVEN_INDEX: u32 = 0x01A7_0002;

/// The day a count of 1 stands for, as days since 1970-01-01,
/// `atomos_image::floor::EPOCH_DAY`, held to it the same way.
pub const FLOOR_EPOCH_DAY: i64 = 20_454;

/// How the starter waits for the clock before it starts either writer, and
/// [`RAISE`] before it raises the minimum: chrony asked whether
/// it set the clock from a source it selected -- which `authselectmode
/// require` makes one that proved who it is (the `time` module) -- with a
/// second at most left to correct, as the minimum's unit asks it
/// (`atomos_image::floor::clock_commands`), up to thirty times, ten
/// seconds apart. Where it did not within those five
/// minutes, that is said and the pass skipped, tried again at the timer's
/// next or the next start: a manifest's day, an administrator's key's and
/// the day of the version the minimum is raised to are judged against the
/// clock. Outside the sandbox (+), whose `ProtectClock=` refuses even
/// reading the kernel's state of the clock; never in the writer's unit,
/// whose empty `/run` -- which systemd mounts for a `+` command as well --
/// holds no socket of chrony's, the one way chronyc reaches it (`cmdport 0`).
pub const CLOCK_WAIT: &str = "+/bin/sh -c '/usr/bin/chronyc -n waitsync 30 1 0 10 >/dev/null || \
                              { echo \"<5>atomos-update: the clock is not set by a source that \
                              proved who it is after five minutes, so no version is judged by \
                              its day before the next pass\" >&2; exit 1; }'";

/// The condition [`RAISE`] runs on: the version that runs marked good, as
/// `systemd-bless-boot` says -- on this boot, `good`, or before it, `clean`
/// -- outside the sandbox (+), as it reads the firmware's variables and the
/// ESP; a dollar doubled, as systemd reads one it is not to expand. Where
/// it cannot say -- the ESP not mounted, the variables unread -- the unit
/// fails, said at an alert's priority, rather than skip as on trial: a
/// minimum never raised and nobody told would be no minimum.
/// `SYSTEMD_RELAX_ESP_CHECKS=1` spares it the probe of the ESP's block
/// device, which the unit's `DevicePolicy=closed` denies a `+` command as
/// well -- the device cgroup holds the whole unit; the ESP is the one
/// mounted at `/efi`.
pub const MARKED_GOOD: &str = "+/bin/sh -c 'status=$$(SYSTEMD_RELAX_ESP_CHECKS=1 \
                               /usr/lib/systemd/systemd-bless-boot status) && \
                               [ -n \"$$status\" ] || { echo \"<1>atomos-update: \
                               systemd-bless-boot could not say whether the version that runs \
                               is marked good, so the minimum is not raised\" >&2; exit 255; }; \
                               case \"$$status\" in good|clean) ;; *) exit 1;; esac'";

/// The condition [`FALLBACK`] runs on: the boot counted, not marked since,
/// and a version's UKI on the ESP keeping a try (`atomos-update trial`),
/// outside the sandbox (+), as it reads the firmware's variables. Where
/// none keeps one, a start again would start what has no try left, for
/// ever: the machine stays where it is, said at the highest priority.
pub const STILL_ON_TRIAL: &str = "+/usr/lib/atomos/atomos-update trial";

/// What a unit of atomos's that stops the machine when it fails is given on
/// a boot systemd-boot counts, under `/run/systemd/system/<unit>.d/`: a
/// failure starts the machine again, a try counted off, until systemd-boot
/// starts the version before (decision 0067). The image carries it here;
/// `atomos-init` lays it over each such unit where the boot is counted.
pub const ON_TRIAL: &str = "/usr/lib/atomos/on-trial.conf";

/// What `atomos-init` lays over emergency and rescue mode on a boot
/// systemd-boot counts, beside [`ON_TRIAL`]: their shell, left or refused,
/// starts the machine again, and so does [`TRIAL_WINDOW`] in it (decision
/// 0067). The image carries it here.
pub const RESCUED_ON_TRIAL: &str = "/usr/lib/atomos/rescued-on-trial.conf";

/// How long a boot on trial has to be marked good before the machine is
/// started again, a try counted off (decision 0067): the fallback timer's
/// `OnActiveSec=`, from the vault opened, and the longest a shell in
/// emergency or rescue mode is left on trial. The rule: a version is rolled
/// back only where its boot has not reached good by then. The window guards
/// against a hang, not against a slow start -- a version that is healthy
/// and slow is never rolled back for its slowness -- so it lies well above
/// the longest boot measured, which a hang far outlasts.
pub const TRIAL_WINDOW: &str = "15min";

/// The project's `update` block.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    /// The project's update address: `https://`, a host, and a path.
    pub from: Spanned<String>,
}

/// What a machine of the project is told of its updates, from the project
/// file it is assembled with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The project's name, which a manifest is signed for.
    pub project: String,
    /// The update address, ending in `/`.
    pub from: String,
    /// Where the project file writes it.
    pub at: crate::error::Location,
    /// The administrators the project admits, whose signature a version is
    /// taken under.
    pub administrators: Vec<atomos_vault::administrator::Administrator>,
}

/// The block on its own terms, beside the project's `administrators`: an
/// HTTPS address with a host, and an administrator to sign what is found
/// there.
///
/// # Errors
///
/// [`Error`] at `update.from` for anything else.
pub fn validate(
    path: &str,
    update: &Update,
    administrators: &[super::administrators::Administrator],
) -> Result<(), Error> {
    let from = &update.from;
    let invalid = |problem: &str, expected: &str, remedy: &str| {
        crate::error::Invalid {
            path: path.to_owned(),
            location: at(from),
            field: "update.from".to_owned(),
            problem: problem.to_owned(),
            expected: expected.to_owned(),
            found: format!("{:?}", from.value),
            remedy: remedy.to_owned(),
        }
        .at()
    };
    if !is_https(&from.value) {
        return Err(invalid(
            "not an HTTPS address a machine can fetch its versions from",
            "https://, a host, and a path: https://images.example.net/office/",
            "the address the project publishes its versions at, which `atomos release` writes \
             a directory of each machine's under; never plain HTTP, and no user, password, \
             query or fragment in it",
        ));
    }
    if !administrators.iter().any(|entry| entry.admitted.is_some()) {
        return Err(invalid(
            "an update address for a project with no administrator to sign what is found there",
            "an admitted administrator in `administrators`",
            "a machine writes a version only as an administrator signed it (decision 0057): \
             admit one with `atomos admin init` and `atomos admin add`, or leave `update` out",
        ));
    }
    Ok(())
}

/// Whether `url` is an HTTPS address with a host and nothing a client sends
/// on its own: no user, no password, no query, no fragment, no white space.
fn is_https(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    !host.is_empty()
        && !host.starts_with(':')
        && !url.contains(['@', '?', '#'])
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `from`, ending in `/`: the directory the machines' directories are in.
#[must_use]
pub fn directory(from: &str) -> String {
    if from.ends_with('/') {
        from.to_owned()
    } else {
        format!("{from}/")
    }
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{MARKED_GOOD, PROGRAM, STILL_ON_TRIAL, directory, is_https};
    use crate::project::read;

    #[test]
    fn the_fallback_asks_atomos_update_whether_a_try_is_left() {
        assert_eq!(STILL_ON_TRIAL, format!("+{PROGRAM} trial"));
    }

    /// How [`MARKED_GOOD`] ends where `systemd-bless-boot status` says
    /// `said` and exits `exit`: its exit status, and what it said on
    /// standard error. Run as systemd runs it -- its dollars single -- with
    /// a stand-in for `systemd-bless-boot`.
    fn marked_good(said: &str, exit: u8) -> (Option<i32>, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let bless = directory.path().join("systemd-bless-boot");
        atomos_testkit::executable::write(
            &bless,
            format!("#!/bin/sh\n[ \"$1\" = status ] || exit 9\nprintf '{said}'\nexit {exit}\n"),
            0o755,
        );
        let script = MARKED_GOOD
            .strip_prefix("+/bin/sh -c '")
            .and_then(|script| script.strip_suffix('\''))
            .expect("a shell's command")
            .replace("$$", "$")
            .replace(
                "/usr/lib/systemd/systemd-bless-boot",
                &bless.display().to_string(),
            );
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
            .expect("sh runs");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[test]
    #[ignore = "an oracle: needs a shell, and the mechanism stage runs it"]
    fn the_minimum_is_raised_marked_good_skipped_on_trial_and_failed_unsaid() {
        // Marked good on this boot, or never on trial: raised.
        assert_eq!(marked_good("good\\n", 0), (Some(0), String::new()));
        assert_eq!(marked_good("clean\\n", 0), (Some(0), String::new()));
        // On trial, or marked bad: skipped, as a condition skips.
        assert_eq!(marked_good("indeterminate\\n", 0), (Some(1), String::new()));
        assert_eq!(marked_good("bad\\n", 0), (Some(1), String::new()));
        // It could not say -- the ESP not found -- or said nothing: the unit
        // failed, an alert said.
        for (said, exit) in [("", 1), ("", 0), ("good\\n", 1)] {
            let (status, alert) = marked_good(said, exit);
            assert_eq!(status, Some(255), "{said:?} {exit}");
            assert!(
                alert.starts_with("<1>atomos-update: systemd-bless-boot could not say"),
                "{alert}"
            );
        }
    }

    /// A project of one machine, its `update` block `update`, its one
    /// administrator `nick` -- admitted by himself where `admitted` says.
    fn project(update: &str, admitted: bool) -> Result<crate::project::Project, String> {
        let key = PrivateKey::generate().expect("a key");
        let record = Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        };
        let mut entry = format!(
            "  - name: nick\n    key: {}\n    created: 2026-12-12\n    expires: 2027-12-12\n",
            record.key
        );
        if admitted {
            let signature = record.admitted_by(&key).expect("signed").to_string();
            entry.push_str("    admitted:\n      by: nick\n      signature: |\n");
            for line in signature.lines() {
                entry.push_str("        ");
                entry.push_str(line);
                entry.push('\n');
            }
        }
        read(
            "atomos.project.yaml",
            &format!(
                "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: gw\n    instances: one\nadministrators:\n{entry}{update}"
            ),
        )
        .map_err(|error| atomos_journal::said(&error))
    }

    #[test]
    fn an_update_address_needs_https_and_an_administrator_to_sign_what_is_there() {
        let read = project("update:\n  from: https://images.example.net/office\n", true)
            .expect("it reads");
        let update = read.update.expect("the block");
        assert_eq!(update.from.value, "https://images.example.net/office");
        let why = project("update:\n  from: http://images.example.net/office/\n", true)
            .expect_err("refused");
        assert!(why.contains("update.from"), "{why}");
        assert!(why.contains("not an HTTPS address"), "{why}");
        let why = project(
            "update:\n  from: https://images.example.net/office/\n",
            false,
        )
        .expect_err("refused");
        assert!(why.contains("no administrator to sign"), "{why}");
        let why = project("update:\n  from: https://a.example/\n  every: 1d\n", true)
            .expect_err("refused");
        assert!(why.contains("every"), "{why}");
        assert!(project("", false).expect("no update").update.is_none());
    }

    #[test]
    fn a_machine_of_the_project_is_told_its_project_the_address_and_who_signs() {
        let assembled = |update: &str| {
            let read = project(update, true).expect("it reads");
            let entry = &read.machines[0];
            let machine = crate::project::machine("gw.atomos.yaml", "").expect("read");
            crate::project::assemble_every(
                &read,
                "atomos.project.yaml",
                vec![(entry, "gw.atomos.yaml".to_owned(), machine)],
            )
            .expect("assembled")
            .remove(0)
            .2
        };
        let told = assembled("update:\n  from: https://images.example.net/office\n")
            .published
            .expect("told");
        assert_eq!(told.project, "office");
        assert_eq!(told.from, "https://images.example.net/office/");
        assert!(told.at.line > 1);
        assert_eq!(
            told.administrators
                .iter()
                .map(|administrator| administrator.name.as_str())
                .collect::<Vec<_>>(),
            ["nick"]
        );
        assert_eq!(assembled("").published, None);
    }

    #[test]
    fn an_update_address_is_https_with_a_host_and_nothing_a_client_adds() {
        for good in [
            "https://images.example.net/office/",
            "https://images.example.net",
            "https://10.0.2.100/",
            "https://images.example.net:8443/office",
        ] {
            assert!(is_https(good), "{good}");
        }
        for bad in [
            "http://images.example.net/",
            "https://",
            "https:///office",
            "https://:443/",
            "https://user:pass@images.example.net/",
            "https://images.example.net/?version=1",
            "https://images.example.net/#top",
            "https://images.example.net/of fice",
            "images.example.net",
        ] {
            assert!(!is_https(bad), "{bad}");
        }
        assert_eq!(
            directory("https://a.example/office"),
            "https://a.example/office/"
        );
        assert_eq!(
            directory("https://a.example/office/"),
            "https://a.example/office/"
        );
    }
}
