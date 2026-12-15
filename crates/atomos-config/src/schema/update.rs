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
/// slot and restarts the machine into it: an instance for each slot, `a`
/// and `b`, each allowed its own slot's partitions alone ([`SLOT_LINKS`]),
/// and started by systemd only for the free one.
pub const WRITER: &str = "atomos-update-write@.service";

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
pub const FALLBACK: &str = "atomos-update-fallback.service";

/// The timer that starts [`FALLBACK`], once, a while after the vault is
/// open -- a person typing its passphrase may take any time.
pub const FALLBACK_TIMER: &str = "atomos-update-fallback.timer";

/// How the updater waits for the clock before a writer is started, as the
/// starter's condition: chrony asked whether it set the clock from a source
/// it selected -- which `authselectmode require` makes one that proved who
/// it is (the `time` module) -- up to thirty times, ten seconds apart. Where
/// it did not within those five minutes, that is said and the pass skipped,
/// tried again at the timer's next: a manifest's day, and an administrator's
/// key's, are judged against the clock. Outside the sandbox (+), whose
/// `ProtectClock=` refuses even reading the kernel's state of the clock; and
/// the starter's, not the writer's, as the writer's `/run` -- which systemd
/// mounts empty for its commands outside the sandbox too -- holds no socket
/// of chrony's, the one way chronyc reaches it (`cmdport 0`).
pub const CLOCK_WAIT: &str = "+/bin/sh -c '/usr/bin/chronyc -n waitsync 30 0 0 10 >/dev/null || \
                              { echo \"<5>atomos-update: the clock is not set by a source that \
                              proved who it is after five minutes, so no update is asked for \
                              before the next pass\" >&2; exit 1; }'";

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

    use super::{directory, is_https};
    use crate::project::read;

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
