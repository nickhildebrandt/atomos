// SPDX-License-Identifier: Apache-2.0

//! PAM's fallback on a running machine (REQ-LOGIN-192, roadmap M4.353): a
//! unit that opens its session through a PAM service with no stack of its
//! own is refused at the account, the first of PAM's facilities systemd
//! asks before it runs the unit's program; and an account whose password
//! field is empty, asked at authentication with an empty password through
//! that service by a program that asks PAM itself (`atomos-testd
//! pam-asks`), is refused there -- the fall Debian's fallback left open,
//! by `pam_unix nullok` (the coordinator's ruling of 2027-01-01 14:55 on
//! archreview-r186 R186-1) --, and `pam_warn` says each in the journal; on
//! a server and on a desktop machine, the two kinds whose programs name
//! PAM's services (sshd, a person's manager, the desktop's sessions). The
//! breaker is Debian's own fallback put back, with which the same unit
//! runs and the empty password is admitted; the machine's own is put back
//! after, and the account taken away.

use atomos_config::expectations::{PAM_FALLBACK, PAM_FALLBACK_STACK};
use atomos_testkit::qemu::workspace;

use crate::acceptance::alarms::a_desktop_to_log_in_to;
use crate::acceptance::login::{a_machine_to_log_in_to, logged_in_as, written_as};

/// The PAM service the probe's session is opened through: none of the
/// image's, so that PAM reads the fallback for it.
const SERVICE: &str = "atomos-no-such-service";

/// The account the scenario makes with an empty password field.
const NULLOK: &str = "atomos-nullok";

/// Where the image's fallback is kept while the breaker's is in its place.
const KEPT: &str = "/run/atomos-unstacked-other";

/// Debian's fallback, libpam-runtime 1.7.0-5's, its comments aside: each
/// facility through Debian's common stacks, whose account is `pam_unix`'s,
/// which passes root.
const DEBIAN_S: &str = "@include common-auth\n@include common-account\n\
                        @include common-password\n@include common-session\n";

/// The probe, a unit of its own named `unit`, run to its end through
/// [`SERVICE`] within a minute as root -- its `User=` said, as
/// systemd.exec(5) asks of `PAMName=`, whose session is opened for that
/// user --, then what systemd says of how it ended: how `systemd-run`
/// ended -- the status of the unit's program, which it passes on --, the
/// unit's `Result=` and that status, its failure forgotten after.
fn unstacked_run(unit: &str) -> String {
    format!(
        "timeout 60 systemd-run --wait --unit={unit} --uid=root --property=PAMName={SERVICE} \
         /usr/bin/true; echo ended=$?; systemctl show --property=Result \
         --property=ExecMainStatus {unit}.service; systemctl reset-failed {unit}.service \
         2>/dev/null; true"
    )
}

/// One transaction through [`SERVICE`] for [`NULLOK`], asked by the test
/// daemon as a program of the machine's asks PAM, within a minute:
/// authentication with an empty password -- standard input that gives
/// nothing --, then the account, each status on a line of its own.
fn asked_with_no_password() -> String {
    format!(
        "timeout 60 /usr/lib/atomos/atomos-testd pam-asks --service={SERVICE} \
         --account={NULLOK} </dev/null"
    )
}

/// A machine the scenario is run on, as root: what a script says, the
/// test failing where it fails, and a file written.
struct AsRoot<'a> {
    /// What `script` says.
    says: &'a dyn Fn(&str) -> String,
    /// `bytes` written to the file at `path`.
    writes: &'a dyn Fn(&str, &[u8]),
}

/// The scenario on a machine: its fallback the image's; the probe refused
/// at the account, its program never run, and `pam_warn`'s line in the
/// journal naming the service, the facility and the account; an account
/// made with an empty password field, refused at authentication with an
/// empty password, and `pam_warn`'s line of it; then Debian's put back,
/// the probe run to its end and the empty password admitted; then the
/// image's put back, byte for byte, and the account taken away.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn refused_and_said(root: &AsRoot<'_>) {
    let says = |script: &str| {
        let said = (root.says)(script);
        println!("UNSTACKED: {script}\n{said}");
        said
    };
    // The image's, kept aside in memory for the mend.
    let ours = says(&format!(
        "cat {PAM_FALLBACK} && cp -p {PAM_FALLBACK} {KEPT}"
    ));
    assert!(
        ours.starts_with("# Written by atomos: ") && ours.contains(PAM_FALLBACK_STACK),
        "{ours}"
    );
    // systemd's own status for a session PAM refused (`EXIT_PAM`), before
    // the program ran.
    let refused = says(&unstacked_run("atomos-unstacked-refused"));
    assert!(
        refused.contains("ended=224")
            && refused.contains("Result=exit-code")
            && refused.contains("ExecMainStatus=224"),
        "{refused}"
    );
    says(&format!(
        "/usr/lib/atomos/atomos-testd journal-says --within 30 --contains \
         'pam_warn({SERVICE}:account)' --contains 'service=[{SERVICE}]' --contains \
         'user=[root]' -- -b SYSLOG_FACILITY=10"
    ));
    // An account whose password field is empty, its shadow line read back
    // empty, asked with an empty password: refused at authentication.
    says(&format!(
        "useradd --no-create-home --shell /usr/sbin/nologin {NULLOK} && \
         usermod --password '' {NULLOK} && grep '^{NULLOK}::' /etc/shadow"
    ));
    let asked = says(&asked_with_no_password());
    assert!(
        asked.contains("authenticate: PAM_AUTH_ERR") && asked.contains("account: PAM_AUTH_ERR"),
        "{asked}"
    );
    says(&format!(
        "/usr/lib/atomos/atomos-testd journal-says --within 30 --contains \
         'pam_warn({SERVICE}:auth)' --contains 'service=[{SERVICE}]' --contains \
         'user=[{NULLOK}]' -- -b SYSLOG_FACILITY=10"
    ));
    // The breaker: Debian's fallback, with which the same unit runs and the
    // empty password is admitted, by `pam_unix nullok` of its
    // `common-auth`.
    (root.writes)(PAM_FALLBACK, DEBIAN_S.as_bytes());
    let ran = says(&unstacked_run("atomos-unstacked-broken"));
    assert!(
        ran.contains("ended=0") && ran.contains("Result=success"),
        "{ran}"
    );
    let admitted = says(&asked_with_no_password());
    assert!(admitted.contains("authenticate: PAM_SUCCESS"), "{admitted}");
    says(&format!(
        "cp -p {KEPT} {PAM_FALLBACK} && cmp {KEPT} {PAM_FALLBACK} && rm {KEPT} && \
         userdel {NULLOK}"
    ));
}

/// Verifies: REQ-LOGIN-192. Technique: scenario, with its breaker, on the
/// bounded server. Oracle: systemd's `Result=` and status of the unit
/// (systemd.exec(5): `224`, `PAM`), the transaction's statuses
/// (`PAM_AUTH_ERR`, never `PAM_SUCCESS`), and `pam_warn(8)`'s lines in the
/// journal.
#[test]
fn a_service_without_a_stack_is_refused_and_said_on_a_server() {
    let at = workspace();
    let (_machine, port, _) = a_machine_to_log_in_to(&at);
    let key = at.join("keys/ssh-root");
    refused_and_said(&AsRoot {
        says: &|script| {
            let (ran, said) = logged_in_as("root", port, &key, script);
            assert!(ran, "{script}:\n{said}");
            said
        },
        writes: &|path, bytes| written_as("root", port, &key, path, bytes),
    });
}

/// Verifies: REQ-LOGIN-192. Technique: scenario, with its breaker, on the
/// machine with a person's desktop session. Oracle: as on a server.
#[test]
fn a_service_without_a_stack_is_refused_and_said_on_a_desktop() {
    let at = workspace();
    let desktop = a_desktop_to_log_in_to(&at);
    refused_and_said(&AsRoot {
        says: &|script| desktop.as_root(script),
        writes: &|path, bytes| desktop.write_as_root(path, bytes),
    });
}
