// SPDX-License-Identifier: Apache-2.0

//! What a person's programs make is theirs alone by its mode (REQ-PERM-295;
//! attack-r60-2, the coordinator's decision of 2027-01-01), held on a
//! desktop machine with two persons: `ada`, whose desktop session runs, and
//! a second who logs in by SSH alone. Each start of a program of theirs --
//! an SSH login, root's `runuser -l` into the account, a unit of the
//! person's own service manager, every process of the person's -- says its
//! mask, and what it makes says its mode; and nothing in either home has a
//! bit for the group or for others.

use std::collections::BTreeSet;

use atomos_program_manifest::PERSON_UMASK;

/// The shell function both scripts list a person's processes by:
/// `processes <start> <uid>` says `process <start> <name> <mask>` of every
/// process whose real user is `uid`, as `/proc/<pid>/status` says them; one
/// that ends while it is read says nothing.
const PERSON_S_PROCESSES: &str = concat!(
    "processes() {\n",
    "  for status in /proc/[0-9]*/status; do\n",
    "    awk -v start=\"$1\" -v me=\"$2\" '$1 == \"Name:\" { name = $2 } ",
    "$1 == \"Uid:\" { uid = $2 } $1 == \"Umask:\" { mask = $2 } ",
    "END { if (uid == me) printf \"process %s %s %s\\n\", start, name, mask }' ",
    "\"$status\" 2> /dev/null || true\n",
    "  done\n",
    "}\n",
);

/// What a person runs in an SSH login of their own, its start named
/// `ssh-<name><suffix>`: the login's mask, a directory and a file made in
/// the home and their modes, and every process of the person's with its
/// mask -- the person's own service manager, which the login starts, among
/// them.
pub(crate) fn in_an_ssh_login(suffix: &str) -> String {
    format!(
        "set -eu\n\
         start=\"ssh-$(id -un){suffix}\"\n\
         printf 'umask %s %s\\n' \"$start\" \"$(umask)\"\n\
         made=\"$HOME/made-by-$start\"\n\
         mkdir \"$made\"\n\
         : > \"$made/file\"\n\
         stat -c \"made $start %a %n\" \"$made\" \"$made/file\"\n\
         {PERSON_S_PROCESSES}\
         processes \"$start\" \"$(id -u)\"\n"
    )
}

/// What root runs, once the persons' own logins are done, of `ada` and
/// `beside`, the second person: the mask of root's `runuser -l` into each;
/// a directory and a file made by a unit of `ada`'s own service manager,
/// with its mask; every entry of `ada`'s home her desktop session made --
/// its programs' folders and files -- with its mode; every process of
/// `ada`'s -- her desktop session's, the system's manager's units run as
/// her and her own manager's -- with its mask; and every entry of either
/// home, not a link, with a bit for the group or for others; and the mask
/// of `run0` into `ada`, a rise back to the person, or, where it did not
/// run, its exit and what it said on its error output, which
/// [`unmasked`] names unless it is a refusal ([`run0_refused`]).
/// And, said for the report and judged by nothing: root's own mask, which a
/// person's rule leaves as it was.
pub(crate) fn root_s_report(beside: &str) -> String {
    format!(
        "set -eu\n\
         printf 'root umask %s\\n' \"$(umask)\"\n\
         for person in ada {beside}; do\n\
           printf 'umask runuser-%s %s\\n' \"$person\" \"$(runuser -l \"$person\" -c umask)\"\n\
         done\n\
         if ! systemd-run --user --machine=ada@ --wait --pipe --quiet /bin/sh -c '\
         printf \"umask service-ada %s\\n\" \"$(umask)\"; \
         made=\"$HOME/made-by-service-ada\"; mkdir \"$made\"; : > \"$made/file\"; \
         stat -c \"made service-ada %a %n\" \"$made\" \"$made/file\"'; then\n\
           echo 'unrun service-ada'\n\
         fi\n\
         err=$(mktemp)\n\
         if ran=$(timeout 60 run0 --user=ada /bin/sh -c umask < /dev/null 2> \"$err\"); then\n\
           printf 'umask run0-ada %s\\n' \"$ran\"\n\
         else\n\
           status=$?\n\
           printf 'unrun {RUN0} %s %s\\n' \"$status\" \"$(tr '\\n' ' ' < \"$err\")\"\n\
         fi\n\
         rm -f \"$err\"\n\
         find /home/ada -mindepth 1 -xdev ! -type l ! -path '/home/ada/made-by-*' \
         -printf 'made session-ada %m %p\\n'\n\
         {PERSON_S_PROCESSES}\
         processes session-ada \"$(id -u ada)\"\n\
         find /home/ada /home/{beside} -xdev ! -type l -perm /077 -printf 'entry %m %p\\n'\n"
    )
}

/// What root runs to take the setting away, the breaker: atomos's lines of
/// Debian's sessions that give a person's login the person's mask
/// ([`atomos_config::accounts::persons_mask_in_a_session`]), deleted from
/// both, as a machine without them would have them.
pub(crate) fn the_mask_taken_away() -> String {
    let deleted: Vec<String> = atomos_config::accounts::persons_mask_in_a_session()
        .lines()
        .filter_map(|line| line.rsplit('\t').next())
        .map(|module| format!("-e '\\|{module}|d'"))
        .collect();
    format!(
        "set -eu\nsed -i {} /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive\n",
        deleted.join(" ")
    )
}

/// The start of `run0` into `ada`, a rise back to the person.
const RUN0: &str = "run0-ada";

/// What `run0` says, on its error output, where the machine refuses root
/// the rise -- polkit's answer through systemd's bus, or the authority's --
/// in lower case: a refusal, no start of the person's. Whatever else it
/// says where it did not run -- a timeout, no `run0` in the image, a
/// session that failed to open -- is a start that broke.
const REFUSALS: [&str; 3] = [
    "access denied",
    "interactive authentication required",
    "not authorized",
];

/// Whether `words`, what `run0` said where it did not run, are a refusal.
fn a_refusal(words: &str) -> bool {
    let words = words.to_lowercase();
    REFUSALS.iter().any(|refusal| words.contains(refusal))
}

/// Whether `said` says the machine refused root `run0` into the person, in
/// the words of a refusal -- where it did not, `run0-ada` says its mask as
/// every other start does, or is named as not run.
pub(crate) fn run0_refused(said: &str) -> bool {
    said.lines().any(|line| {
        line.strip_prefix(&format!("unrun {RUN0} "))
            .is_some_and(a_refusal)
    })
}

/// OpenSSH's own processes, which run as the person who logged in but are
/// no program of theirs: they relay, and make nothing. Said, and judged by
/// nothing: the person's shell they start is.
const OPENSSH_S: [&str; 2] = ["sshd-session", "sshd-auth"];

/// Each start in `said` -- what [`in_an_ssh_login`] and [`root_s_report`] said --
/// whose program was given another mask than the person's, or made a file
/// or a directory with a bit for the group or for others, and each entry of
/// a home with such a bit: named, with what it said.
pub(crate) fn unmasked(said: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in said.lines() {
        let Some((kind, rest)) = line.split_once(' ') else {
            continue;
        };
        match (kind, rest.splitn(3, ' ').collect::<Vec<_>>().as_slice()) {
            ("umask", [start, mask]) if *mask != PERSON_UMASK => {
                found.push(format!("{start}: umask {mask}"));
            }
            ("made", [start, mode, path]) if open_to_others(mode) => {
                found.push(format!("{start}: {path} made {mode}"));
            }
            ("process", [start, _, _]) => {
                // The name between the start and the mask may hold spaces.
                let (named, mask) = rest.rsplit_once(' ').unwrap_or((rest, ""));
                let name = named.split_once(' ').map_or("", |(_, name)| name);
                if mask != PERSON_UMASK && !OPENSSH_S.contains(&name) {
                    found.push(format!("{start}: process {name} umask {mask}"));
                }
            }
            ("entry", [mode, ..]) => {
                let path = rest.split_once(' ').map_or("", |(_, path)| path);
                found.push(format!("a home: {path} {mode}"));
            }
            ("unrun", [start]) => found.push(format!("{start}: not run")),
            ("unrun", [start, ..]) => {
                let words = rest
                    .split_once(' ')
                    .map_or("", |(_, words)| words)
                    .trim_end();
                if !(*start == RUN0 && a_refusal(words)) {
                    found.push(format!("{start}: not run: {words}"));
                }
            }
            _ => {}
        }
    }
    found
}

/// Whether the octal `mode` gives the group or others anything: an
/// unreadable mode counts as one that does.
fn open_to_others(mode: &str) -> bool {
    u32::from_str_radix(mode, 8)
        .ok()
        .is_none_or(|mode| mode & 0o077 != 0)
}

/// What `said` says of each start: `<start> <what>`, for a mask
/// (`umask`), a directory and a file made (`made`) and a process whose
/// program is named (`process <name>`), so that a start that said nothing
/// is seen missing.
pub(crate) fn starts_that_said(said: &str) -> BTreeSet<String> {
    said.lines()
        .filter_map(|line| {
            let (kind, rest) = line.split_once(' ')?;
            let (start, rest) = rest.split_once(' ')?;
            match kind {
                "umask" | "made" => Some(format!("{start} {kind}")),
                "process" => {
                    let (name, _) = rest.rsplit_once(' ')?;
                    Some(format!("{start} process {name}"))
                }
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{run0_refused, starts_that_said, unmasked};

    /// Verifies: REQ-PERM-295. Technique: equivalence partitioning of each
    /// kind of line -- a mask the person's and another, a mode with no bit
    /// for the group or others and one with, a name and a path that hold a
    /// space, an entry of a home, OpenSSH's own process, a start not run,
    /// a rise back to the person by `run0`, one the machine refused and one
    /// that broke, an unread mode, lines said for the report alone, and a line of neither
    /// kind. Oracle: umask(2) and the decision's "no bit for group
    /// or others".
    #[test]
    fn each_start_without_the_person_s_mask_is_named_with_what_it_said() {
        let said = "umask ssh-ada 0077\n\
                    umask ssh-eve 0002\n\
                    made ssh-ada 700 /home/ada/made-by-ssh-ada\n\
                    made ssh-ada 600 /home/ada/made-by-ssh-ada/file\n\
                    made ssh-eve 664 /home/eve/made-by-ssh-eve/file\n\
                    made ssh-eve 6x4 /home/eve/odd\n\
                    process session-ada atomos-shell 0077\n\
                    process session-ada systemd 0007\n\
                    process session-ada Web Content 0022\n\
                    process ssh-eve sshd-session 0022\n\
                    entry 775 /home/ada/.cache/gstreamer-1.0\n\
                    entry 664 /home/ada/a plan.txt\n\
                    made session-ada 644 /home/ada/My Documents\n\
                    unrun service-ada\n\
                    root umask 0022\n\
                    umask run0-ada 0022\n\
                    Warning: a line of neither kind\n";
        assert_eq!(
            unmasked(said),
            [
                "ssh-eve: umask 0002",
                "ssh-eve: /home/eve/made-by-ssh-eve/file made 664",
                "ssh-eve: /home/eve/odd made 6x4",
                "session-ada: process systemd umask 0007",
                "session-ada: process Web Content umask 0022",
                "a home: /home/ada/.cache/gstreamer-1.0 775",
                "a home: /home/ada/a plan.txt 664",
                "session-ada: /home/ada/My Documents made 644",
                "service-ada: not run",
                "run0-ada: umask 0022",
            ]
        );
        // A rise back to the person the machine refused root, in a
        // refusal's words: said, no start of the person's, judged by
        // nothing.
        let refused = "unrun run0-ada 1 Failed to start transient service unit: Access denied \n";
        assert!(run0_refused(refused));
        assert_eq!(unmasked(refused), Vec::<String>::new());
        assert!(!run0_refused(said));
        // One that broke -- no run0 in the image, a timeout, a session that
        // failed to open -- is named with what it said, and is no refusal.
        let broke = "unrun run0-ada 127 timeout: failed to run command 'run0': No such file or directory \n\
                     unrun run0-ada 124 \n\
                     unrun run0-ada 1 PAM session failed: Module is unknown \n";
        assert!(!run0_refused(broke));
        assert_eq!(
            unmasked(broke),
            [
                "run0-ada: not run: 127 timeout: failed to run command 'run0': No such file or directory",
                "run0-ada: not run: 124",
                "run0-ada: not run: 1 PAM session failed: Module is unknown",
            ]
        );
        // Another start in a refusal's words is named all the same.
        assert_eq!(
            unmasked("unrun service-ada 1 Access denied\n"),
            ["service-ada: not run: 1 Access denied"]
        );
        assert_eq!(
            unmasked("umask ssh-ada 0077\nmade ssh-ada 600 /f\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            starts_that_said(said).into_iter().collect::<Vec<_>>(),
            [
                "run0-ada umask",
                "session-ada made",
                "session-ada process Web Content",
                "session-ada process atomos-shell",
                "session-ada process systemd",
                "ssh-ada made",
                "ssh-ada umask",
                "ssh-eve made",
                "ssh-eve process sshd-session",
                "ssh-eve umask",
            ]
        );
    }
}
