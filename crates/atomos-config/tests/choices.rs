// SPDX-License-Identifier: Apache-2.0

//! Every choice written where it applies (Q-518, decision 0100, rules.md
//! D7): read as `atomos validate` reads a project, never through the tests'
//! helper that writes what a test leaves out. Every choice missing is
//! refused at once, each with the line to copy, after which line of which
//! file, what atomos recommends and why, and the command that will write
//! it; a choice written where it does not apply is refused at its line; and
//! the lines a refusal proposes, pasted where it says, are a project that
//! validates.

use std::fmt::Write as _;

use atomos_config::choices::Missing;
use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::registry::{Absence, File, Kind, registry};
use atomos_config::warnings::CHOICE_NOT_WRITTEN;

/// Every machine of the project `project_source`, each read from its text
/// in `machines`, in the project's order, and assembled as `validate` does.
fn validated(project_source: &str, machines: &[&str]) -> Result<Vec<Config>, Error> {
    let read = project::read(project::FILE, project_source)?;
    let mut files = Vec::new();
    for (entry, text) in read.machines.iter().zip(machines) {
        files.push((entry, entry.file(), project::image(&entry.file(), text)?));
    }
    Ok(project::assemble_every(&read, project::FILE, files)?
        .into_iter()
        .map(|(_, _, config)| config)
        .collect())
}

/// What is missing, where every choice that is is refused at once.
fn missing_of(project_source: &str, machines: &[&str]) -> Vec<Missing> {
    match validated(project_source, machines) {
        Err(Error::Unwritten(unwritten)) => unwritten.missing,
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(_) => panic!("every choice taken as written"),
    }
}

/// The fields missing, `file: field`, in the order they are said.
fn fields_missing(missing: &[Missing]) -> Vec<String> {
    missing
        .iter()
        .map(|missing| format!("{}: {}", missing.path, missing.field))
        .collect()
}

/// The refusal of a field written where it does not apply.
fn refused_where_it_does_not_apply(
    project_source: &str,
    machines: &[&str],
) -> atomos_config::error::Invalid {
    match validated(project_source, machines) {
        Err(Error::Invalid(invalid)) => *invalid,
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(_) => panic!("taken"),
    }
}

/// `files` -- the project's text and each machine's, by its file's name --
/// with every line `missing` proposes pasted after the line it says, as a
/// person copying the refusal would, a count it asks for written in.
fn pasted(mut files: Vec<(String, String)>, missing: &[Missing]) -> Vec<(String, String)> {
    let mut by: Vec<&Missing> = missing.iter().collect();
    // The last line first, so that the lines before stay where they are;
    // two after one line in the order they are said.
    by.sort_by_key(|missing| std::cmp::Reverse((missing.path.clone(), missing.after)));
    let mut grouped: Vec<(String, u64, Option<u64>, Vec<&str>)> = Vec::new();
    for missing in by {
        match grouped.last_mut() {
            Some((path, after, None, texts))
                if *path == missing.path
                    && *after == missing.after
                    && missing.replaces.is_none() =>
            {
                texts.insert(0, &missing.text);
            }
            _ => grouped.push((
                missing.path.clone(),
                missing.after,
                missing.replaces,
                vec![&missing.text],
            )),
        }
    }
    for (path, after, replaces, texts) in grouped {
        let (_, text) = files
            .iter_mut()
            .find(|(name, _)| *name == path)
            .unwrap_or_else(|| panic!("no file {path}"));
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let at = usize::try_from(after).expect("a line").min(lines.len());
        // A count only the project knows, proposed as a placeholder: written
        // in as a person writes their own -- and so the organisation and
        // the title (Q-504).
        let added: Vec<String> = texts
            .iter()
            .flat_map(|text| text.lines().map(str::to_owned))
            .map(|line| {
                line.replace(atomos_config::choices::COUNT, "12")
                    .replace(atomos_config::choices::ORGANISATION, "Example Studio")
                    .replace(atomos_config::choices::TITLE, "The office's machines")
            })
            .collect();
        // The lines of a list the choice extends: it is written anew in
        // their place.
        let replaced = match replaces {
            Some(last) => at - 1..usize::try_from(last).expect("a line").min(lines.len()),
            None => at..at,
        };
        lines.splice(replaced, added);
        *text = lines.join("\n") + "\n";
    }
    files
}

/// The office: a router that provides the staff's network and goes out by
/// the provider's, resolving upstream and forwarding; a file server whose
/// two pools hold the site's backups and its own state; a laptop with a
/// person's account; and a `WireGuard` network for one peer.
const OFFICE: &str = "\
name: office
domain: office.example.com
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
  - name: vpn
    range: 10.99.0.0/24
    vpn:
      peers:
        - name: phone
          address: 10.99.0.2
          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
  - name: laptop
    instances: one
";

const GW: &str = "\
networks:
  - network: uplink
  - network: lan
    role: provider
  - network: vpn
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
firewall:
  routes:
    - from: lan
      to: uplink
";

const FILES: &str = "\
networks:
  - network: lan
pools:
  - name: tank
    disks: 2
    holds: [backups]
    datasets:
      - name: backups
        path: /srv/backups
  - name: data
    disks: 2
    datasets:
      - name: srv
        path: /srv/data
vault:
  unlock: passphrase
";

const LAPTOP: &str = "\
networks:
  - network: lan
users:
  - name: ada
    service: false
";

#[test]
fn every_choice_missing_is_refused_at_once() {
    let missing = missing_of(OFFICE, &[GW, FILES, LAPTOP]);
    assert_eq!(
        fields_missing(&missing),
        [
            "atomos.project.yaml: organisation",
            "atomos.project.yaml: title",
            "atomos.project.yaml: language",
            "atomos.project.yaml: sites",
            "atomos.project.yaml: retention",
            "atomos.project.yaml: time.servers",
            "atomos.project.yaml: threats",
            "atomos.project.yaml: networks.vpn.peers.tunnel",
            "atomos.project.yaml: backup",
            "atomos.project.yaml: plane",
            "gw.atomos.yaml: target",
            "gw.atomos.yaml: keyboard",
            "gw.atomos.yaml: locale",
            "files.atomos.yaml: target",
            "files.atomos.yaml: keyboard",
            "files.atomos.yaml: locale",
            "files.atomos.yaml: file_cache",
            "files.atomos.yaml: pools.holds",
            "laptop.atomos.yaml: target",
            "laptop.atomos.yaml: keyboard",
            "laptop.atomos.yaml: locale",
            "laptop.atomos.yaml: sleep",
            "laptop.atomos.yaml: users.shell",
        ]
    );
    // Neither the router nor the file server is asked whether it sleeps:
    // each provides something, and never does.
    assert!(
        !fields_missing(&missing)
            .iter()
            .any(|field| field == "gw.atomos.yaml: sleep")
    );
    // The state goes on the pool that holds nothing else, after its name.
    let state = missing
        .iter()
        .find(|missing| missing.field == "pools.holds")
        .expect("the state's pool");
    assert_eq!(state.after, 10, "{state:?}");
    assert_eq!(
        state.text,
        "    holds: [state]  # the journal, the device vault, what its services keep"
    );
    assert_eq!(state.recommended.as_deref(), Some("state, on data"));
    assert_eq!(
        state.command,
        "atomos machine set files pools.data.holds=[state]"
    );
    // A person's shell after the account's name, at its keys' indentation.
    let shell = missing.last().expect("the shell");
    assert_eq!(
        (shell.after, shell.text.as_str()),
        (4, "    shell: /bin/bash  # the login shell of the person")
    );
}

/// What the schema registry's description of `missing`'s field does not
/// say of its refusal, with the field's path: that no path of the registry
/// is the field; else, of the description, a choice's absence that is no
/// choice not written, any other kind's that does not say `atomos validate`
/// refuses it missing, or a recommended value other than the one the
/// refusal proposes. Nothing where the description says the refusal.
fn unsaid_of(missing: &Missing) -> Option<String> {
    let file = if missing.path == project::FILE {
        File::Project
    } else {
        File::Image
    };
    let Some(path) = registry()
        .paths(file)
        .into_iter()
        .find(|path| path.path == missing.field)
    else {
        return Some(format!(
            "{}: {}: no path of the registry",
            file.word(),
            missing.field
        ));
    };
    let field = path.field;
    let absence = field.absence.to_string();
    let said = match field.kind {
        Kind::Choice => matches!(field.absence, Absence::Unwritten(_)),
        _ => {
            matches!(field.absence, Absence::Unwritten(_))
                || absence.starts_with("choice-not-written")
                || absence.contains("`atomos validate` refuses")
        }
    };
    let recommended = field.recommend.map(|recommend| recommend());
    let agreed = match (&recommended, &missing.recommended) {
        (Some(described), Some(proposed)) => described == proposed,
        _ => true,
    };
    (!said || !agreed).then(|| {
        format!(
            "{}: {}: said refused {said}, recommends {recommended:?} where the refusal \
             proposes {:?}",
            file.word(),
            missing.field,
            missing.recommended
        )
    })
}

/// Verifies: S-CLASS-11, S-CLASS-7. Technique: exhaustive. Oracle: the
/// reader's own refusal.
///
/// Every field `atomos validate` refuses missing in a project that writes
/// no choice is a path of the schema registry, described as refused
/// missing -- a choice not written, or a fact or a block whose absence says
/// so -- and, where its description recommends a value, the value the
/// refusal proposes: the field table and an editor's JSON Schema say what
/// the reader does.
#[test]
fn each_field_refused_missing_is_described_as_refused_with_what_it_proposes() {
    let missing = missing_of(OFFICE, &[GW, FILES, LAPTOP]);
    let unsaid: Vec<String> = missing.iter().filter_map(unsaid_of).collect();
    assert_eq!(unsaid, Vec::<String>::new());
}

/// Verifies: S-CLASS-11. Technique: partition. Oracle: specification.
///
/// The breakers of the check above, each a refusal its field's description
/// does not say -- a field no path of the registry is, a choice refused
/// missing that recommends another value than its description, and a fact
/// the registry describes as absent without a refusal -- and its passers: a
/// choice proposed as its description recommends, and one whose refusal
/// proposes nothing.
#[test]
fn a_refusal_its_field_s_description_does_not_say_is_found() {
    let refusal = |path: &str, field: &str, recommended: Option<&str>| Missing {
        path: path.to_owned(),
        field: field.to_owned(),
        after: 1,
        replaces: None,
        text: String::new(),
        recommended: recommended.map(str::to_owned),
        why: String::new(),
        command: String::new(),
        fill: atomos_config::choices::Fill::Organisation,
    };
    assert_eq!(
        unsaid_of(&refusal(project::FILE, "no_such_field", None)),
        Some("project: no_such_field: no path of the registry".to_owned())
    );
    assert_eq!(
        unsaid_of(&refusal("gw.atomos.yaml", "keyboard", Some("dvorak"))),
        Some(
            "image: keyboard: said refused true, recommends Some(\"us\") where the refusal \
             proposes Some(\"dvorak\")"
                .to_owned()
        )
    );
    assert_eq!(
        unsaid_of(&refusal(project::FILE, "domain", None)),
        Some(
            "project: domain: said refused false, recommends None where the refusal proposes \
             None"
                .to_owned()
        )
    );
    assert_eq!(
        unsaid_of(&refusal("gw.atomos.yaml", "keyboard", Some("us"))),
        None
    );
    assert_eq!(unsaid_of(&refusal(project::FILE, "language", None)), None);
}

#[test]
fn the_refusal_says_each_line_where_it_goes_and_why_and_the_command() {
    let error = validated(OFFICE, &[GW, FILES, LAPTOP]).expect_err("refused");
    assert_eq!(error.field(), "organisation");
    let said = error.to_string();
    for line in [
        // The project's metadata first (Q-504): the facts only the project
        // knows, with nothing recommended, and the language.
        "atomos.project.yaml: `organisation` is not written",
        "  | organisation: <organisation>  # the organisation the project is of, as it names \
         itself",
        // A fact, and no choice: said as one (rules.md, S-CLASS-9).
        "  = a fact atomos cannot know is written, never assumed (rules.md, D4); nothing is \
         recommended here: the organisation a project is of is a fact only the project knows",
        "  = or run, once the assistant is built (M3.61):\n      atomos project set \
         organisation=<organisation>",
        "atomos.project.yaml: `title` is not written",
        "atomos.project.yaml: `language` is not written",
        "  | language: en  # the organisation's language, a BCP 47 tag: its documents'",
        "  = every choice is written where it applies (rules.md, D7); en is recommended: the \
         language the release document's first page is written in",
        "atomos.project.yaml: `sites` is not written",
        " --> atomos.project.yaml, after line 23",
        "  | sites:",
        "  |   - name: office",
        // What the reason says of the zone is what is built: `atomos init`
        // writes UTC, and reads no zone of its computer (decision 0100's
        // recommendation, not built).
        "  = every choice is written where it applies (rules.md, D7); a site, office, on UTC is \
         recommended: every machine is at a site, whose zone its clock keeps: the zone of the \
         place the machines stand in, and UTC for a cloud project's -- and how many people",
        "  = or run, once the assistant is built (M3.61):\n      atomos site create office --set \
         timezone=UTC",
        "gw.atomos.yaml: `target` is not written",
        " --> gw.atomos.yaml, after line 14",
        "  | target: installation  # installed on the machine's own disks; vm for a virtual \
         machine",
        "  = or run, once the assistant is built (M3.61):\n      atomos machine set gw \
         target=installation",
        // The keyboard's reason, whole: `atomos init` writes `us`, and
        // reads no layout of its computer (decision 0100's recommendation,
        // not built).
        "us is recommended: the layout of the keyboard at the machine's console, where a \
         recovery passphrase is typed\n",
        "atomos.project.yaml: `retention` is not written",
        "  | retention:",
        "  |   security_evidence: 90d  # the journal, incidents, the audit: attacks surface late \
         (BSI)",
        // The backups' period beside the classes (evening item 15.3), a
        // pool of the file server holding its site's backups.
        "  |   backups: 90d  # how far back a restore reaches",
        "  = or run, once the assistant is built (M3.61):\n      atomos project set \
         retention.security_evidence=90d retention.backups=90d\n",
        "  | threats:",
        "  |   - feed: feodo  # abuse.ch Feodo Tracker, CC0:",
        "  | backup:",
        "  |   every: 1d  # the most data a loss may cost\n",
        "  = or run, once the assistant is built (M3.61):\n      atomos project set \
         backup.every=1d\n",
        // The plane on the machine the placement model puts it on: not the
        // router on the perimeter, not the laptop someone works at.
        "atomos.project.yaml: `plane` is not written",
        "  | plane: files  # where the atomos Management Plane runs, whole",
        "  = or run, once the assistant is built (M3.61):\n      atomos project set plane=files",
    ] {
        assert!(said.contains(line), "{line:?} not in:\n{said}");
    }
    // Each one once, apart by a blank line, each a diagnostic of its own
    // said under its entry's label.
    assert_eq!(said.matches("` is not written\n").count(), 23, "{said}");
    let diagnostics = error.diagnostics();
    assert_eq!(diagnostics.len(), 23);
    assert!(
        diagnostics
            .iter()
            .all(|said| said.entry.id == CHOICE_NOT_WRITTEN.id
                && said.message.contains("is not written"))
    );
    // A file with nothing in it takes its lines at its start.
    let empty = missing_of(
        "name: solo\norganisation: Example Studio\ntitle: The studio's machines\nlanguage: en\nsites:\n  - name: here\n    timezone: UTC\n    people: 1\nretention:\n  security_evidence: 90d\nmachines:\n  - name: solo\n    instances: one\n",
        &[""],
    );
    assert!(
        empty[0]
            .to_string()
            .contains(" --> solo.atomos.yaml, at its start"),
        "{}",
        empty[0]
    );
}

/// A writer that takes `room` bytes and refuses the write after them.
struct Bounded {
    room: usize,
}

impl std::fmt::Write for Bounded {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.room = self.room.checked_sub(text.len()).ok_or(std::fmt::Error)?;
        Ok(())
    }
}

#[test]
fn a_choice_nothing_is_recommended_for_says_so_and_the_refusal_stops_at_a_failed_write() {
    use std::fmt::Write as _;
    // Versions pushed where the project runs no network the machine is on:
    // nothing is recommended, and the refusal says so and why.
    let unrecommended = Missing {
        path: "gw.atomos.yaml".to_owned(),
        field: "updates.reachable_from".to_owned(),
        after: 3,
        replaces: None,
        text: "updates: { reachable_from: [] }".to_owned(),
        recommended: None,
        why: "name such a network, or write []".to_owned(),
        command: "atomos machine set gw updates.reachable_from=[]".to_owned(),
        fill: atomos_config::choices::Fill::Updates(0, Vec::new()),
    };
    let said = unrecommended.to_string();
    assert!(
        said.contains(
            "  = every choice is written where it applies (rules.md, D7); nothing is \
             recommended here: name such a network, or write []\n"
        ),
        "{said}"
    );
    // A line that extends a list written there says it takes its place
    // (REQ-PLANE-27): where it goes is those lines, not after them.
    let extending = Missing {
        replaces: Some(3),
        ..unrecommended.clone()
    };
    assert!(
        extending
            .to_string()
            .contains(" --> gw.atomos.yaml, in place of line 3\n"),
        "{extending}"
    );
    let extending = Missing {
        replaces: Some(5),
        ..unrecommended.clone()
    };
    assert!(
        extending
            .to_string()
            .contains(" --> gw.atomos.yaml, in place of lines 3 to 5\n"),
        "{extending}"
    );
    // Written to what takes only so much, it stops at the first write
    // refused, whichever that is, and says it failed.
    let recommended = Missing {
        recommended: Some("[lan]".to_owned()),
        ..unrecommended.clone()
    };
    for one in [unrecommended, recommended] {
        let whole = one.to_string().len();
        for room in 0..whole {
            assert_eq!(
                write!(Bounded { room }, "{one}"),
                Err(std::fmt::Error),
                "{room}"
            );
        }
        assert_eq!(write!(Bounded { room: whole }, "{one}"), Ok(()));
    }
}

#[test]
fn every_line_the_refusal_proposes_pasted_where_it_says_validates() {
    let files = vec![
        (project::FILE.to_owned(), OFFICE.to_owned()),
        ("gw.atomos.yaml".to_owned(), GW.to_owned()),
        ("files.atomos.yaml".to_owned(), FILES.to_owned()),
        ("laptop.atomos.yaml".to_owned(), LAPTOP.to_owned()),
    ];
    let missing = missing_of(OFFICE, &[GW, FILES, LAPTOP]);
    let written = pasted(files, &missing);
    let texts: Vec<&str> = written[1..].iter().map(|(_, text)| text.as_str()).collect();
    let machines = validated(&written[0].1, &texts)
        .unwrap_or_else(|error| panic!("{}\n{written:#?}", atomos_error::said(&error)));
    // What each recommendation is, taken as written.
    let [gw, files, laptop] = &machines[..] else {
        panic!("three machines");
    };
    assert_eq!(gw.target.value, atomos_config::schema::Target::Installation);
    assert_eq!(gw.keyboard.value, "us");
    assert_eq!(gw.locale.value, "C.UTF-8");
    assert_eq!(gw.journal_keeps(), 90);
    assert_eq!(gw.timezone.value, "UTC");
    assert!(gw.sleep.is_none() && laptop.may_sleep());
    assert_eq!(files.file_cache_percent(), Some(50));
    assert_eq!(
        files.state_holder().map(|pool| pool.name.value.as_str()),
        Some("data")
    );
    assert_eq!(laptop.users[0].login_shell(), "/bin/bash");
    let feeds: Vec<&str> = gw
        .threats
        .iter()
        .flat_map(|threats| &threats.value)
        .filter_map(|threat| threat.feed.as_ref().map(|feed| feed.value.as_str()))
        .collect();
    assert_eq!(feeds, ["feodo", "drop"]);
    let servers: Vec<&str> = gw
        .time
        .iter()
        .flat_map(|time| &time.value.servers)
        .map(|server| server.value.as_str())
        .collect();
    assert_eq!(servers, atomos_config::choices::TIME_SERVERS);
    // And nothing a recommendation writes raises a warning (D6).
    for config in &machines {
        let warned: Vec<String> = atomos_config::caveats::derive(config)
            .iter()
            .map(|warning| warning.id().to_owned())
            .filter(|id| ["threat-feed-left-out", "dns-in-the-clear"].contains(&id.as_str()))
            .collect();
        assert!(warned.is_empty(), "{warned:?}");
    }
}

/// Verifies: REQ-CONFIG-728, REQ-CONFIG-104. Technique: property. Oracle: round trip.
///
/// M3.56's property for the backups' days in their homes: the office with
/// every proposed line pasted, one of the backup's lines taken out again --
/// the backups' period, or the `backup` block whole -- is refused for that
/// one choice alone, and its proposal pasted where it says gives the file
/// back: byte for byte where the line goes back beneath its block, line
/// for line where the block goes at the file's end.
#[test]
fn a_backup_s_day_taken_out_of_a_valid_project_is_asked_alone_and_its_line_restores_it() {
    let files = vec![
        (project::FILE.to_owned(), OFFICE.to_owned()),
        ("gw.atomos.yaml".to_owned(), GW.to_owned()),
        ("files.atomos.yaml".to_owned(), FILES.to_owned()),
        ("laptop.atomos.yaml".to_owned(), LAPTOP.to_owned()),
    ];
    let missing = missing_of(OFFICE, &[GW, FILES, LAPTOP]);
    let written = pasted(files, &missing);
    let whole = written[0].1.clone();
    let machines: Vec<&str> = written[1..].iter().map(|(_, text)| text.as_str()).collect();
    for (taken, field) in [
        (
            "  backups: 90d  # how far back a restore reaches\n",
            "retention.backups",
        ),
        (
            "backup:\n  every: 1d  # the most data a loss may cost\n",
            "backup",
        ),
    ] {
        assert!(whole.contains(taken), "{taken} not in {whole}");
        let without = whole.replacen(taken, "", 1);
        let asked = missing_of(&without, &machines);
        let fields: Vec<&str> = asked.iter().map(|missing| missing.field.as_str()).collect();
        assert_eq!(fields, [field], "{without}");
        let again = pasted(vec![(project::FILE.to_owned(), without)], &asked);
        let again = &again[0].1;
        // The backups' line goes back where it stood; the block whole goes
        // at the file's end, after what was proposed after it before: the
        // same lines, and taken as the file they came from is.
        if field == "retention.backups" {
            assert_eq!(*again, whole);
        }
        let lines = |text: &str| {
            let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
            lines.sort();
            lines
        };
        assert_eq!(lines(again), lines(&whole), "{field}");
        let read = validated(again, &machines)
            .unwrap_or_else(|error| panic!("{}\n{again}", atomos_error::said(&error)));
        let backup = read[1].backup.as_ref().expect("backed up");
        assert_eq!((backup.schedule.days(), backup.keep), (1, 90), "{field}");
    }
}

/// Verifies: REQ-CONFIG-728, REQ-CONFIG-104, S-CLASS-7. Technique: decision-table. Oracle: specification.
///
/// The owner's answer of 2026-12-22 to evening item 15.3 (the backups' days
/// in the project's `retention`), D7: a table over `backup` and the
/// backups' period, each written or not, and a pool that holds backups or
/// none -- decision 0100's refusal of a missing choice, one line for each.
#[test]
fn a_backup_s_days_are_asked_each_in_its_home_where_the_other_is_written() {
    let with = |blocks: &str| OFFICE.replace("machines:\n", &format!("{blocks}machines:\n"));
    let asked = |blocks: &str| -> Vec<Missing> {
        missing_of(&with(blocks), &[GW, FILES, LAPTOP])
            .into_iter()
            .filter(|missing| missing.field.contains("backup"))
            .collect()
    };
    // The retention written without the backups' period: its line beneath
    // the block's own, and `backup` whole.
    let evidence = "retention:\n  security_evidence: 90d\n";
    let said = asked(evidence);
    let fields: Vec<&str> = said.iter().map(|missing| missing.field.as_str()).collect();
    assert_eq!(fields, ["retention.backups", "backup"]);
    let backups = &said[0];
    assert_eq!(
        (backups.after, backups.text.as_str()),
        (18, "  backups: 90d  # how far back a restore reaches")
    );
    assert_eq!(backups.recommended.as_deref(), Some("90d"));
    assert_eq!(backups.command, "atomos project set retention.backups=90d");
    let every = &said[1];
    assert_eq!(
        every.text,
        "backup:\n  every: 1d  # the most data a loss may cost"
    );
    assert_eq!(every.command, "atomos project set backup.every=1d");
    // The backups' period written: `backup` alone is asked.
    let said = asked(&format!("{evidence}  backups: 30d\n"));
    let fields: Vec<&str> = said.iter().map(|missing| missing.field.as_str()).collect();
    assert_eq!(fields, ["backup"]);
    // `backup` written: the retention, missing whole, is proposed with the
    // backups' line, and nothing of `backup`.
    let said = missing_of(&with("backup:\n  every: 1d\n"), &[GW, FILES, LAPTOP]);
    let retention = said
        .iter()
        .find(|missing| missing.field == "retention")
        .expect("the retention");
    assert!(
        retention
            .text
            .ends_with("\n  backups: 90d  # how far back a restore reaches"),
        "{}",
        retention.text
    );
    assert!(said.iter().all(|missing| missing.field != "backup"));
    // A class left out beneath the backups' period, the backup written:
    // the class alone is asked, beneath the line written last, as its
    // value -- the same as the backups' period alone.
    let said = missing_of(
        &with("backup:\n  every: 1d\nretention:\n  backups: 30d\n"),
        &[GW, FILES, LAPTOP],
    );
    let class: Vec<&Missing> = said
        .iter()
        .filter(|missing| missing.field.starts_with("retention") || missing.field == "backup")
        .collect();
    let [evidence] = class[..] else {
        panic!("one retention line asked: {class:?}");
    };
    assert_eq!(
        (
            evidence.field.as_str(),
            evidence.after,
            evidence.recommended.as_deref(),
            evidence.command.as_str()
        ),
        (
            "retention.security_evidence",
            20,
            Some("90d"),
            "atomos project set retention.security_evidence=90d"
        )
    );
    assert!(
        evidence.text.starts_with("  security_evidence: 90d  # "),
        "{}",
        evidence.text
    );
    // Where no pool holds backups, nothing is asked of them.
    let unheld = FILES.replace("    holds: [backups]\n", "");
    let none = missing_of(OFFICE, &[GW, &unheld, LAPTOP]);
    assert!(
        !fields_missing(&none)
            .iter()
            .any(|field| field.contains("backup")),
        "{none:?}"
    );
    assert!(
        none.iter()
            .filter(|missing| missing.field == "retention")
            .all(|missing| !missing.text.contains("backups")),
        "{none:?}"
    );
}

#[test]
fn time_is_asked_where_a_machine_reaches_the_internet() {
    let offline = "name: plant\nsites:\n  - name: here\n    timezone: UTC\n    people: 1\nretention:\n  security_evidence: 90d\nnetworks:\n  - name: floor\n    range: 10.0.0.0/24\n    internet: none\nmachines:\n  - name: m\n    instances: one\n";
    let machine = "networks:\n  - network: floor\n";
    assert!(
        !fields_missing(&missing_of(offline, &[machine]))
            .iter()
            .any(|field| field.contains("time"))
    );
    // A way out a machine says, or dials, is one.
    let attachment = "networks:\n  - network: floor\n    way_out: true\n";
    assert!(
        fields_missing(&missing_of(offline, &[attachment]))
            .iter()
            .any(|field| field.contains("time.servers")),
        "{attachment}"
    );
}

#[test]
fn a_choice_written_where_it_does_not_apply_is_refused_at_its_line() {
    let site = "sites:\n  - name: here\n    timezone: UTC\n    people: 1\nretention:\n  security_evidence: 90d\n";
    let solo = format!("name: solo\n{site}machines:\n  - name: solo\n    instances: one\n");
    // A file cache without a pool caches nothing.
    let cache = refused_where_it_does_not_apply(&solo, &["file_cache: 50%\n"]);
    assert_eq!(
        (cache.field.as_str(), cache.location.line),
        ("file_cache", 1)
    );
    // One pool holds the state, which follows.
    let one = "pools:\n  - name: data\n    disks: 2\n    holds: [state]\n    datasets:\n      - name: srv\n        path: /srv\n";
    // A file cache of all the memory is a limit OpenZFS ignores, where a
    // machine has a pool; 99 % is taken.
    let pooled = one.replace("    holds: [state]\n", "");
    let all = refused_where_it_does_not_apply(&solo, &[&format!("{pooled}file_cache: 100%\n")]);
    assert_eq!(
        (all.field.as_str(), all.location.line, all.found.as_str()),
        ("file_cache", 7, "file_cache: 100%")
    );
    assert!(all.remedy.contains("OpenZFS ignores"), "{all:?}");
    assert!(
        !matches!(
            validated(&solo, &[&format!("{pooled}file_cache: 99%\n")]),
            Err(Error::Invalid(invalid)) if invalid.field == "file_cache"
        ),
        "99 % is a limit OpenZFS keeps"
    );
    let state = refused_where_it_does_not_apply(&solo, &[one]);
    assert_eq!(
        (state.field.as_str(), state.location.line),
        ("pools.holds", 4)
    );
    // Two hold it, and the second is refused.
    let two = "pools:\n  - name: a\n    disks: 2\n    holds: [state]\n    datasets:\n      - name: x\n        path: /x\n  - name: b\n    disks: 2\n    holds: [state]\n    datasets:\n      - name: y\n        path: /y\n";
    let twice = refused_where_it_does_not_apply(&solo, &[two]);
    assert_eq!(
        (twice.field.as_str(), twice.location.line),
        ("pools.holds", 10)
    );
    // A machine that provides a service never sleeps: `sleep` is refused,
    // whichever word it writes, and the refusal quotes the line.
    for word in ["allowed", "never"] {
        let service = format!(
            "services:\n  - name: echo\n    package: socat\n    command: [/usr/bin/socat, \"TCP-LISTEN:8080\", \"EXEC:/usr/bin/cat\"]\nsleep: {word}\n"
        );
        let sleep = refused_where_it_does_not_apply(&solo, &[service.as_str()]);
        assert_eq!((sleep.field.as_str(), sleep.location.line), ("sleep", 5));
        assert_eq!(sleep.found, format!("sleep: {word}"));
        assert!(sleep.remedy.contains("never sleeps"), "{sleep:?}");
    }
    // Threat feeds no machine takes.
    let unfed = format!(
        "name: solo\n{site}threats:\n  - feed: feodo\nmachines:\n  - name: solo\n    instances: one\n"
    );
    let threats = refused_where_it_does_not_apply(&unfed, &[""]);
    assert_eq!(
        (threats.field.as_str(), threats.location.line),
        ("threats", 9)
    );
}

/// A machine with a desktop session that also provides a service gets the
/// rules of both, never a choice between them (D-20261223-0828): its person
/// has the desktop session, and the service keeps it up, so `sleep` is no
/// choice there -- not asked where it is left out, refused where written.
#[test]
fn a_desktop_session_beside_a_service_never_sleeps_and_is_not_asked_whether_it_does() {
    let site = "sites:\n  - name: here\n    timezone: UTC\n    people: 1\n";
    let solo = format!("name: solo\n{site}machines:\n  - name: solo\n    instances: one\n");
    let both = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\nservices:\n  - name: echo\n    package: socat\n    command: [/usr/bin/socat, \"TCP-LISTEN:8080\", \"EXEC:/usr/bin/cat\"]\n";
    let asked = fields_missing(&missing_of(&solo, &[both]));
    assert!(
        asked.contains(&"solo.atomos.yaml: keyboard".to_owned()),
        "{asked:?}"
    );
    assert_eq!(
        asked
            .iter()
            .filter(|field| field.ends_with(": sleep"))
            .count(),
        0,
        "{asked:?}"
    );
    let written = format!("{both}sleep: allowed\n");
    let sleep = refused_where_it_does_not_apply(&solo, &[written.as_str()]);
    assert_eq!((sleep.field.as_str(), sleep.location.line), ("sleep", 11));
    assert!(sleep.remedy.contains("never sleeps"), "{sleep:?}");
}

/// A listener others reach keeps the machine up (the coordinator, 2026-12-23,
/// on roleout's review: the known fact, never a role): a file share served
/// as a service, and SSH that lets in a person the machine does not hold a
/// desktop session for -- files over SFTP -- each make `sleep` no choice;
/// a machine with neither, and one whose SSH lets in only its own desktop
/// session's person and root, which administers it, is asked. Technique:
/// one machine of each class. Oracle: the ruling's text.
#[test]
fn a_share_or_ssh_served_to_others_keeps_a_machine_up_and_neither_leaves_sleep_its_choice() {
    let plant = "name: plant\nsites:\n  - name: here\n    timezone: UTC\n    people: 1\nnetworks:\n  - name: floor\n    range: 10.0.0.0/24\n    internet: none\nmachines:\n  - name: m\n    instances: one\n";
    let on = "networks:\n  - network: floor\n";
    let person =
        |name: &str| format!("  - name: {name}\n    service: false\n    shell: /bin/bash\n");
    let ssh = |users: &[&str]| {
        users.iter().fold(
            "ssh:\n  reachable_from: [floor]\n  users:\n".to_owned(),
            |mut block, user| {
                writeln!(
                    block,
                    "    - user: {user}\n      keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse {user}@desk"
                )
                .expect("a string takes a line");
                block
            },
        )
    };
    let share = format!(
        "{on}services:\n  - name: share\n    package: socat\n    command: [/usr/bin/socat, \"TCP-LISTEN:8080\", \"EXEC:/usr/bin/cat\"]\n"
    );
    let sftp = format!("{on}users:\n{}{}", person("lena"), ssh(&["lena"]));
    let own = format!(
        "{on}users:\n{}desktop:\n  users: [ada]\n{}",
        person("ada"),
        ssh(&["ada", "root"])
    );
    let asked = |machine: &str| {
        fields_missing(&missing_of(plant, &[machine]))
            .iter()
            .any(|field| field == "m.atomos.yaml: sleep")
    };
    assert!(!asked(&share), "{share}");
    assert!(!asked(&sftp), "{sftp}");
    assert!(asked(on), "{on}");
    assert!(asked(&own), "{own}");
    let written = format!("{sftp}sleep: allowed\n");
    let refused = refused_where_it_does_not_apply(plant, &[written.as_str()]);
    assert_eq!(refused.field, "sleep");
    assert!(
        refused
            .remedy
            .contains("its SSH lets lena in, a person it serves, so it never sleeps"),
        "{refused:?}"
    );
}

#[test]
fn each_removed_field_is_refused_at_its_line_with_what_follows_it() {
    let site = "sites:\n  - name: here\n    timezone: UTC\n    people: 1\nretention:\n  security_evidence: 90d\n";
    let project_with = |blocks: &str| {
        format!("name: solo\n{site}{blocks}machines:\n  - name: solo\n    instances: one\n")
    };
    let plain = project_with("");
    for (project_source, machine, field, line, says) in [
        (
            plain.clone(),
            "journal:\n  keep: 90d\n",
            "journal",
            1,
            "`retention: { security_evidence: 90d }` in atomos.project.yaml",
        ),
        (
            project_with("backup:\n  every: 1d\n  keep: 90d\n"),
            "",
            "backup.keep",
            10,
            "`retention: { backups: 90d }` in atomos.project.yaml",
        ),
        (
            plain.clone(),
            "dyndns:\n  address_from: https://ip.example.net\n  every: 5min\n",
            "dyndns.every",
            3,
            "every five minutes",
        ),
        (
            plain.clone(),
            "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n  feeds_key: vault:feeds\n",
            "dns.feeds_key",
            3,
            "`key:",
        ),
        (
            project_with("use: commercial\n"),
            "",
            "use",
            8,
            "write `threats`",
        ),
        (
            project_with("firewall:\n  threat_protection: false\n"),
            "",
            "firewall",
            8,
            "the firewall drops by",
        ),
        (
            project_with(&format!(
                "workloads:\n  - name: shop\n    image: registry.example.org/shop@sha256:{}\n    \
                 own_access: false\n",
                "0".repeat(64)
            )),
            "",
            "workloads.own_access",
            11,
            "nothing reads it before the per-service restore (roadmap M10.30, M10.31)",
        ),
    ] {
        // Refused as the file is read, at the key: no value of it is ever
        // taken.
        let Err(Error::Parse {
            location, message, ..
        }) = validated(&project_source, &[machine])
        else {
            panic!("{field} taken");
        };
        assert_eq!(location.map(|at| at.line), Some(line), "{field}: {message}");
        let key = field.rsplit('.').next().unwrap_or(field);
        assert!(
            message.contains(key) && message.contains(says),
            "{field}: {message}"
        );
    }
}

/// Verifies: S-FILE-2. Technique: scenario. Oracle: specification.
#[test]
fn the_resolver_s_block_written_in_the_project_is_refused_with_its_home() {
    // `dns` is each image's own resolver: the project's file takes no such
    // key, and its refusal, at the key's line, names the image file as its
    // home (decision 0282's layout).
    let site = "sites:\n  - name: here\n    timezone: UTC\n    people: 1\nretention:\n  security_evidence: 90d\n";
    let project_source = format!(
        "name: solo\n{site}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nmachines:\n  - name: \
         solo\n    instances: one\n"
    );
    let Err(Error::Parse {
        location, message, ..
    }) = validated(&project_source, &[""])
    else {
        panic!("the project's dns taken");
    };
    assert_eq!(location.map(|at| at.line), Some(8), "{message}");
    assert!(message.contains("unknown field `dns`"), "{message}");
    assert!(
        message.contains(atomos_config::layout::Home::Image.place()),
        "{message}"
    );
}

#[test]
fn a_bond_an_account_and_an_application_s_display_are_facts_written() {
    // A bond's mode is the switch's; an account is a person's or a
    // program's; what an application draws on is the program's.
    for (source, field) in [
        (
            "bonds:\n  - name: bond0\n    sockets: [pci-0000:00:10.0, pci-0000:00:11.0]\n",
            "mode",
        ),
        ("users:\n  - name: ada\n    shell: /bin/bash\n", "service"),
    ] {
        let Err(error) = project::image("solo.atomos.yaml", source) else {
            panic!("{field} not written, taken");
        };
        let said = atomos_error::said(&error);
        assert!(said.contains(field), "{field}: {said}");
    }
    let site = "sites:\n  - name: here\n    timezone: UTC\n    people: 1\nretention:\n  security_evidence: 90d\norganisation: Example Studio\ntitle: The studio's machines\nlanguage: en\n";
    let solo = format!("name: solo\n{site}machines:\n  - name: solo\n    instances: one\n");
    let chosen = "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n";
    let kiosk = format!(
        "{chosen}users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
         [/usr/bin/top, -b]\n"
    );
    let contradiction = match validated(&solo, &[&kiosk]) {
        Err(Error::Contradiction(contradiction)) => contradiction,
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(_) => panic!("an application whose display is not said, taken"),
    };
    assert_eq!(contradiction.primary.field, "kiosk.command");
    assert!(
        contradiction.remedy.contains("display: text"),
        "{contradiction:?}"
    );
    // Beside a page, what it is shown on follows, and written is refused.
    let page = format!(
        "{chosen}users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://intranet.example.com\n  display: graphical\n"
    );
    let Err(Error::Contradiction(contradiction)) = validated(&solo, &[&page]) else {
        panic!("a page's display, written, taken");
    };
    assert_eq!(contradiction.primary.field, "kiosk.display");
}

#[test]
fn two_pools_that_hold_backups_are_refused_as_two_hubs() {
    // Of two pools, each holding the backups -- the second the state
    // beside them, as a set holds both -- the second pool of one site's
    // backups is refused where it says so.
    // A machine that holds its site's backups is a hub, which makes the
    // project managed: the plane is written, on it.
    let solo = "name: solo\norganisation: Example organisation\ntitle: Example project\nlanguage: en\nsites:\n  - name: here\n    timezone: UTC\n    people: 1\nretention:\n  security_evidence: 90d\n  backups: 90d\nbackup: { every: \
                1d }\nmachines:\n  - name: solo\n    instances: one\nplane: solo\n";
    let chosen = "keyboard: us\nlocale: C.UTF-8\ntarget: \
                  installation\nfile_cache: 50%\nvault:\n  unlock: tpm\n";
    let pools = "pools:\n  - name: a\n    disks: 2\n    holds: [backups]\n  - name: b\n    disks: \
                 2\n    holds: [backups, state]\n";
    let hubs = refused_where_it_does_not_apply(solo, &[&format!("{chosen}{pools}")]);
    assert_eq!(
        (hubs.field.as_str(), hubs.location.line),
        ("pools.holds", 13),
        "{hubs:?}"
    );
    assert!(
        hubs.problem
            .contains("a second pool that holds the backups"),
        "{hubs:?}"
    );
}

#[test]
fn how_versions_reach_a_machine_is_refused_where_none_is_pushed_to_it() {
    // Decision 0098, amended by 0100: `updates` is a choice on a single
    // machine on a network of a project that pushes versions -- written
    // anywhere else it does nothing, and is refused, saying why.
    let site = "sites:\n  - name: here\n    timezone: UTC\n    people: 1\nretention:\n  security_evidence: 90d\n";
    let networks = "networks:\n  - name: lan\n    internet: none\n";
    let project = |instances: &str| {
        format!(
            "name: solo\n{site}{networks}machines:\n  - name: solo\n    instances: {instances}\n"
        )
    };
    let chosen = "keyboard: us\nlocale: C.UTF-8\nsleep: allowed\n";
    let on_lan = "networks:\n  - network: lan\n";
    for (instances, on, says) in [
        ("many", on_lan, "a class runs no receiver"),
        ("one", "", "on no network"),
        ("one", on_lan, "admits no administrator"),
    ] {
        for written in [
            "updates:\n  reachable_from: [lan]\n",
            "updates:\n  reachable_from: []\n",
        ] {
            let file = format!("{chosen}{on}{written}");
            let refused = refused_where_it_does_not_apply(&project(instances), &[&file]);
            assert_eq!(
                (refused.field.as_str(), refused.location.line),
                ("updates", 5 + u64::from(!on.is_empty()) * 2),
                "{instances}, {on:?}: {refused:?}"
            );
            assert!(refused.remedy.contains(says), "{refused:?}");
        }
    }
}

#[test]
fn a_site_s_headcount_is_proposed_as_a_placeholder_no_reader_takes_for_a_count() {
    // Decision 0154, amending 0084: how many people work from a site is a
    // fact only the project knows, and the line proposed for it names no
    // number a copy would make the count unread.
    let project_source = "name: solo\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: solo\n    \
         instances: one\n";
    let missing = missing_of(project_source, &[""]);
    let people = missing
        .iter()
        .find(|missing| missing.field == "sites.people")
        .expect("asked for");
    assert_eq!(
        people.text,
        "    people: <count>  # how many people work from the site"
    );
    // Copied as it is, the reader refuses it: a count is to be written.
    let copied = project_source.replace(
        "    timezone: UTC\n",
        &format!("    timezone: UTC\n{}\n", people.text),
    );
    assert!(project::read(project::FILE, &copied).is_err());
    // A test's project, its choices written for it, counts one.
    let at = tempfile::tempdir().expect("a directory");
    std::fs::write(at.path().join(project::FILE), project_source).expect("written");
    std::fs::write(at.path().join("solo.atomos.yaml"), "").expect("written");
    atomos_config::recommended::write(at.path()).expect("its choices written");
    let written = std::fs::read_to_string(at.path().join(project::FILE)).expect("read");
    assert!(
        written.contains("    people: 1  # how many people work from the site\n"),
        "{written}"
    );
}
