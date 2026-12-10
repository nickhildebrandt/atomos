// SPDX-License-Identifier: Apache-2.0

//! Reading the claims the build wrote.
//!
//! The format is written down in
//! [`docs/boot/testd.md`](../../../docs/boot/testd.md) and that document is
//! the specification: the build has its own writer, because §5 says the
//! programs that run on the target depend on nothing from the build side. So
//! the tests here are against the lines in that document rather than against
//! the other half.
//!
//! The parser is deliberately dumb. It knows about tabs, backslashes and the
//! first four fields; what the rest of a line means is
//! [`crate::answer`]'s business, so a kind this daemon has never heard of
//! arrives intact and is *reported* rather than dropped.

/// One claim, as far as reading it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    /// `<area>:<facet>`, the same string the build prints.
    pub(crate) id: String,
    /// Where it came from: `<field>:<line>`, or `<field>:-` for a default.
    pub(crate) origin: String,
    /// Whether it is about what the machine **does** -- level three or four --
    /// rather than about what is in a file, which a machine that is still
    /// settling has not changed its mind about.
    pub(crate) live: bool,
    /// What kind of check it is.
    pub(crate) kind: String,
    /// Its fields, in the order the format puts them.
    pub(crate) fields: Vec<String>,
}

impl Claim {
    /// Whether it is one of the operator's own tests (Q-186): asked once --
    /// and by the prober only when it is told to on its line, once the
    /// machine has answered for itself.
    pub(crate) fn operators(&self) -> bool {
        self.id.starts_with(OPERATORS)
    }
}

/// How the id of each of the operator's own tests begins.
const OPERATORS: &str = "tests:";

/// Why a line could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unreadable {
    /// Which line, counting from one.
    pub(crate) line: usize,
    /// What is wrong with it.
    pub(crate) why: String,
}

/// `claims` without those the run left out (Q-187): `ids`, a claim's id a
/// line, as `atomos test` hands them -- each neither asked nor answered,
/// which the run reports as left out.
pub(crate) fn leave_out(claims: &mut Vec<Claim>, ids: &str) {
    let left: Vec<&str> = ids.lines().collect();
    claims.retain(|claim| !left.contains(&claim.id.as_str()));
}

/// Every claim in the file, and every line that is not one.
///
/// A file with a bad line in it is still read: one claim nobody can parse is
/// not a reason to answer none of the others, and the bad line is reported
/// rather than skipped.
pub(crate) fn read(contents: &str) -> (Vec<Claim>, Vec<Unreadable>) {
    let mut claims = Vec::new();
    let mut unreadable = Vec::new();

    // At a newline and only there, which is the one character the writer ends
    // a line with: `lines` would also take a carriage return off the end, and
    // with it the last character of a field that ended in one.
    for (index, line) in contents.split('\n').enumerate() {
        let number = index + 1;
        if line.trim().is_empty() {
            continue;
        }
        match one(line) {
            Ok(claim) => claims.push(claim),
            Err(why) => unreadable.push(Unreadable { line: number, why }),
        }
    }
    (claims, unreadable)
}

/// One line.
fn one(line: &str) -> Result<Claim, String> {
    let fields: Vec<String> = line.split('\t').map(unescape).collect();
    let [id, level, origin, kind, rest @ ..] = &fields[..] else {
        return Err(format!(
            "{} field(s); a claim is an id, a level, an origin, a kind and what the kind needs",
            fields.len()
        ));
    };

    // A line with something else there is not a line the build wrote. How
    // much a claim proves is the build's to report; what is kept is whether it
    // is about a running machine, which is asked again while it settles.
    if !matches!(level.as_str(), "1" | "2" | "3" | "4") {
        return Err(format!("a level of {level:?}, which is not 1, 2, 3 or 4"));
    }

    Ok(Claim {
        id: id.clone(),
        // The operator's own tests are asked once (Q-186): one that holds
        // only on its third try is one that failed twice.
        live: matches!(level.as_str(), "3" | "4") && !id.starts_with(OPERATORS),
        origin: origin.clone(),
        kind: kind.clone(),
        fields: rest.to_vec(),
    })
}

/// One field, with the escapes taken back out.
///
/// A backslash before anything else is left as it is, both characters of it: a
/// field that arrived with an escape this side has never heard of is a field
/// somebody should see, not one to quietly change.
pub(crate) fn unescape(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut characters = field.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            out.push(character);
            continue;
        }
        match characters.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            // An escaped backslash, and a backslash at the very end of a
            // field: both are one backslash, and neither takes anything with
            // it.
            Some('\\') | None => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// The claim of `id` among `claims`.
pub(crate) fn by_id<'a>(claims: &'a [Claim], id: &str) -> Option<&'a Claim> {
    claims.iter().find(|claim| claim.id == id)
}

#[cfg(test)]
mod tests {
    use super::{Claim, leave_out, read};

    #[test]
    fn a_claim_left_out_is_its_id_and_no_other_that_begins_with_it() {
        let (mut claims, _) = read(
            "tests:the-page\t4\ttests.http:91\tfile-exists\t/a\n\
             tests:the-page-two\t4\ttests.http:95\tfile-exists\t/b\n\
             sites:audited/wiki/from/office\t3\tpods.port:82\tfile-exists\t/c\n",
        );
        leave_out(
            &mut claims,
            "tests:the-page\nsites:audited/wiki/from/office\n",
        );
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(ids, ["tests:the-page-two"]);
        leave_out(&mut claims, "");
        assert_eq!(claims.len(), 1, "nothing left out where none was handed");
    }

    /// The line the specification shows, read from it: a copy here would be
    /// a second specification, free to drift from the first.
    fn documented() -> &'static str {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .find(|line| line.starts_with("area:facet\t"))
            .expect("the specification shows an example line")
    }

    #[test]
    fn the_line_in_the_specification_reads_as_the_claim_it_describes() {
        let (claims, unreadable) = read(documented());
        assert!(unreadable.is_empty(), "{unreadable:?}");
        assert_eq!(
            claims,
            vec![Claim {
                id: "area:facet".to_owned(),
                live: false,
                origin: "system.hostname:17".to_owned(),
                kind: "file-contains".to_owned(),
                fields: vec!["/etc/hostname".to_owned(), "gw01".to_owned()],
            }]
        );
    }

    #[test]
    fn a_claim_about_what_the_machine_does_is_live_and_one_about_a_file_is_not() {
        let live = |level: &str| {
            read(&format!(
                "area:facet\t{level}\tsystem.hostname:17\tcommand-succeeds\ttrue"
            ))
            .0[0]
                .live
        };
        assert_eq!(["1", "2", "3", "4"].map(live), [false, false, true, true]);
        // But for the operator's own tests, which are asked once (Q-186).
        let (test, _) = read("tests:wiki\t3\ttests.unit:12\tcommand-succeeds\ttrue");
        assert!(!test[0].live);
    }

    #[test]
    fn a_command_keeps_its_whole_argument_vector() {
        let (claims, _) = read(
            "area:facet\t2\tsystem.hostname:17\tcommand-contains\tgw01.example\thostname\t--fqdn",
        );
        assert_eq!(
            claims[0].fields,
            ["gw01.example", "hostname", "--fqdn"],
            "however long it is"
        );
    }

    #[test]
    fn the_three_escapes_come_back_out() {
        let (claims, _) = read("i\t2\tf:-\tfile-equals\t/etc/x\ta\\tb\\nc\\\\d");
        assert_eq!(claims[0].fields[1], "a\tb\nc\\d");
    }

    #[test]
    fn an_escape_this_side_has_never_heard_of_arrives_as_it_was_written() {
        // Quietly turning `\q` into `q` would be this daemon editing a claim.
        let (claims, _) = read("i\t2\tf:-\tfile-equals\t/etc/x\ta\\qb");
        assert_eq!(claims[0].fields[1], "a\\qb");
    }

    #[test]
    fn a_claim_from_a_default_keeps_the_dash() {
        let (claims, _) = read("i\t2\tssh:-\tartefact\tuki");
        assert_eq!(claims[0].origin, "ssh:-");
    }

    #[test]
    fn a_line_that_is_not_a_claim_is_reported_rather_than_skipped() {
        let (claims, unreadable) = read("i\t2\tf:-\nsomething else entirely\n");
        assert_eq!(claims, Vec::new());
        assert_eq!(unreadable.len(), 2);
        assert_eq!(unreadable[0].line, 1);
        assert!(unreadable[0].why.contains("3 field(s)"), "{unreadable:?}");
        assert_eq!(unreadable[1].line, 2);
    }

    #[test]
    fn a_level_that_is_not_one_of_the_four_is_not_a_claim() {
        let (_, unreadable) = read("i\tnine\tf:-\tartefact\tuki");
        assert!(
            unreadable[0].why.contains("not 1, 2, 3 or 4"),
            "{unreadable:?}"
        );
    }

    #[test]
    fn blank_lines_are_nothing_at_all() {
        let (claims, unreadable) = read("\n\ni\t1\tf:-\tartefact\tuki\n\n");
        assert_eq!(claims.len(), 1);
        assert_eq!(unreadable, Vec::new());
    }

    #[test]
    fn a_field_that_ends_in_a_carriage_return_keeps_it() {
        // A file the configuration copies, saved on Windows and without a
        // final newline: its contents end in one, and so does the claim.
        let (claims, _) = read("i\t2\tf:-\tfile-equals\t/etc/motd\thello\r\n");
        assert_eq!(claims[0].fields[1], "hello\r");
    }

    mod properties {
        use proptest::prelude::*;

        use crate::claim::{Claim, read};

        /// A field as the build writes it, which is what `docs/boot/testd.md`
        /// says: a backslash, a tab and a newline escaped, and nothing else.
        fn written(field: &str) -> String {
            field
                .replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
        }

        /// A field: anything at all, or often the characters a line is made of.
        fn field() -> impl Strategy<Value = String> {
            prop_oneof![any::<String>(), "[a\\\\\t\n\r]{0,6}"]
        }

        proptest! {
            #[test]
            fn a_claim_written_the_way_the_specification_says_reads_back_as_itself(
                id in field(),
                level in 1u8..=4,
                origin in field(),
                kind in field(),
                fields in proptest::collection::vec(field(), 0..5),
            ) {
                let line = [&id, &level.to_string(), &origin, &kind]
                    .into_iter()
                    .chain(&fields)
                    .map(|field| written(field))
                    .collect::<Vec<_>>()
                    .join("\t");
                let (claims, unreadable) = read(&format!("{line}\n"));
                prop_assert!(unreadable.is_empty(), "{:?}", unreadable);
                prop_assert_eq!(claims, vec![Claim { id, live: level >= 3, origin, kind, fields }]);
            }

            #[test]
            fn every_line_is_a_claim_or_said_to_be_none(contents in any::<String>()) {
                let (claims, unreadable) = read(&contents);
                let lines = contents.split('\n').filter(|line| !line.trim().is_empty()).count();
                prop_assert_eq!(claims.len() + unreadable.len(), lines);
            }
        }
    }
}
