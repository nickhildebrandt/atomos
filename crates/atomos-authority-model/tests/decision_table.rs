// SPDX-License-Identifier: Apache-2.0

//! The authority's verdict judged whole: the build's classification and
//! the decision, each rule held to an answer written from the
//! specification (REQ-SEC-7, REQ-SEC-254, decision 0297 point 4 and its
//! amendments, polkit(8)), never from the code. One table crosses an
//! action checked with an action that implies it -- whether each grants
//! root, its implicit authorisation, a package's rule for it, a row that
//! classifies it -- and the subject and what is kept for it; the other
//! crosses one action's implicit authorisation in each standing with every
//! kind of package rule -- for a person, a declared group, a group the
//! project does not declare, the administrators -- and the standing it
//! asks, and every subject in every standing.

mod common;

use std::collections::BTreeSet;

use atomos_access::record::Source;
use atomos_authority_model::action::{Implicit, Standing};
use atomos_authority_model::decide::{
    Authenticates, Caller, Challenge, Checker, Outcome, Refusal, Subject, checker, decide,
};
use atomos_authority_model::rights::Ordinary;
use atomos_authority_model::subject::Details;
use atomos_authority_model::table::{Error, Sources, Table, compile};
use atomos_authority_model::temporary::Temporary;
use atomos_testkit::decision_table::{Condition, judge_by};

use common::{GROUP, PASSWD, bare, declared};

/// The action checked, where it grants nothing of root's.
const ORDINARY_TARGET: &str = "org.example.Table.target";

/// The action checked, where it grants root: a shell in a machine.
const ROOT_TARGET: &str = "org.freedesktop.machine1.shell";

/// The action that implies it, where it grants nothing of root's.
const ORDINARY_IMPLYING: &str = "org.example.Table.implying";

/// The action that implies it, where it grants root: a shell on the host.
const ROOT_IMPLYING: &str = "org.freedesktop.machine1.host-shell";

/// The implicit authorisations, in [`Implicit::ALL`]'s order.
const IMPLICIT: [&str; 6] = [
    "no",
    "yes",
    "auth_self",
    "auth_self_keep",
    "auth_admin",
    "auth_admin_keep",
];

/// A package's rule for the action checked: none, one for the person
/// `bob`, or one for the administrative group `sudo`, answering each
/// implicit authorisation.
const TARGET_RULES: [&str; 13] = [
    "none",
    "person:no",
    "person:yes",
    "person:auth_self",
    "person:auth_self_keep",
    "person:auth_admin",
    "person:auth_admin_keep",
    "administrators:no",
    "administrators:yes",
    "administrators:auth_self",
    "administrators:auth_self_keep",
    "administrators:auth_admin",
    "administrators:auth_admin_keep",
];

/// A package's rule for the implying action: none, or one for `bob`.
const IMPLYING_RULES: [&str; 7] = [
    "none",
    "person:no",
    "person:yes",
    "person:auth_self",
    "person:auth_self_keep",
    "person:auth_admin",
    "person:auth_admin_keep",
];

/// Who is checked: root, the administrator `ada`, the person `bob`, the
/// member `carol` of the declared group `example`, and `dave`, whom the
/// image's `/etc/group` puts in `sudo` and the signed list does not name.
const SUBJECTS: [&str; 5] = [
    "root",
    "administrator",
    "person",
    "member of example",
    "in sudo by /etc/group",
];

/// The implying table's conditions, those that make the table first -- so
/// that one table is compiled while only the subject and what is kept
/// change -- and the levels in the order the rules index them.
const IMPLYING_CONDITIONS: [Condition<'static>; 11] = [
    Condition {
        name: "target",
        levels: &["ordinary", "root-granting"],
    },
    Condition {
        name: "target implicit",
        levels: &IMPLICIT,
    },
    Condition {
        name: "target rule",
        levels: &TARGET_RULES,
    },
    Condition {
        name: "target row",
        levels: &["none", "ordinary"],
    },
    Condition {
        name: "implying",
        levels: &["absent", "ordinary", "root-granting"],
    },
    Condition {
        name: "implying implicit",
        levels: &IMPLICIT,
    },
    Condition {
        name: "implying rule",
        levels: &IMPLYING_RULES,
    },
    Condition {
        name: "implying row",
        levels: &["none", "ordinary"],
    },
    Condition {
        name: "subject",
        levels: &[SUBJECTS[0], SUBJECTS[1], SUBJECTS[2], SUBJECTS[4]],
    },
    Condition {
        name: "target kept",
        levels: &["no", "yes"],
    },
    Condition {
        name: "implying kept",
        levels: &["no", "yes"],
    },
];

/// The standings table's conditions, the table's first.
const STANDING_CONDITIONS: [Condition<'static>; 10] = [
    Condition {
        name: "action",
        levels: &["ordinary", "root-granting"],
    },
    Condition {
        name: "implicit",
        levels: &IMPLICIT,
    },
    Condition {
        name: "in",
        levels: &[
            "every standing",
            "no local session alone",
            "an inactive one alone",
            "the active one alone",
        ],
    },
    Condition {
        name: "rule for",
        levels: &[
            "nobody",
            "the person",
            "the declared group",
            "an undeclared group",
            "the administrators",
        ],
    },
    Condition {
        name: "rule answers",
        levels: &IMPLICIT,
    },
    Condition {
        name: "rule asks",
        levels: &["any session", "a local one", "the active one"],
    },
    Condition {
        name: "row",
        levels: &["none", "ordinary"],
    },
    Condition {
        name: "subject",
        levels: &SUBJECTS,
    },
    Condition {
        name: "standing",
        levels: &["no local session", "inactive", "active"],
    },
    Condition {
        name: "kept",
        levels: &["no", "yes"],
    },
];

/// The image's accounts: the tests' own, and `dave` (1003).
fn passwd() -> String {
    format!("{PASSWD}dave:x:1003:1003:Dave:/home/dave:/bin/bash\n")
}

/// The image's groups: the tests' own, and `sudo` holding `dave`.
fn group() -> String {
    format!("{GROUP}sudo:x:27:dave\n")
}

/// Why the build refuses a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Build {
    /// A package's rule keyed on a group the project does not declare.
    Group,
    /// A package's rule authorising an action that grants root for
    /// anybody but the administrators.
    RootGranting,
    /// An ordinary row naming an action that grants root.
    Twice,
    /// An action a person could be granted by its defaults or a rule, on
    /// no row.
    Unclassified,
    /// An action a person could be granted through one that implies it,
    /// on no row.
    Implied,
    /// Any other refusal, which no rule of these tables should meet.
    Other,
}

/// What a rule comes to: the build's refusal -- by the code, one reason
/// (`R` a [`Build`]); by the specification, any of those that apply (`R`
/// a set of them) -- or the decision.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answered<R> {
    /// The build refuses the table.
    Refused(R),
    /// The table built, the subject is answered so.
    Decided(Outcome),
}

/// The refusals a requirement gives where several apply.
type Reasons = BTreeSet<Build>;

/// Whether the code's answer is one the specification allows: the same
/// decision, or a refusal for one of the reasons that apply.
fn allowed(answered: &Answered<Build>, expected: &Answered<Reasons>) -> bool {
    match (answered, expected) {
        (Answered::Decided(answered), Answered::Decided(expected)) => answered == expected,
        (Answered::Refused(why), Answered::Refused(reasons)) => reasons.contains(why),
        _ => false,
    }
}

/// Whom a package's rule is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Whom {
    /// The person `bob`.
    Person,
    /// The members of the declared group `example`.
    Declared,
    /// The members of `staff`, a group the project does not declare.
    Undeclared,
    /// The administrative group, which the signed list's administrators
    /// alone meet.
    Administrators,
}

/// A package's rule: whom it is for, what it answers, and the least
/// standing it asks.
#[derive(Debug, Clone, Copy)]
struct Ruled {
    whom: Whom,
    implicit: Implicit,
    least: Option<Standing>,
}

/// What a rule says of one action.
#[derive(Debug, Clone, Copy)]
struct Declared {
    /// Its identifier.
    identifier: &'static str,
    /// Whether it grants root.
    root: bool,
    /// Its implicit authorisation for no local session, an inactive and
    /// the active one.
    defaults: [Implicit; 3],
    /// A package's rule for it.
    rule: Option<Ruled>,
    /// Whether an ordinary row names it.
    row: bool,
    /// Whether the subject has a temporary authorisation for it.
    kept: bool,
}

/// Who is checked, by [`SUBJECTS`]' index, in `standing`.
fn checked_subject(index: usize, standing: Standing) -> Subject<u64> {
    let (uid, groups) = [
        (0, vec![]),
        (1000, vec![]),
        (1001, vec![]),
        (1002, vec![2000]),
        (1003, vec![27]),
    ][index]
        .clone();
    Subject {
        process: 7,
        uid,
        groups: groups.into_iter().collect(),
        standing,
    }
}

/// The package's rules file `actions`' rules are, in the declarative form
/// Debian's packages write.
fn package_rules(actions: &[Declared]) -> String {
    actions
        .iter()
        .filter_map(|action| {
            let ruled = action.rule?;
            let whom = match ruled.whom {
                Whom::Person => "subject.user == \"bob\"",
                Whom::Declared => "subject.isInGroup(\"example\")",
                Whom::Undeclared => "subject.isInGroup(\"staff\")",
                Whom::Administrators => "subject.isInGroup(\"sudo\")",
            };
            let least = match ruled.least {
                None | Some(Standing::Any) => "",
                Some(Standing::Inactive) => " && subject.local",
                Some(Standing::Active) => " && subject.local && subject.active",
            };
            Some(format!(
                "polkit.addRule(function(action, subject) {{ if (action.id == \"{}\" && \
                 {whom}{least}) {{ return polkit.Result.{}; }} }});\n",
                action.identifier,
                ruled.implicit.word().to_uppercase()
            ))
        })
        .collect()
}

/// The table the build compiles from `actions` -- each after the first
/// naming the first in `org.freedesktop.policykit.imply` -- their rules
/// and their rows, `ada` the machine's administrator.
fn compiled(actions: &[Declared]) -> Result<Table, Error> {
    let checked = [actions[0].identifier];
    let declarations: Vec<(&str, [Implicit; 3], &[&str])> = actions
        .iter()
        .enumerate()
        .map(|(at, action)| {
            let names: &[&str] = if at == 0 { &[] } else { &checked };
            (action.identifier, action.defaults, names)
        })
        .collect();
    let file = declared(&declarations);
    let rules = package_rules(actions);
    let ordinary: Vec<Ordinary<'_>> = actions
        .iter()
        .filter(|action| action.row)
        .map(|action| Ordinary {
            action: action.identifier,
            reason: "the table's row",
        })
        .collect();
    let (passwd, group) = (passwd(), group());
    compile(&Sources {
        policies: &[("table.policy", file.as_bytes())],
        scripts: &[("10-table.rules", rules.as_bytes())],
        passwd: &passwd,
        group: &group,
        administrators: &["ada"],
        ordinary: &ordinary,
        ..bare()
    })
}

/// What the code answers: the build's refusal, or `decide`'s answer for
/// `subject` checked for `target` with the temporary authorisations of
/// `kept` -- each kept as root's check for the subject's process proves
/// it, as a mechanism's would.
fn verdict(
    table: &Result<Table, Error>,
    subject: &Subject<u64>,
    target: &str,
    kept: &[&str],
) -> Answered<Build> {
    let table = match table {
        Ok(table) => table,
        Err(refused) => {
            return Answered::Refused(match refused {
                Error::Group { .. } => Build::Group,
                Error::RootGranting { .. } => Build::RootGranting,
                Error::Twice(_) => Build::Twice,
                Error::Unclassified { .. } => Build::Unclassified,
                Error::Implied { .. } => Build::Implied,
                _ => Build::Other,
            });
        }
    };
    let none = Details::new();
    let mut temporary = Temporary::default();
    for action in kept {
        let root = Caller { process: 1, uid: 0 };
        let Ok(Checker::Mechanism(proof)) = checker(table, &root, subject, action, &none) else {
            panic!("root checks for any subject");
        };
        temporary.keep(proof, 0);
    }
    Answered::Decided(decide(table, &temporary, subject, target, &none, 1))
}

/// The table compiled for `key`, kept from the rule before where its key
/// is the same: the conditions that make the table come first.
fn kept_or_compiled(
    built: &mut Option<(Vec<usize>, Result<Table, Error>)>,
    key: Vec<usize>,
    actions: impl FnOnce() -> Vec<Declared>,
) -> (Vec<usize>, Result<Table, Error>) {
    match built.take() {
        Some((made, table)) if made == key => (made, table),
        _ => (key, compiled(&actions())),
    }
}

/// What an implicit authorisation answers a subject who is an
/// administrator or not, from `source`: polkit(8)'s words, with atomos's
/// `auth_admin` -- an administrator authenticates as themselves, anybody
/// else is refused (decision 0297, the owner's open question answered as
/// recommended).
fn implicitly(implicit: Implicit, administrator: bool, source: Source) -> Outcome {
    let asked = |authenticates, keep| {
        Outcome::Challenged(
            Challenge {
                authenticates,
                keep,
            },
            source,
        )
    };
    match (implicit, administrator) {
        (Implicit::No, _) => Outcome::Refused(Refusal::Implicit),
        (Implicit::Yes, _) => Outcome::Authorised(source),
        (Implicit::AuthSelf, _) => asked(Authenticates::Itself, false),
        (Implicit::AuthSelfKeep, _) => asked(Authenticates::Itself, true),
        (Implicit::AuthAdmin, true) => asked(Authenticates::Administrator, false),
        (Implicit::AuthAdminKeep, true) => asked(Authenticates::Administrator, true),
        (Implicit::AuthAdmin | Implicit::AuthAdminKeep, false) => {
            Outcome::Refused(Refusal::Administrator)
        }
    }
}

/// Whether an implicit authorisation grants a person who is no
/// administrator the action or asks them for it: `yes` or `auth_self`, as
/// the coordinator's ruling of 2026-12-24 01:35 words it.
fn grants(implicit: Implicit) -> bool {
    matches!(
        implicit,
        Implicit::Yes | Implicit::AuthSelf | Implicit::AuthSelfKeep
    )
}

/// Whether a person who is no administrator could be granted `action`, or
/// asked for it, by its defaults in any standing or by a rule not for the
/// administrators alone (a rule the build refuses grants nobody); never an
/// action that grants root, which is refused them unless a rule
/// authorises it -- and such a rule fails the build.
fn granted_directly(action: &Declared) -> bool {
    let by_rule = action.rule.is_some_and(|ruled| {
        matches!(ruled.whom, Whom::Person | Whom::Declared) && grants(ruled.implicit)
    });
    by_rule || (!action.root && action.defaults.into_iter().any(grants))
}

/// The build's refusals the specification gives `actions` -- the first
/// the action checked, the rest implying it -- all that apply (REQ-SEC-7;
/// decision 0297 point 4, the review's round and impliedaction): a
/// package's rule keyed on a group the project does not declare; one
/// authorising an action that grants root for anybody but the
/// administrators; an ordinary row naming an action that grants root; an
/// action on no row a person could be granted directly, or through an
/// action that implies it, one step.
fn build_refuses(actions: &[Declared]) -> Reasons {
    let mut why = Reasons::new();
    for action in actions {
        if let Some(ruled) = action.rule {
            if ruled.whom == Whom::Undeclared {
                why.insert(Build::Group);
            }
            if action.root && ruled.whom != Whom::Administrators && ruled.implicit != Implicit::No {
                why.insert(Build::RootGranting);
            }
        }
        if action.root && action.row {
            why.insert(Build::Twice);
        }
        if !action.root && !action.row && granted_directly(action) {
            why.insert(Build::Unclassified);
        }
    }
    let target = &actions[0];
    if !target.root && !target.row && actions[1..].iter().any(granted_directly) {
        why.insert(Build::Implied);
    }
    why
}

/// Steps 3 and 4 of decision 0297's decision for a subject who is not
/// root, an administrator or not, in `standing`, checked for `action`: the
/// rule that applies answers by its implicit authorisation, from the
/// package -- a person's rule `bob` alone, a group's its members by
/// `/etc/group`, the administrators' the signed list's alone, each where
/// the subject stands at least as the rule asks; where none does, an
/// action that grants root is refused to whoever is no administrator, any
/// other answered by its own implicit authorisation for the standing;
/// and a challenge is met by a temporary authorisation of its action.
/// With the answer, whether a rule gave it.
fn steps_three_and_four(action: &Declared, who: usize, standing: Standing) -> (Outcome, bool) {
    let administrator = who == 1;
    let applies = action.rule.filter(|ruled| {
        let whom = match ruled.whom {
            Whom::Person => who == 2,
            Whom::Declared => who == 3,
            Whom::Undeclared => false,
            Whom::Administrators => administrator,
        };
        whom && ruled.least.is_none_or(|least| standing >= least)
    });
    let column = match standing {
        Standing::Any => 0,
        Standing::Inactive => 1,
        Standing::Active => 2,
    };
    let outcome = match applies {
        Some(ruled) => implicitly(ruled.implicit, administrator, Source::Package),
        None if action.root && !administrator => Outcome::Refused(Refusal::Root),
        None => implicitly(action.defaults[column], administrator, Source::Default),
    };
    match outcome {
        Outcome::Challenged(..) if action.kept => {
            (Outcome::Authorised(Source::Temporary), applies.is_some())
        }
        outcome => (outcome, applies.is_some()),
    }
}

/// What the specification answers `actions` -- the first the action
/// checked, the rest implying it -- for subject `who` in `standing`: the
/// build's refusals, else root authorised as polkit authorises it, else
/// steps 3 and 4, then REQ-SEC-254: a challenge, or a refusal by the
/// action's own implicit authorisation and not by a rule, met by an
/// implying action authorised without a question, from where that
/// authorisation came -- never where the action grants root and the
/// subject is no administrator.
fn specified(actions: &[Declared], who: usize, standing: Standing) -> Answered<Reasons> {
    let refused = build_refuses(actions);
    if !refused.is_empty() {
        return Answered::Refused(refused);
    }
    if who == 0 {
        return Answered::Decided(Outcome::Authorised(Source::Default));
    }
    let target = &actions[0];
    let (own, ruled) = steps_three_and_four(target, who, standing);
    let open = match own {
        Outcome::Challenged(..) => true,
        Outcome::Refused(Refusal::Implicit | Refusal::Administrator) => !ruled,
        Outcome::Authorised(_) | Outcome::Refused(_) => false,
    };
    let barred = target.root && who != 1;
    let implied = actions[1..]
        .iter()
        .find_map(
            |implying| match steps_three_and_four(implying, who, standing).0 {
                Outcome::Authorised(source) => Some(source),
                Outcome::Refused(_) | Outcome::Challenged(..) => None,
            },
        )
        .filter(|_| open && !barred);
    Answered::Decided(implied.map_or(own, Outcome::Authorised))
}

/// The action checked and the implying one, if the image has it, as a rule
/// of the implying table names them.
fn implying_actions(rule: &[usize]) -> Vec<Declared> {
    let ruled = |level: usize| -> Option<Ruled> {
        let (whom, implicit) = match level {
            0 => return None,
            1..=6 => (Whom::Person, Implicit::ALL[level - 1]),
            _ => (Whom::Administrators, Implicit::ALL[level - 7]),
        };
        Some(Ruled {
            whom,
            implicit,
            least: None,
        })
    };
    let mut actions = vec![Declared {
        identifier: [ORDINARY_TARGET, ROOT_TARGET][rule[0]],
        root: rule[0] == 1,
        defaults: [Implicit::ALL[rule[1]]; 3],
        rule: ruled(rule[2]),
        row: rule[3] == 1,
        kept: rule[9] == 1,
    }];
    if rule[4] > 0 {
        actions.push(Declared {
            identifier: [ORDINARY_IMPLYING, ROOT_IMPLYING][rule[4] - 1],
            root: rule[4] == 2,
            defaults: [Implicit::ALL[rule[5]]; 3],
            rule: ruled(rule[6]),
            row: rule[7] == 1,
            kept: rule[10] == 1,
        });
    }
    actions
}

/// The subject of the implying table's rule, by [`SUBJECTS`]' index: the
/// member of `example` is the standings table's alone.
fn implying_subject(rule: &[usize]) -> usize {
    [0, 1, 2, 4][rule[8]]
}

/// The one action of a rule of the standings table.
fn standing_action(rule: &[usize]) -> Declared {
    let implicit = Implicit::ALL[rule[1]];
    let defaults = match rule[2] {
        0 => [implicit; 3],
        column => {
            let mut defaults = [Implicit::No; 3];
            defaults[column - 1] = implicit;
            defaults
        }
    };
    let whom = [
        None,
        Some(Whom::Person),
        Some(Whom::Declared),
        Some(Whom::Undeclared),
        Some(Whom::Administrators),
    ][rule[3]];
    Declared {
        identifier: [ORDINARY_TARGET, ROOT_TARGET][rule[0]],
        root: rule[0] == 1,
        defaults,
        rule: whom.map(|whom| Ruled {
            whom,
            implicit: Implicit::ALL[rule[4]],
            least: [None, Some(Standing::Inactive), Some(Standing::Active)][rule[5]],
        }),
        row: rule[6] == 1,
        kept: rule[9] == 1,
    }
}

/// The standing of a rule of the standings table.
fn standing_of(rule: &[usize]) -> Standing {
    [Standing::Any, Standing::Inactive, Standing::Active][rule[8]]
}

/// Verifies: REQ-SEC-7, REQ-SEC-254. Technique: decision-table, exhaustive. Oracle: specification.
/// The build's classification and the decision over every combination of
/// an action and one that implies it -- each ordinary or granting root,
/// each implicit authorisation, no rule or a package's for the person or
/// the administrators, on a row or not -- for root, an administrator, a
/// person and one in `sudo` by `/etc/group` alone, each action kept for
/// them or not: every rule as REQ-SEC-7, REQ-SEC-254 and polkit(8) answer
/// it -- a refusal of the build for one of the reasons that apply -- and
/// every condition turning a pair of rules. An action a person reaches
/// through `org.freedesktop.policykit.imply`, on no row, is the class the
/// build missed before it counted implied actions.
#[test]
fn every_action_a_person_reaches_is_classified_and_an_implying_action_answers_only_what_is_open() {
    let mut built = None;
    let judged = judge_by(
        &IMPLYING_CONDITIONS,
        |rule| {
            // The table's conditions: with no implying action, its own are
            // the same table.
            let mut key = rule[..8].to_vec();
            if key[4] == 0 {
                key[5..8].fill(0);
            }
            let (key, table) = kept_or_compiled(&mut built, key, || implying_actions(rule));
            let actions = implying_actions(rule);
            let kept: Vec<&str> = actions
                .iter()
                .filter(|action| action.kept)
                .map(|action| action.identifier)
                .collect();
            let subject = checked_subject(implying_subject(rule), Standing::Active);
            let answered = verdict(&table, &subject, actions[0].identifier, &kept);
            built = Some((key, table));
            answered
        },
        |rule| {
            specified(
                &implying_actions(rule),
                implying_subject(rule),
                Standing::Active,
            )
        },
        allowed,
    )
    .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 1_257_984);
    // Every condition turns a pair of rules, in the code's answer and
    // the specification's outcome both.
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}

/// Verifies: REQ-SEC-7. Technique: decision-table, exhaustive. Oracle: specification.
/// One action's implicit authorisation in every standing or one alone,
/// ordinary or granting root, on a row or not, with no package rule or one
/// for the person, a declared group, a group the project does not declare
/// or the administrators, answering each implicit authorisation and asking
/// any session, a local or the active one -- for root, an administrator, a
/// person, a member of the declared group and one in `sudo` by
/// `/etc/group` alone, in each standing, kept for them or not: every rule
/// as REQ-SEC-7 and polkit(8) answer it, and every condition turning a
/// pair of rules. A member of an administrative group by `/etc/group` is
/// never met by the administrators' rule (Q-364).
#[test]
fn each_standing_and_rule_answers_its_subjects_alone_and_the_build_refuses_what_reaches_further() {
    let mut built = None;
    let judged = judge_by(
        &STANDING_CONDITIONS,
        |rule| {
            // With no rule, what it would answer and ask makes the same
            // table.
            let mut key = rule[..7].to_vec();
            if key[3] == 0 {
                key[4..6].fill(0);
            }
            let (key, table) = kept_or_compiled(&mut built, key, || vec![standing_action(rule)]);
            let action = standing_action(rule);
            let kept: &[&str] = if action.kept {
                &[action.identifier]
            } else {
                &[]
            };
            let subject = checked_subject(rule[7], standing_of(rule));
            let answered = verdict(&table, &subject, action.identifier, kept);
            built = Some((key, table));
            answered
        },
        |rule| specified(&[standing_action(rule)], rule[7], standing_of(rule)),
        allowed,
    )
    .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 259_200);
    // Every condition turns a pair of rules, in the code's answer and
    // the specification's outcome both.
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}
