// SPDX-License-Identifier: Apache-2.0

//! Every statement of the model printed in its one form and read back as
//! itself, and every form refused where it is written otherwise.

use atomos_selinux_policy::{
    Access, Capability, Categories, Constraint, Context, FileKind, FilePattern, FileSystemName,
    FileSystemPath, Invalid, Labelling, Level, LevelPair, Membership, Name, NameList, NameSet,
    ObjectName, Permissions, Policy, Ports, Protocol, Range, Reason, Refused, Relation, SETTINGS,
    Statement, Subject, Target, Transition,
};
use atomos_testkit::decision_table::{Condition, Pair, judge};

fn name(text: &str) -> Name {
    Name::new(text).expect("a name")
}

fn permissions(texts: &[&str]) -> Permissions {
    Permissions::new(list(texts)).expect("permissions")
}

fn file_system(text: &str) -> FileSystemName {
    FileSystemName::new(text).expect("a file system")
}

fn names(texts: &[&str]) -> NameSet {
    NameSet::new(texts.iter().map(|text| name(text))).expect("a set")
}

fn list(texts: &[&str]) -> NameList {
    NameList::new(texts.iter().map(|text| name(text))).expect("a list")
}

fn level(sensitivity: &str, categories: Option<Categories>) -> Level {
    Level {
        sensitivity: name(sensitivity),
        categories,
    }
}

fn context() -> Context {
    Context {
        user: name("system_u"),
        role: name("object_r"),
        kind: name("unbound_state_t"),
        range: Range {
            low: level("s0", None),
            high: level(
                "s0",
                Some(Categories::Run {
                    first: name("c0"),
                    last: name("c1023"),
                }),
            ),
        },
    }
}

/// One statement of every variant and of every form a variant is written
/// in, under one reason, with its line.
#[expect(
    clippy::too_many_lines,
    reason = "one statement of each of the 31 variants and of each form, with its line"
)]
fn every_statement() -> Vec<(Statement, &'static str)> {
    let process_constraint = Constraint::or(
        Constraint::and(
            Constraint::levels(Relation::Dominates, LevelPair::HighHigh),
            Constraint::negation(Constraint::levels(
                Relation::Incomparable,
                LevelPair::LowLow,
            ))
            .expect("shallow"),
        )
        .expect("shallow"),
        Constraint::types(Subject::Source, Membership::Among, names(&["mls_trusted"])),
    )
    .expect("shallow");
    let transition_constraint = Constraint::types(
        Transition::Process,
        Membership::NotAmong,
        names(&["relabeller", "init_t"]),
    );
    vec![
        (
            Statement::Class {
                name: name("file"),
                permissions: Some(permissions(&["read", "open"])),
            },
            "(class file (read open))",
        ),
        (
            Statement::Class {
                name: name("sem"),
                permissions: None,
            },
            "(class sem ())",
        ),
        (
            Statement::Common {
                name: name("ipc"),
                permissions: permissions(&["create"]),
            },
            "(common ipc (create))",
        ),
        (
            Statement::ClassCommon {
                class: name("sem"),
                common: name("ipc"),
            },
            "(classcommon sem ipc)",
        ),
        (
            Statement::ClassOrder(list(&["file", "sem"])),
            "(classorder (file sem))",
        ),
        (Statement::Sid(name("kernel")), "(sid kernel)"),
        (
            Statement::SidOrder(list(&["kernel"])),
            "(sidorder (kernel))",
        ),
        (
            Statement::SidContext {
                sid: name("kernel"),
                context: context(),
            },
            "(sidcontext kernel (system_u object_r unbound_state_t ((s0) (s0 (range c0 c1023)))))",
        ),
        (
            Statement::PolicyCapability(Capability::NoNewPrivilegesTransition),
            "(policycap nnp_nosuid_transition)",
        ),
        (Statement::Type(name("unbound_t")), "(type unbound_t)"),
        (
            Statement::TypeAttribute(name("domain")),
            "(typeattribute domain)",
        ),
        (
            Statement::TypeAttributeSet {
                attribute: name("domain"),
                members: names(&["zed_t", "unbound_t"]),
            },
            "(typeattributeset domain (unbound_t zed_t))",
        ),
        (Statement::Role(name("object_r")), "(role object_r)"),
        (
            Statement::RoleType {
                role: name("system_r"),
                kind: name("domain"),
            },
            "(roletype system_r domain)",
        ),
        (Statement::User(name("system_u")), "(user system_u)"),
        (
            Statement::UserRole {
                user: name("system_u"),
                role: name("system_r"),
            },
            "(userrole system_u system_r)",
        ),
        (
            Statement::UserLevel {
                user: name("system_u"),
                level: level("s0", Some(Categories::Each(names(&["c1", "c0"])))),
            },
            "(userlevel system_u (s0 (c0 c1)))",
        ),
        (
            Statement::UserRange {
                user: name("system_u"),
                range: context().range,
            },
            "(userrange system_u ((s0) (s0 (range c0 c1023))))",
        ),
        (Statement::Sensitivity(name("s0")), "(sensitivity s0)"),
        (
            Statement::SensitivityOrder(list(&["s0"])),
            "(sensitivityorder (s0))",
        ),
        (Statement::Category(name("c0")), "(category c0)"),
        (
            Statement::CategoryOrder(list(&["c0", "c1"])),
            "(categoryorder (c0 c1))",
        ),
        (
            Statement::SensitivityCategory {
                sensitivity: name("s0"),
                categories: Categories::Run {
                    first: name("c0"),
                    last: name("c1023"),
                },
            },
            "(sensitivitycategory s0 (range c0 c1023))",
        ),
        (
            Statement::Access {
                access: Access::Allow,
                source: name("unbound_t"),
                target: Target::Named(name("unbound_state_t")),
                class: name("dir"),
                permissions: names(&["search", "read"]),
            },
            "(allow unbound_t unbound_state_t (dir (read search)))",
        ),
        (
            Statement::Access {
                access: Access::AuditAllow,
                source: name("udev_t"),
                target: Target::Itself,
                class: name("system"),
                permissions: names(&["module_load"]),
            },
            "(auditallow udev_t self (system (module_load)))",
        ),
        (
            Statement::Access {
                access: Access::NeverAllow,
                source: name("domain"),
                target: Target::Named(name("kernel_t")),
                class: name("security"),
                permissions: names(&["load_policy"]),
            },
            "(neverallow domain kernel_t (security (load_policy)))",
        ),
        (
            Statement::TypeTransition {
                source: name("init_t"),
                target: Target::Named(name("unbound_exec_t")),
                class: name("process"),
                object: None,
                result: name("unbound_t"),
            },
            "(typetransition init_t unbound_exec_t process unbound_t)",
        ),
        (
            Statement::TypeTransition {
                source: name("unbound_t"),
                target: Target::Itself,
                class: name("file"),
                object: Some(ObjectName::new("root.key").expect("an object name")),
                result: name("unbound_state_t"),
            },
            "(typetransition unbound_t self file \"root.key\" unbound_state_t)",
        ),
        (
            Statement::RangeTransition {
                source: name("init_t"),
                target: name("unbound_exec_t"),
                class: name("process"),
                range: Range {
                    low: level("s0", None),
                    high: level("s0", None),
                },
            },
            "(rangetransition init_t unbound_exec_t process ((s0) (s0)))",
        ),
        (
            Statement::MlsConstrain {
                class: name("file"),
                permissions: names(&["open", "read"]),
                constraint: process_constraint,
            },
            "(mlsconstrain (file (open read)) (or (and (dom h1 h2) (not (incomp l1 l2))) (eq t1 (mls_trusted))))",
        ),
        (
            Statement::MlsValidateTransition {
                class: name("file"),
                constraint: transition_constraint,
            },
            "(mlsvalidatetrans file (neq t3 (init_t relabeller)))",
        ),
        (
            Statement::FileContext {
                pattern: FilePattern::new("/var/lib/unbound(/.*)?").expect("a pattern"),
                kind: FileKind::Any,
                context: context(),
            },
            "(filecon \"/var/lib/unbound(/.*)?\" any (system_u object_r unbound_state_t ((s0) (s0 (range c0 c1023)))))",
        ),
        (
            Statement::FileSystemUse {
                labelling: Labelling::Attribute,
                file_system: file_system("zfs"),
                context: context(),
            },
            "(fsuse xattr zfs (system_u object_r unbound_state_t ((s0) (s0 (range c0 c1023)))))",
        ),
        (
            Statement::GenericFileSystemContext {
                file_system: file_system("9p"),
                path: FileSystemPath::new("/").expect("the root"),
                kind: FileKind::Any,
                context: context(),
            },
            "(genfscon 9p \"/\" (system_u object_r unbound_state_t ((s0) (s0 (range c0 c1023)))))",
        ),
        (
            Statement::GenericFileSystemContext {
                file_system: file_system("proc"),
                path: FileSystemPath::new("/net").expect("a path"),
                kind: FileKind::Directory,
                context: context(),
            },
            "(genfscon proc \"/net\" dir (system_u object_r unbound_state_t ((s0) (s0 (range c0 c1023)))))",
        ),
        (
            Statement::PortContext {
                protocol: Protocol::Udp,
                ports: Ports::one(53),
                context: context(),
            },
            "(portcon udp 53 (system_u object_r unbound_state_t ((s0) (s0 (range c0 c1023)))))",
        ),
        (
            Statement::PortContext {
                protocol: Protocol::Tcp,
                ports: Ports::range(1024, 2048).expect("forwards"),
                context: context(),
            },
            "(portcon tcp (1024 2048) (system_u object_r unbound_state_t ((s0) (s0 (range c0 c1023)))))",
        ),
    ]
}

/// Verifies: M4.311. Technique: partition. Oracle: specification (the CIL
/// reference's form of each statement, libsepol 3.12.2's docs).
#[test]
fn every_statement_prints_its_one_line_and_reads_back_as_itself() {
    for (statement, line) in every_statement() {
        assert_eq!(statement.text(), line);
        let text = format!("; the base: why\n{line}\n");
        let mut policy = Policy::new();
        policy.insert(
            Reason::read("the base: why").expect("a reason"),
            statement.clone(),
        );
        assert_eq!(policy.text(), text);
        assert_eq!(Policy::read(&text), Ok(policy), "{line}");
    }
}

/// Verifies: M4.311. Technique: partition. Oracle: specification.
#[test]
fn a_whole_policy_states_its_settings_before_its_statements() {
    let mut policy = Policy::new();
    policy.insert(
        Reason::read("the base: MLS").expect("a reason"),
        Statement::Sid(name("kernel")),
    );
    assert_eq!(
        policy.whole_text(),
        "(handleunknown reject)\n(mls true)\n\n; the base: MLS\n(sid kernel)\n"
    );
    assert!(policy.whole_text().starts_with(SETTINGS));
}

/// Verifies: M4.311. Technique: partition. Oracle: specification (CIL
/// refuses a name declared twice: `cil_add_decl_to_symtab`, 3.12.2).
#[test]
fn a_whole_policy_states_each_statement_once_under_its_first_reason() {
    let mut policy = Policy::new();
    let base = Reason::read("the base: MLS").expect("a reason");
    let unbound = Reason::read("unbound: places.state").expect("a reason");
    let zed = Reason::read("zed: places.state").expect("a reason");
    policy.insert(base, Statement::Type(name("a_t")));
    policy.insert(unbound.clone(), Statement::Type(name("a_t")));
    policy.insert(unbound, Statement::Type(name("b_t")));
    policy.insert(zed, Statement::Type(name("b_t")));
    assert_eq!(
        policy.text(),
        "; the base: MLS\n(type a_t)\n\n; unbound: places.state\n(type a_t)\n(type b_t)\n\n\
         ; zed: places.state\n(type b_t)\n"
    );
    assert_eq!(
        policy.whole_text(),
        format!("{SETTINGS}\n; the base: MLS\n(type a_t)\n\n; unbound: places.state\n(type b_t)\n")
    );
}

fn refused(text: &str) -> (u64, u64, Refused) {
    let error = Policy::read(&format!("; the base: why\n{text}\n")).expect_err(text);
    (error.at.line(), error.at.column(), error.refused)
}

fn form(keyword: &'static str, form: &'static str) -> Refused {
    Refused::Form { keyword, form }
}

/// Verifies: M4.311. Technique: partition. Oracle: specification.
#[test]
fn a_statement_missing_a_part_or_holding_one_more_is_refused_by_its_form() {
    assert_eq!(refused("(type)"), (2, 1, form("type", "(type name)")));
    assert_eq!(refused("(type a b)"), (2, 9, form("type", "(type name)")));
    assert_eq!(refused("(type (a))"), (2, 7, form("type", "(type name)")));
    assert_eq!(
        refused("(class file read)"),
        (2, 13, form("class", "(class name (permission ...))"))
    );
    assert_eq!(
        refused("(allow a b (file read))"),
        (
            2,
            18,
            form("allow", "(allow source target (class (permission ...)))")
        )
    );
    assert_eq!(
        refused("(allow a b ((file) (read)))"),
        (
            2,
            13,
            form("allow", "(allow source target (class (permission ...)))")
        )
    );
    assert_eq!(
        refused("(allow a b (file read))").2,
        refused("(allow a b (file (read) x))").2
    );
    assert_eq!(
        refused("(policycap open_perms x)"),
        (2, 23, form("policycap", "(policycap capability)"))
    );
}

/// Verifies: M4.311. Technique: partition. Oracle: specification
/// (selinuxhardening §1-§3; the model's scope).
#[test]
fn a_keyword_outside_the_model_is_refused_by_its_name() {
    for keyword in [
        "typepermissive",
        "boolean",
        "booleanif",
        "tunable",
        "tunableif",
        "typeneveraudit",
        "deny",
        "dontaudit",
        "dontauditx",
        "block",
        "macro",
        "call",
        "in",
        "optional",
        "typealias",
        "classmap",
        "handleunknown",
        "mls",
    ] {
        assert_eq!(
            refused(&format!("({keyword} x)")),
            (2, 2, Refused::Unwritten(keyword.to_owned())),
            "{keyword}"
        );
    }
    assert_eq!(
        refused("(policycap made_up)"),
        (2, 12, Refused::Capability("made_up".to_owned()))
    );
    assert_eq!(refused("()"), (2, 1, Refused::Keywordless));
    assert_eq!(refused("((type a))"), (2, 2, Refused::Keywordless));
}

/// Verifies: M4.311. Technique: partition. Oracle: specification (libsepol
/// 3.12.2: `cil_gen_class`'s `unordered` and its 32 permissions,
/// `cil_verify_ocon_name`; `file_contexts(5)`'s blank).
#[test]
fn a_value_cil_would_refuse_or_read_otherwise_is_refused_where_it_stands() {
    assert_eq!(
        refused("(class unordered ())"),
        (
            2,
            8,
            Refused::Value(Invalid::ReservedName("unordered".to_owned()))
        )
    );
    let many: Vec<String> = (0..33).map(|number| format!("p{number}")).collect();
    assert_eq!(
        refused(&format!("(common c ({}))", many.join(" "))),
        (2, 11, Refused::Value(Invalid::Permissions(33)))
    );
    let context = "(u r t ((s0) (s0)))";
    assert_eq!(
        refused(&format!("(fsuse xattr .zfs {context})")),
        (
            2,
            14,
            Refused::Value(Invalid::FileSystemName(".zfs".to_owned()))
        )
    );
    assert_eq!(
        refused(&format!("(genfscon a:b \"/\" {context})")),
        (
            2,
            11,
            Refused::Value(Invalid::FileSystemName("a:b".to_owned()))
        )
    );
    assert_eq!(
        refused(&format!("(filecon \"/a b\" any {context})")),
        (
            2,
            10,
            Refused::Value(Invalid::PatternBlank("/a b".to_owned()))
        )
    );
    // Every kind is written as no kind.
    assert_eq!(
        refused(&format!("(genfscon proc \"/\" any {context})")),
        (
            2,
            20,
            Refused::Otherwise(format!("(genfscon proc \"/\" {context})"))
        )
    );
}

/// Verifies: M4.311. Technique: partition. Oracle: specification.
#[test]
fn a_value_its_type_refuses_is_refused_where_it_stands() {
    assert_eq!(
        refused("(type 1a)"),
        (2, 7, Refused::Value(Invalid::NameStart("1a".to_owned())))
    );
    assert_eq!(
        refused("(type self)"),
        (
            2,
            7,
            Refused::Value(Invalid::ReservedName("self".to_owned()))
        )
    );
    assert_eq!(
        refused("(class file (read read))"),
        (2, 13, Refused::Value(Invalid::Repeated("read".to_owned())))
    );
    assert_eq!(
        refused("(common ipc ())"),
        (2, 13, Refused::Value(Invalid::EmptySet))
    );
    assert_eq!(
        refused("(sidorder ())"),
        (2, 11, Refused::Value(Invalid::EmptySet))
    );
    assert_eq!(
        refused("(sensitivityorder (s0 s0))"),
        (2, 19, Refused::Value(Invalid::Repeated("s0".to_owned())))
    );
    assert_eq!(
        refused("(categoryorder (c0 c0))"),
        (2, 16, Refused::Value(Invalid::Repeated("c0".to_owned())))
    );
    assert_eq!(
        refused("(classorder (a a))"),
        (2, 13, Refused::Value(Invalid::Repeated("a".to_owned())))
    );
    assert_eq!(
        refused("(typeattributeset a ())"),
        (2, 21, Refused::Value(Invalid::EmptySet))
    );
    assert_eq!(
        refused("(typeattributeset a (b (c)))"),
        (2, 24, form("name list", "(name ...)"))
    );
    assert_eq!(
        refused("(filecon \"var\" any (u r t ((s0) (s0))))"),
        (2, 10, Refused::Value(Invalid::Relative("var".to_owned())))
    );
    assert_eq!(
        refused("(genfscon proc \"net\" (u r t ((s0) (s0))))"),
        (2, 16, Refused::Value(Invalid::Relative("net".to_owned())))
    );
    assert_eq!(
        refused("(typetransition a b file \"*\" c)"),
        (2, 26, Refused::Value(Invalid::ObjectName("*".to_owned())))
    );
    assert_eq!(
        refused("(typetransition a b file 1c)"),
        (2, 26, Refused::Value(Invalid::NameStart("1c".to_owned())))
    );
    assert_eq!(
        refused("(allow self a (file (read)))"),
        (
            2,
            8,
            Refused::Value(Invalid::ReservedName("self".to_owned()))
        )
    );
    assert_eq!(
        refused("(allow a 1b (file (read)))"),
        (2, 10, Refused::Value(Invalid::NameStart("1b".to_owned())))
    );
    assert_eq!(
        refused("(allow a b (1file (read)))"),
        (
            2,
            13,
            Refused::Value(Invalid::NameStart("1file".to_owned()))
        )
    );
    assert_eq!(
        refused("(allow a b (file ()))"),
        (2, 18, Refused::Value(Invalid::EmptySet))
    );
}

/// Verifies: M4.311. Technique: partition. Oracle: specification.
#[test]
fn a_comment_inside_a_statement_is_refused_where_it_stands() {
    let error = Policy::read("; the base: why\n(type ; no\n a)\n").expect_err("a comment");
    assert_eq!((error.at.line(), error.at.column()), (2, 7));
    assert_eq!(error.refused, Refused::Comment);
    let error =
        Policy::read("; the base: why\n(classorder (a ; no\n b))\n").expect_err("a comment");
    assert_eq!((error.at.line(), error.at.column()), (2, 16));
    assert_eq!(error.refused, Refused::Comment);
    assert_eq!(refused("(type a ; no\n)"), (2, 9, Refused::Comment));
}

/// Verifies: M4.311. Technique: partition. Oracle: specification (the CIL
/// reference: portcon's ports are numbers, a range from low to high).
#[test]
fn a_port_is_a_number_and_a_range_runs_forwards() {
    let context = "(u r t ((s0) (s0)))";
    assert_eq!(
        refused(&format!("(portcon tcp x {context})")),
        (2, 14, Refused::Port("x".to_owned()))
    );
    assert_eq!(
        refused(&format!("(portcon tcp 65536 {context})")),
        (2, 14, Refused::Port("65536".to_owned()))
    );
    assert_eq!(
        refused(&format!("(portcon tcp (9 x) {context})")),
        (2, 17, Refused::Port("x".to_owned()))
    );
    assert_eq!(
        refused(&format!("(portcon tcp (9 8) {context})")),
        (
            2,
            14,
            Refused::Value(Invalid::Backwards { first: 9, last: 8 })
        )
    );
    let portcon = "(portcon tcp (port) (u r t ((s0) (s0))))";
    let malformed = form(
        "portcon",
        "(portcon protocol port|(first last) (user role type range))",
    );
    assert_eq!(refused(portcon), (2, 14, malformed.clone()));
    assert_eq!(
        refused(&format!("(portcon tcp ((8) 9) {context})")),
        (2, 15, malformed.clone())
    );
    assert_eq!(
        refused(&format!("(portcon tcp (8 (9)) {context})")),
        (2, 17, malformed.clone())
    );
    assert_eq!(
        refused(&format!("(portcon icmp 8 {context})")),
        (2, 10, malformed)
    );
    assert_eq!(
        refused(&format!("(portcon tcp 053 {context})")),
        (
            2,
            14,
            Refused::Otherwise(format!("(portcon tcp 53 {context})"))
        )
    );
}

/// Verifies: M4.311. Technique: partition. Oracle: specification (the CIL
/// reference's context, level and range).
#[test]
fn a_context_a_level_and_a_range_are_refused_by_their_forms() {
    let malformed = form("sidcontext", "(sidcontext sid (user role type range))");
    assert_eq!(refused("(sidcontext k u)"), (2, 15, malformed.clone()));
    assert_eq!(
        refused("(sidcontext k (u r t))"),
        (2, 15, malformed.clone())
    );
    assert_eq!(
        refused("(sidcontext k ((u) r t ((s0) (s0))))"),
        (2, 15, malformed.clone())
    );
    assert_eq!(
        refused("(sidcontext k (u (r) t ((s0) (s0))))"),
        (2, 15, malformed.clone())
    );
    assert_eq!(
        refused("(sidcontext k (u r (t) ((s0) (s0))))"),
        (2, 15, malformed.clone())
    );
    assert_eq!(refused("(sidcontext k (u r t s0))"), (2, 15, malformed));
    let range = form("range", "(low high)");
    assert_eq!(
        refused("(sidcontext k (u r t ((s0))))"),
        (2, 22, range.clone())
    );
    assert_eq!(
        refused("(sidcontext k (u r t (s0 (s0))))"),
        (2, 22, range.clone())
    );
    assert_eq!(refused("(sidcontext k (u r t ((s0) s0)))"), (2, 22, range));
    let level = form("level", "(sensitivity [categories])");
    assert_eq!(refused("(userlevel u ())"), (2, 14, level.clone()));
    assert_eq!(refused("(userlevel u ((s0)))"), (2, 15, level.clone()));
    assert_eq!(refused("(userlevel u ((s0) (c0)))"), (2, 15, level.clone()));
    assert_eq!(refused("(userlevel u (s0 c0))"), (2, 18, level));
    assert_eq!(
        refused("(userlevel u (1s))"),
        (2, 15, Refused::Value(Invalid::NameStart("1s".to_owned())))
    );
    assert_eq!(
        refused("(userlevel u s0)"),
        (
            2,
            14,
            form("userlevel", "(userlevel user (sensitivity categories))")
        )
    );
    assert_eq!(
        refused("(userrange u s0)"),
        (2, 14, form("userrange", "(userrange user (low high))"))
    );
    let run = form("range", "(range first last)");
    assert_eq!(
        refused("(sensitivitycategory s0 (range (c0) c1))"),
        (2, 32, run.clone())
    );
    assert_eq!(
        refused("(sensitivitycategory s0 (range c0 (c1)))"),
        (2, 35, run)
    );
    assert_eq!(
        refused("(sensitivitycategory s0 c0)"),
        (
            2,
            25,
            form(
                "sensitivitycategory",
                "(sensitivitycategory sensitivity (category ...))"
            )
        )
    );
    assert_eq!(
        refused("(sensitivitycategory s0 (range c0))"),
        (
            2,
            26,
            Refused::Value(Invalid::ReservedName("range".to_owned()))
        )
    );
}

/// Verifies: M4.311. Technique: partition. Oracle: specification (the CIL
/// reference's constraint expressions).
#[test]
fn a_constraint_is_refused_where_it_is_no_expression_the_model_holds() {
    let expression = form(
        "expression",
        "(and|or e e), (not e), (eq|neq|dom|domby|incomp operand operand)",
    );
    let constrain =
        |expression: &str| refused(&format!("(mlsconstrain (file (read)) {expression})"));
    assert_eq!(constrain("()"), (2, 29, expression.clone()));
    assert_eq!(constrain("((dom) h1 h2)"), (2, 29, expression.clone()));
    assert_eq!(
        constrain("(xor (dom h1 h2) (dom h1 h2))"),
        (2, 29, expression.clone())
    );
    assert_eq!(constrain("(and (dom h1 h2))"), (2, 29, expression.clone()));
    assert_eq!(
        constrain("(and (dom h1 h2) x)"),
        (2, 29, expression.clone())
    );
    assert_eq!(constrain("(or x (dom h1 h2))"), (2, 29, expression.clone()));
    assert_eq!(constrain("(not (dom h2 h1))"), (2, 34, expression.clone()));
    assert_eq!(constrain("(dom t1 a)"), (2, 29, expression.clone()));
    assert_eq!(constrain("(eq t3 a)"), (2, 29, expression.clone()));
    assert_eq!(constrain("(eq (t1) a)"), (2, 29, expression.clone()));
    assert_eq!(constrain("(eq t1 ; no\n a)"), (2, 29, expression.clone()));
    assert_eq!(
        constrain("(eq t1 ; no types\n)"),
        (2, 29, expression.clone())
    );
    // A bare type would be an operand to CIL: `t2` is the target's type.
    assert_eq!(constrain("(neq t1 t2)"), (2, 29, expression.clone()));
    assert_eq!(constrain("(eq t1 a)"), (2, 29, expression));
    assert_eq!(
        constrain("(eq t1 (1a))"),
        (2, 37, Refused::Value(Invalid::NameStart("1a".to_owned())))
    );
    assert_eq!(
        constrain("(eq t1 ())"),
        (2, 36, Refused::Value(Invalid::EmptySet))
    );
    assert_eq!(
        refused("(mlsconstrain (file (read)) h1)"),
        (
            2,
            29,
            form(
                "mlsconstrain",
                "(mlsconstrain (class (permission ...)) expression)"
            )
        )
    );
    let deep = (0..12).fold("(dom h1 h2)".to_owned(), |inner, _| {
        format!("(not {inner})")
    });
    assert_eq!(
        constrain(&deep),
        (2, 29, Refused::Value(Invalid::Nesting(13)))
    );
    let mut policy = Policy::new();
    let reason = Reason::read("the base: why").expect("a reason");
    let validate = "(mlsvalidatetrans file (eq t3 (a)))";
    policy.insert(
        reason,
        Statement::MlsValidateTransition {
            class: name("file"),
            constraint: Constraint::types(Transition::Process, Membership::Among, names(&["a"])),
        },
    );
    assert_eq!(
        Policy::read(&format!("; the base: why\n{validate}\n")),
        Ok(policy)
    );
}

/// Verifies: M4.311. Technique: partition. Oracle: specification.
#[test]
fn a_keyword_word_is_one_of_its_kind() {
    let context = "(u r t ((s0) (s0)))";
    assert_eq!(
        refused(&format!("(filecon \"/a\" fifo {context})")),
        (
            2,
            15,
            form(
                "filecon",
                "(filecon \"pattern\" kind (user role type range))"
            )
        )
    );
    assert_eq!(
        refused(&format!("(fsuse genfs zfs {context})")),
        (
            2,
            8,
            form(
                "fsuse",
                "(fsuse xattr|task|trans file_system (user role type range))"
            )
        )
    );
    assert_eq!(
        refused(&format!("(genfscon proc \"/\" fifo {context})")),
        (
            2,
            20,
            form(
                "genfscon",
                "(genfscon file_system \"path\" [kind] (user role type range))"
            )
        )
    );
    assert_eq!(
        refused("(typetransition a b file)"),
        (
            2,
            1,
            form(
                "typetransition",
                "(typetransition source target class [\"object\"] type)"
            )
        )
    );
}

/// The words of a statement's line: `(`, `)`, a quoted string whole, or
/// an atom.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '(' | ')' => words.push(character.to_string()),
            ' ' => {}
            '"' => {
                let mut quoted = String::from('"');
                for inner in characters.by_ref() {
                    quoted.push(inner);
                    if inner == '"' {
                        break;
                    }
                }
                words.push(quoted);
            }
            _ => {
                let mut atom = character.to_string();
                while let Some(&next) = characters.peek() {
                    if matches!(next, '(' | ')' | ' ') {
                        break;
                    }
                    atom.push(next);
                    characters.next();
                }
                words.push(atom);
            }
        }
    }
    words
}

/// `words` written as atomos writes them: a blank between two, but none
/// after `(` or before `)`.
fn written(words: &[String]) -> String {
    let mut line = String::new();
    for (at, word) in words.iter().enumerate() {
        if at > 0 && words[at - 1] != "(" && word != ")" {
            line.push(' ');
        }
        line.push_str(word);
    }
    line
}

/// Where the list `words[open]` opens closes.
fn closing(words: &[String], open: usize) -> usize {
    let mut depth = 0;
    for (at, word) in words.iter().enumerate().skip(open) {
        match word.as_str() {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    words.len() - 1
}

/// Every line one part of `line` makes otherwise: each word inside the
/// statement written as a word no name is (`1x`), wrapped in a list, or
/// taken away, each list inside it written as a word or taken away, and
/// the statement cut short before each of its parts; with whether the form refuses it whatever the part is -- a word wrapped
/// in a list, which no part of any statement is.
fn otherwise(line: &str) -> Vec<(bool, String)> {
    let words = words(line);
    let wrong = || "1x".to_owned();
    let mut lines = Vec::new();
    let mut depth = 0;
    for (at, word) in words.iter().enumerate() {
        if depth == 1 && at > 1 && word != ")" {
            let mut cut = words[..at].to_vec();
            cut.push(")".to_owned());
            lines.push((false, written(&cut)));
        }
        match word.as_str() {
            "(" => depth += 1,
            ")" => depth -= 1,
            _ => {}
        }
    }
    for at in 1..words.len() - 1 {
        let splice = |end: usize, with: &[String]| {
            let mut made = words[..at].to_vec();
            made.extend_from_slice(with);
            made.extend_from_slice(&words[end + 1..]);
            written(&made)
        };
        match words[at].as_str() {
            "(" => {
                let end = closing(&words, at);
                lines.push((false, splice(end, &[wrong()])));
                lines.push((false, splice(end, &[])));
            }
            ")" => {}
            _ => {
                lines.push((false, splice(at, &[wrong()])));
                lines.push((true, splice(at, &["(".to_owned(), wrong(), ")".to_owned()])));
                lines.push((false, splice(at, &[])));
            }
        }
    }
    lines
}

/// Verifies: M4.311. Technique: syntax. Oracle: invariant (a text read is
/// the print of what it holds; a refusal stands on the statement's line).
/// Every part of every statement written wrong, out of its place or not
/// at all reaches the refusal of that part.
#[test]
fn a_statement_with_a_part_written_otherwise_is_refused_on_its_line_or_read_as_written() {
    for (_, line) in every_statement() {
        assert_eq!(written(&words(line)), line, "the words make the line again");
        for (refused, made) in otherwise(line) {
            let text = format!("; the base: why\n{made}\n");
            match Policy::read(&text) {
                Ok(policy) => {
                    assert!(!refused, "read: {made}");
                    assert_eq!(policy.text(), text, "{made}");
                }
                Err(error) => assert_eq!(error.at.line(), 2, "{made}"),
            }
        }
    }
}

/// The statement a one-statement text holds, or the refusal of the text.
fn only(text: &str) -> Result<Statement, Refused> {
    Policy::read(text)
        .map(|policy| policy.statements().cloned().collect::<Vec<_>>())
        .map(|statements| statements[0].clone())
        .map_err(|error| error.refused)
}

/// Verifies: M4.311. Technique: decision-table. Oracle: specification
/// (the CIL reference: a category set is its names, `(range first last)`
/// a run; `range` is reserved for categories, `__cil_is_reserved_name`).
/// The decision `(range low high)` turns on the first word and the count.
#[test]
fn categories_are_a_run_only_as_range_and_two_names() {
    let conditions = [
        Condition {
            name: "first",
            levels: &["range", "a name"],
        },
        Condition {
            name: "count",
            levels: &["two", "three", "four"],
        },
    ];
    let words = |rule: &[usize]| {
        let mut words = vec![["range", "a0"][rule[0]]];
        words.extend(&["c0", "c1", "c2"][..=rule[1]]);
        words
    };
    let judged = judge(
        &conditions,
        |rule| {
            only(&format!(
                "; the base: why\n(sensitivitycategory s0 ({}))\n",
                words(rule).join(" ")
            ))
        },
        |rule| {
            let categories = match rule {
                [0, 1] => Categories::Run {
                    first: name("c0"),
                    last: name("c1"),
                },
                [0, _] => {
                    return Err(Refused::Value(Invalid::ReservedName("range".to_owned())));
                }
                _ => Categories::Each(names(&words(rule))),
            };
            Ok(Statement::SensitivityCategory {
                sensitivity: name("s0"),
                categories,
            })
        },
    )
    .expect("the reference's verdict");
    assert_eq!(judged.rules(), 6);
    assert_eq!(
        judged.pairs(),
        Ok(vec![
            Pair {
                condition: "first".to_owned(),
                one: "first=range, count=two".to_owned(),
                other: "first=a name, count=two".to_owned(),
            },
            Pair {
                condition: "count".to_owned(),
                one: "first=range, count=two".to_owned(),
                other: "first=range, count=three".to_owned(),
            },
        ])
    );
}

/// Verifies: M4.311. Technique: decision-table. Oracle: specification
/// (the CIL reference's `mlsconstrain`: two level operands compare
/// levels; a type operand and a list of types compare a type, by `eq` or
/// `neq` alone). The decision turns on the left operand, the right's
/// form and the relation.
#[test]
fn a_comparison_is_of_levels_or_of_types_by_its_operands() {
    let conditions = [
        Condition {
            name: "left",
            levels: &["h1", "t1"],
        },
        Condition {
            name: "right",
            levels: &["a word", "a list"],
        },
        Condition {
            name: "relation",
            levels: &["dom", "eq"],
        },
    ];
    let relations = [Relation::Dominates, Relation::Equal];
    let judged = judge(
        &conditions,
        |rule| {
            only(&format!(
                "; the base: why\n(mlsconstrain (file (read)) ({} {} {}))\n",
                ["dom", "eq"][rule[2]],
                ["h1", "t1"][rule[0]],
                ["h2", "(h2)"][rule[1]]
            ))
        },
        |rule| {
            let constraint = match rule {
                [0, 0, relation] => Constraint::levels(relations[*relation], LevelPair::HighHigh),
                [1, 1, 1] => Constraint::types(Subject::Source, Membership::Among, names(&["h2"])),
                _ => {
                    return Err(form(
                        "expression",
                        "(and|or e e), (not e), (eq|neq|dom|domby|incomp operand operand)",
                    ));
                }
            };
            Ok(Statement::MlsConstrain {
                class: name("file"),
                permissions: names(&["read"]),
                constraint,
            })
        },
    )
    .expect("the reference's verdict");
    assert_eq!(judged.rules(), 8);
    let first = "left=h1, right=a word, relation=dom";
    assert_eq!(
        judged.pairs(),
        Ok(vec![
            Pair {
                condition: "left".to_owned(),
                one: first.to_owned(),
                other: "left=t1, right=a word, relation=dom".to_owned(),
            },
            Pair {
                condition: "right".to_owned(),
                one: first.to_owned(),
                other: "left=h1, right=a list, relation=dom".to_owned(),
            },
            Pair {
                condition: "relation".to_owned(),
                one: first.to_owned(),
                other: "left=h1, right=a word, relation=eq".to_owned(),
            },
        ])
    );
}
