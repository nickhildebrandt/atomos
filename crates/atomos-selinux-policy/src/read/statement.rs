// SPDX-License-Identifier: Apache-2.0

//! A statement read from its list: its keyword, then its parts in the form
//! [`crate::Statement::text`] writes them.
//!
//! The form is read here and the spelling by the reader's comparison with
//! the print ([`super`]): a name in quotes or a number with a leading
//! nought is read as its value here and refused there.

use std::slice;

use super::lexer::{Kind, Node};
use super::{Fault, Refused};
use crate::constraint::{
    Constraint, LevelPair, Membership, Operand, Relation, Subject, Transition,
};
use crate::model::{
    Access, Capability, Categories, Context, FileKind, Labelling, Level, Ports, Protocol, Range,
    Statement, Target,
};
use crate::name::{
    FilePattern, FileSystemName, FileSystemPath, Invalid, Name, NameList, NameSet, ObjectName,
    Permissions,
};

/// Each keyword of the model and its form, as a refusal names it.
const FORMS: [(&str, &str); 33] = [
    ("class", "(class name (permission ...))"),
    ("common", "(common name (permission ...))"),
    ("classcommon", "(classcommon class common)"),
    ("classorder", "(classorder (class ...))"),
    ("sid", "(sid name)"),
    ("sidorder", "(sidorder (sid ...))"),
    ("sidcontext", "(sidcontext sid (user role type range))"),
    ("policycap", "(policycap capability)"),
    ("type", "(type name)"),
    ("typeattribute", "(typeattribute name)"),
    (
        "typeattributeset",
        "(typeattributeset attribute (member ...))",
    ),
    ("role", "(role name)"),
    ("roletype", "(roletype role type)"),
    ("user", "(user name)"),
    ("userrole", "(userrole user role)"),
    ("userlevel", "(userlevel user (sensitivity categories))"),
    ("userrange", "(userrange user (low high))"),
    ("sensitivity", "(sensitivity name)"),
    ("sensitivityorder", "(sensitivityorder (sensitivity ...))"),
    ("category", "(category name)"),
    ("categoryorder", "(categoryorder (category ...))"),
    (
        "sensitivitycategory",
        "(sensitivitycategory sensitivity (category ...))",
    ),
    ("allow", "(allow source target (class (permission ...)))"),
    (
        "auditallow",
        "(auditallow source target (class (permission ...)))",
    ),
    (
        "neverallow",
        "(neverallow source target (class (permission ...)))",
    ),
    (
        "typetransition",
        "(typetransition source target class [\"object\"] type)",
    ),
    (
        "rangetransition",
        "(rangetransition source target class (low high))",
    ),
    (
        "mlsconstrain",
        "(mlsconstrain (class (permission ...)) expression)",
    ),
    ("mlsvalidatetrans", "(mlsvalidatetrans class expression)"),
    (
        "filecon",
        "(filecon \"pattern\" kind (user role type range))",
    ),
    (
        "fsuse",
        "(fsuse xattr|task|trans file_system (user role type range))",
    ),
    (
        "genfscon",
        "(genfscon file_system \"path\" [kind] (user role type range))",
    ),
    (
        "portcon",
        "(portcon protocol port|(first last) (user role type range))",
    ),
];

/// The statement of the list at `at` holding `items`.
pub(super) fn statement(at: usize, items: &[Node]) -> Result<Statement, Fault> {
    let mut nodes = items.iter();
    let Some(first) = nodes.next() else {
        return Err(Fault::new(at, Refused::Keywordless));
    };
    let Kind::Atom(word) = &first.kind else {
        return Err(Fault::new(first.at, Refused::Keywordless));
    };
    let Some(&(keyword, form)) = FORMS.iter().find(|(keyword, _)| keyword == word) else {
        return Err(Fault::new(first.at, Refused::Unwritten(word.clone())));
    };
    let mut parts = Parts {
        nodes,
        at,
        keyword,
        form,
    };
    let statement = parts.statement()?;
    parts.end()?;
    Ok(statement)
}

/// The parts of one statement after its keyword, read in turn.
struct Parts<'a> {
    nodes: slice::Iter<'a, Node>,
    /// Where the statement begins: where a missing part is refused.
    at: usize,
    keyword: &'static str,
    form: &'static str,
}

impl<'a> Parts<'a> {
    fn statement(&mut self) -> Result<Statement, Fault> {
        match self.keyword {
            "allow" | "auditallow" | "neverallow" | "typetransition" | "rangetransition"
            | "mlsconstrain" | "mlsvalidatetrans" | "filecon" | "fsuse" | "genfscon"
            | "portcon" => self.rule(),
            _ => self.declaration(),
        }
    }

    /// A statement that declares a name, orders names or ties them
    /// together.
    fn declaration(&mut self) -> Result<Statement, Fault> {
        Ok(match self.keyword {
            "class" => Statement::Class {
                name: self.name()?,
                permissions: match self.list()? {
                    (_, []) => None,
                    items => Some(permissions(items)?),
                },
            },
            "common" => Statement::Common {
                name: self.name()?,
                permissions: permissions(self.list()?)?,
            },
            "classcommon" => Statement::ClassCommon {
                class: self.name()?,
                common: self.name()?,
            },
            "classorder" => Statement::ClassOrder(name_list(self.list()?)?),
            "sid" => Statement::Sid(self.name()?),
            "sidorder" => Statement::SidOrder(name_list(self.list()?)?),
            "sidcontext" => Statement::SidContext {
                sid: self.name()?,
                context: self.context()?,
            },
            "policycap" => {
                let (at, word) = self.atom()?;
                let capability = Capability::ALL
                    .into_iter()
                    .find(|capability| capability.word() == word)
                    .ok_or_else(|| Fault::new(at, Refused::Capability(word.to_owned())))?;
                Statement::PolicyCapability(capability)
            }
            "type" => Statement::Type(self.name()?),
            "typeattribute" => Statement::TypeAttribute(self.name()?),
            "typeattributeset" => Statement::TypeAttributeSet {
                attribute: self.name()?,
                members: name_set(self.list()?)?,
            },
            "role" => Statement::Role(self.name()?),
            "roletype" => Statement::RoleType {
                role: self.name()?,
                kind: self.name()?,
            },
            "user" => Statement::User(self.name()?),
            "userrole" => Statement::UserRole {
                user: self.name()?,
                role: self.name()?,
            },
            "userlevel" => Statement::UserLevel {
                user: self.name()?,
                level: self.level()?,
            },
            "userrange" => Statement::UserRange {
                user: self.name()?,
                range: self.range()?,
            },
            "sensitivity" => Statement::Sensitivity(self.name()?),
            "sensitivityorder" => Statement::SensitivityOrder(name_list(self.list()?)?),
            "category" => Statement::Category(self.name()?),
            "categoryorder" => Statement::CategoryOrder(name_list(self.list()?)?),
            _ => Statement::SensitivityCategory {
                sensitivity: self.name()?,
                categories: self.categories()?,
            },
        })
    }

    /// A statement that allows, forbids, transitions or labels.
    fn rule(&mut self) -> Result<Statement, Fault> {
        Ok(match self.keyword {
            "allow" | "auditallow" | "neverallow" => {
                let access = match self.keyword {
                    "allow" => Access::Allow,
                    "auditallow" => Access::AuditAllow,
                    _ => Access::NeverAllow,
                };
                let source = self.name()?;
                let target = self.target()?;
                let (class, permissions) = self.permissions()?;
                Statement::Access {
                    access,
                    source,
                    target,
                    class,
                    permissions,
                }
            }
            "typetransition" => self.type_transition()?,
            "rangetransition" => Statement::RangeTransition {
                source: self.name()?,
                target: self.name()?,
                class: self.name()?,
                range: self.range()?,
            },
            "mlsconstrain" => {
                let (class, permissions) = self.permissions()?;
                let constraint = self.constraint::<Subject>()?;
                Statement::MlsConstrain {
                    class,
                    permissions,
                    constraint,
                }
            }
            "mlsvalidatetrans" => Statement::MlsValidateTransition {
                class: self.name()?,
                constraint: self.constraint::<Transition>()?,
            },
            "filecon" => {
                let (at, pattern) = self.atom()?;
                Statement::FileContext {
                    pattern: FilePattern::new(pattern).map_err(|invalid| value(at, invalid))?,
                    kind: self.word(&FileKind::ALL, FileKind::word)?,
                    context: self.context()?,
                }
            }
            "fsuse" => Statement::FileSystemUse {
                labelling: self.word(&Labelling::ALL, Labelling::word)?,
                file_system: self.file_system()?,
                context: self.context()?,
            },
            "genfscon" => self.generic_file_system_context()?,
            _ => Statement::PortContext {
                protocol: self.word(&Protocol::ALL, Protocol::word)?,
                ports: self.ports()?,
                context: self.context()?,
            },
        })
    }

    fn type_transition(&mut self) -> Result<Statement, Fault> {
        let source = self.name()?;
        let target = self.target()?;
        let class = self.name()?;
        let (at, fourth) = self.atom()?;
        let rest = self.nodes.as_slice();
        if rest.is_empty() {
            return Ok(Statement::TypeTransition {
                source,
                target,
                class,
                object: None,
                result: Name::new(fourth).map_err(|invalid| value(at, invalid))?,
            });
        }
        Ok(Statement::TypeTransition {
            source,
            target,
            class,
            object: Some(ObjectName::new(fourth).map_err(|invalid| value(at, invalid))?),
            result: self.name()?,
        })
    }

    fn generic_file_system_context(&mut self) -> Result<Statement, Fault> {
        let file_system = self.file_system()?;
        let (at, path) = self.atom()?;
        let path = FileSystemPath::new(path).map_err(|invalid| value(at, invalid))?;
        // No kind is every kind; `any` written is read as it, and refused
        // where the print, which writes no kind, differs.
        let kind = match self.nodes.as_slice().first() {
            Some(Node {
                kind: Kind::Atom(_),
                ..
            }) => self.word(&FileKind::ALL, FileKind::word)?,
            _ => FileKind::Any,
        };
        Ok(Statement::GenericFileSystemContext {
            file_system,
            path,
            kind,
            context: self.context()?,
        })
    }

    /// The next part, or a refusal of the statement's form; a comment is
    /// no part.
    fn next(&mut self) -> Result<&'a Node, Fault> {
        match self.nodes.next() {
            Some(Node {
                at,
                kind: Kind::Comment(_),
            }) => Err(Fault::new(*at, Refused::Comment)),
            Some(node) => Ok(node),
            None => Err(self.malformed(self.at)),
        }
    }

    /// The end of the statement, or a refusal of the part after it.
    fn end(&mut self) -> Result<(), Fault> {
        match self.nodes.next() {
            Some(Node {
                at,
                kind: Kind::Comment(_),
            }) => Err(Fault::new(*at, Refused::Comment)),
            Some(node) => Err(self.malformed(node.at)),
            None => Ok(()),
        }
    }

    fn malformed(&self, at: usize) -> Fault {
        Fault::new(
            at,
            Refused::Form {
                keyword: self.keyword,
                form: self.form,
            },
        )
    }

    fn atom(&mut self) -> Result<(usize, &'a str), Fault> {
        let node = self.next()?;
        atom(node).ok_or_else(|| self.malformed(node.at))
    }

    fn list(&mut self) -> Result<(usize, &'a [Node]), Fault> {
        let node = self.next()?;
        list(node).ok_or_else(|| self.malformed(node.at))
    }

    fn name(&mut self) -> Result<Name, Fault> {
        let (at, text) = self.atom()?;
        Name::new(text).map_err(|invalid| value(at, invalid))
    }

    fn file_system(&mut self) -> Result<FileSystemName, Fault> {
        let (at, text) = self.atom()?;
        FileSystemName::new(text).map_err(|invalid| value(at, invalid))
    }

    /// One of `words`, by the word `word` gives each.
    fn word<T: Copy>(&mut self, words: &[T], word: impl Fn(T) -> &'static str) -> Result<T, Fault> {
        let (at, text) = self.atom()?;
        words
            .iter()
            .copied()
            .find(|&each| word(each) == text)
            .ok_or_else(|| self.malformed(at))
    }

    fn target(&mut self) -> Result<Target, Fault> {
        let (at, text) = self.atom()?;
        if text == "self" {
            return Ok(Target::Itself);
        }
        Ok(Target::Named(
            Name::new(text).map_err(|invalid| value(at, invalid))?,
        ))
    }

    /// `(class (permission ...))`.
    fn permissions(&mut self) -> Result<(Name, NameSet), Fault> {
        let (at, items) = self.list()?;
        match items {
            [class, permissions] => {
                let (class_at, class) = atom(class).ok_or_else(|| self.malformed(class.at))?;
                let class = Name::new(class).map_err(|invalid| value(class_at, invalid))?;
                let permissions =
                    list(permissions).ok_or_else(|| self.malformed(permissions.at))?;
                Ok((class, name_set(permissions)?))
            }
            _ => Err(self.malformed(at)),
        }
    }

    fn ports(&mut self) -> Result<Ports, Fault> {
        let node = self.next()?;
        if let Some((at, text)) = atom(node) {
            return Ok(Ports::one(port(at, text)?));
        }
        match list(node) {
            Some((at, [first, last])) => {
                let (first_at, first) = atom(first).ok_or_else(|| self.malformed(first.at))?;
                let (last_at, last) = atom(last).ok_or_else(|| self.malformed(last.at))?;
                Ports::range(port(first_at, first)?, port(last_at, last)?)
                    .map_err(|invalid| value(at, invalid))
            }
            _ => Err(self.malformed(node.at)),
        }
    }

    fn categories(&mut self) -> Result<Categories, Fault> {
        let node = self.next()?;
        categories(node).ok_or_else(|| self.malformed(node.at))?
    }

    fn level(&mut self) -> Result<Level, Fault> {
        let node = self.next()?;
        level(node).ok_or_else(|| self.malformed(node.at))?
    }

    fn range(&mut self) -> Result<Range, Fault> {
        let node = self.next()?;
        range(node).ok_or_else(|| self.malformed(node.at))?
    }

    fn context(&mut self) -> Result<Context, Fault> {
        let node = self.next()?;
        let malformed = self.malformed(node.at);
        match list(node) {
            Some((_, [user, role, kind, range_node])) => Ok(Context {
                user: name(user).ok_or_else(|| malformed.clone())??,
                role: name(role).ok_or_else(|| malformed.clone())??,
                kind: name(kind).ok_or_else(|| malformed.clone())??,
                range: range(range_node).ok_or(malformed)??,
            }),
            _ => Err(malformed),
        }
    }

    fn constraint<O: Operand>(&mut self) -> Result<Constraint<O>, Fault> {
        let node = self.next()?;
        constraint(node).ok_or_else(|| self.malformed(node.at))?
    }
}

/// A value refused by its type at `at`.
fn value(at: usize, invalid: Invalid) -> Fault {
    Fault::new(at, Refused::Value(invalid))
}

fn atom(node: &Node) -> Option<(usize, &str)> {
    match &node.kind {
        Kind::Atom(text) => Some((node.at, text)),
        _ => None,
    }
}

fn list(node: &Node) -> Option<(usize, &[Node])> {
    match &node.kind {
        Kind::List(items) => Some((node.at, items)),
        _ => None,
    }
}

/// The name `node` is: none where it is no atom, a refusal where it is no
/// name.
fn name(node: &Node) -> Option<Result<Name, Fault>> {
    atom(node).map(|(at, text)| Name::new(text).map_err(|invalid| value(at, invalid)))
}

/// The names of a list, each an atom; a comment among them is refused.
fn names((_, items): (usize, &[Node])) -> Result<Vec<Name>, Fault> {
    items
        .iter()
        .map(|item| match &item.kind {
            Kind::Atom(text) => Name::new(text).map_err(|invalid| value(item.at, invalid)),
            Kind::Comment(_) => Err(Fault::new(item.at, Refused::Comment)),
            Kind::List(_) => Err(Fault::new(
                item.at,
                Refused::Form {
                    keyword: "name list",
                    form: "(name ...)",
                },
            )),
        })
        .collect()
}

fn name_set(items: (usize, &[Node])) -> Result<NameSet, Fault> {
    let at = items.0;
    NameSet::new(names(items)?).map_err(|invalid| value(at, invalid))
}

fn name_list(items: (usize, &[Node])) -> Result<NameList, Fault> {
    let at = items.0;
    NameList::new(names(items)?).map_err(|invalid| value(at, invalid))
}

fn permissions(items: (usize, &[Node])) -> Result<Permissions, Fault> {
    let at = items.0;
    Permissions::new(name_list(items)?).map_err(|invalid| value(at, invalid))
}

fn port(at: usize, text: &str) -> Result<u16, Fault> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Fault::new(at, Refused::Port(text.to_owned())));
    }
    text.parse()
        .map_err(|_| Fault::new(at, Refused::Port(text.to_owned())))
}

/// `(category ...)` or `(range first last)`: none where `node` is no list.
fn categories(node: &Node) -> Option<Result<Categories, Fault>> {
    let (at, items) = list(node)?;
    if let [first, low, high] = items
        && atom(first).is_some_and(|(_, word)| word == "range")
    {
        let run = || -> Result<Categories, Fault> {
            Ok(Categories::Run {
                first: name(low).ok_or_else(|| range_form(low.at))??,
                last: name(high).ok_or_else(|| range_form(high.at))??,
            })
        };
        return Some(run());
    }
    Some(name_set((at, items)).map(Categories::Each))
}

fn range_form(at: usize) -> Fault {
    Fault::new(
        at,
        Refused::Form {
            keyword: "range",
            form: "(range first last)",
        },
    )
}

fn level_form(at: usize) -> Fault {
    Fault::new(
        at,
        Refused::Form {
            keyword: "level",
            form: "(sensitivity [categories])",
        },
    )
}

/// `(sensitivity)` or `(sensitivity categories)`.
fn level(node: &Node) -> Option<Result<Level, Fault>> {
    let (at, items) = list(node)?;
    Some(match items {
        [sensitivity] => name(sensitivity)
            .ok_or_else(|| level_form(sensitivity.at))
            .and_then(|name| {
                Ok(Level {
                    sensitivity: name?,
                    categories: None,
                })
            }),
        [sensitivity, held] => name(sensitivity)
            .ok_or_else(|| level_form(sensitivity.at))
            .and_then(|name| {
                Ok(Level {
                    sensitivity: name?,
                    categories: Some(categories(held).ok_or_else(|| level_form(held.at))??),
                })
            }),
        _ => Err(level_form(at)),
    })
}

/// `(low high)`.
fn range(node: &Node) -> Option<Result<Range, Fault>> {
    let (at, items) = list(node)?;
    let form = || {
        Fault::new(
            at,
            Refused::Form {
                keyword: "range",
                form: "(low high)",
            },
        )
    };
    Some(match items {
        [low, high] => level(low).ok_or_else(form).and_then(|low| {
            Ok(Range {
                low: low?,
                high: level(high).ok_or_else(form)??,
            })
        }),
        _ => Err(form()),
    })
}

/// A constraint's expression: none where `node` is no list.
fn constraint<O: Operand>(node: &Node) -> Option<Result<Constraint<O>, Fault>> {
    let (at, items) = list(node)?;
    let form = Fault::new(
        at,
        Refused::Form {
            keyword: "expression",
            form: "(and|or e e), (not e), (eq|neq|dom|domby|incomp operand operand)",
        },
    );
    let nested = |made: Result<Constraint<O>, Invalid>| made.map_err(|invalid| value(at, invalid));
    let inner = |node: &Node| constraint::<O>(node).unwrap_or_else(|| Err(form.clone()));
    let [operator, operands @ ..] = items else {
        return Some(Err(form));
    };
    let Some((_, operator)) = atom(operator) else {
        return Some(Err(form));
    };
    Some(match (operator, operands) {
        ("and", [left, right]) => inner(left)
            .and_then(|left| Ok((left, inner(right)?)))
            .and_then(|(left, right)| nested(Constraint::and(left, right))),
        ("or", [left, right]) => inner(left)
            .and_then(|left| Ok((left, inner(right)?)))
            .and_then(|(left, right)| nested(Constraint::or(left, right))),
        ("not", [only]) => inner(only).and_then(|only| nested(Constraint::negation(only))),
        (word, [left, right]) => comparison(word, left, right).unwrap_or(Err(form)),
        _ => Err(form),
    })
}

/// A comparison: none where it is no comparison the model holds.
fn comparison<O: Operand>(
    word: &str,
    left: &Node,
    right: &Node,
) -> Option<Result<Constraint<O>, Fault>> {
    let relation = Relation::ALL
        .into_iter()
        .find(|relation| relation.word() == word)?;
    let (_, left_word) = atom(left)?;
    if let Some((_, right_word)) = atom(right)
        && let Some(pair) = LevelPair::ALL
            .into_iter()
            .find(|pair| pair.words() == (left_word, right_word))
    {
        return Some(Ok(Constraint::levels(relation, pair)));
    }
    let operand = O::all()
        .iter()
        .copied()
        .find(|operand| operand.word() == left_word)?;
    let membership = match relation {
        Relation::Equal => Membership::Among,
        Relation::Unequal => Membership::NotAmong,
        _ => return None,
    };
    // Types are a list, always: CIL reads a bare `t2` as an operand.
    let types = name_set(list(right)?);
    Some(types.map(|types| Constraint::types(operand, membership, types)))
}
