// SPDX-License-Identifier: Apache-2.0

//! §5d.49, the desktop's one motion: no program of the desktop moves by a
//! duration or a curve of its own.
//!
//! Decision 0257 gives the desktop one duration and two curves -- one for
//! what fades, one for what moves -- held by one leaf crate,
//! `atomos-motion`. The kit's motion module, `atomos_desktop_kit::motion`,
//! gives them to libadwaita's animations, and its stylesheet flashes a
//! surface by them; the compositor, which draws without GTK, computes its
//! frames by them. That is the construction; this rule holds everything
//! else to it, so that a second motion cannot come back.
//!
//! [`RULE`]: in the code of every crate outside its tests but
//! `atomos-motion` and the kit's motion module, no name of libadwaita's
//! animations or easings -- `TimedAnimation`, `SpringAnimation`,
//! `PropertyAnimationTarget`, `CallbackAnimationTarget`, `Easing` -- and no
//! curve of its own, a name `ease`, `ease_...` or `EASE_...`, wherever it
//! is written, in a macro's tokens too; no string that holds a
//! `cubic-bezier`; and in no stylesheet under a crate's `data/` but the
//! kit's own a transition, an animation or keyframes, comments aside. A
//! control's state moves as libadwaita's stylesheet has it, and a size a
//! breakpoint chooses changes at once.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: a motion computed by hand without a curve's name -- a value
//! stepped on a timer, an opacity set on each tick -- which review holds,
//! as the rulebook's R20.12 says.

use syn::visit::{self, Visit};

use crate::syntax::{self, is_production, is_test, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-MOTION-1";

/// The crates the rule reads: every one.
const PLACES: &[&str] = &["crates/"];

/// The places that hold the one motion, which the rule does not read --
/// and the rule's own source, whose cases write what it finds.
const THE_MOTION: &[&str] = &[
    "crates/atomos-conformance/src/motion.rs",
    "crates/atomos-motion/",
    "crates/atomos-desktop-kit/src/motion.rs",
    "crates/atomos-desktop-kit/data/kit.css",
];

/// libadwaita's animations and easings, by their names.
const ANIMATIONS: &[&str] = &[
    "CallbackAnimationTarget",
    "Easing",
    "PropertyAnimationTarget",
    "SpringAnimation",
    "TimedAnimation",
];

/// What a finding says, after what it found.
const INSTEAD: &str = "the desktop moves by atomos_desktop_kit::motion, and the compositor by \
                       atomos_motion's duration and curves (decision 0257)";

/// A place in a file, and what is wrong there.
type Place = (usize, usize, String);

/// What a name says, where it names a motion of its own.
fn moving(name: &str) -> Option<String> {
    if ANIMATIONS.contains(&name) {
        return Some(format!("names libadwaita's {name}; {INSTEAD}"));
    }
    (name == "ease" || name.starts_with("ease_") || name.starts_with("EASE_"))
        .then(|| format!("names a curve of its own, {name}; {INSTEAD}"))
}

/// What a string says, where it holds a curve of its own.
fn curved(text: &str) -> Option<String> {
    text.contains("cubic-bezier")
        .then(|| format!("holds a cubic-bezier, a curve of its own; {INSTEAD}"))
}

/// The reader of a Rust file: every name and string of its code outside
/// the tests that moves by itself.
struct Reader {
    places: Vec<Place>,
}

impl Reader {
    /// The finding `said` at `span`.
    fn found(&mut self, span: proc_macro2::Span, said: String) {
        let (line, column) = syntax::place(span);
        self.places.push((line, column, said));
    }

    /// Every name and string in a macro's tokens.
    fn tokens(&mut self, stream: proc_macro2::TokenStream) {
        for token in stream {
            match token {
                proc_macro2::TokenTree::Ident(ident) => {
                    if let Some(said) = moving(&ident.to_string()) {
                        self.found(ident.span(), said);
                    }
                }
                proc_macro2::TokenTree::Literal(literal) => {
                    if let Some(said) = curved(&literal.to_string()) {
                        self.found(literal.span(), said);
                    }
                }
                proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                proc_macro2::TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_ident(&mut self, ident: &'ast proc_macro2::Ident) {
        if let Some(said) = moving(&ident.to_string()) {
            self.found(ident.span(), said);
        }
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        if let Some(said) = curved(&literal.value()) {
            self.found(literal.span(), said);
        }
    }

    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        // A documentation comment is a comment: it may name upstream's
        // curve it is ported from.
        if !attribute.path().is_ident("doc") {
            visit::visit_attribute(self, attribute);
        }
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        self.tokens(invoked.tokens.clone());
        visit::visit_macro(self, invoked);
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attributes: &[syn::Attribute] = match item {
            syn::Item::Fn(function) => &function.attrs,
            syn::Item::Impl(block) => &block.attrs,
            syn::Item::Mod(module) => &module.attrs,
            _ => &[],
        };
        if !is_test(attributes) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }
}

/// The numbers of the lines of a stylesheet that set a transition or an
/// animation, or name keyframes, comments aside.
fn moving_lines(text: &str) -> Vec<usize> {
    let mut commented = false;
    let mut lines = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let mut code = String::new();
        let mut rest = line;
        loop {
            if commented {
                let Some(end) = rest.find("*/") else { break };
                rest = &rest[end + 2..];
                commented = false;
            } else if let Some(start) = rest.find("/*") {
                code.push_str(&rest[..start]);
                rest = &rest[start + 2..];
                commented = true;
            } else {
                code.push_str(rest);
                break;
            }
        }
        if ["transition", "animation", "@keyframes"]
            .iter()
            .any(|word| code.contains(word))
        {
            lines.push(number + 1);
        }
    }
    lines
}

/// Every place in the crates' code and stylesheets that moves by itself.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, (line, column, message): Place| Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    };
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if THE_MOTION.iter().any(|place| path.starts_with(place)) {
            continue;
        }
        if is_production(path) {
            match syntax::read(path, bytes, ID) {
                Err(unread) => findings.push(unread),
                Ok(file) => {
                    let mut reader = Reader { places: Vec::new() };
                    reader.visit_file(&file);
                    findings.extend(reader.places.into_iter().map(|place| finding(path, place)));
                }
            }
        } else if std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "css")
            && within_crate(path).starts_with("data/")
        {
            let Ok(text) = std::str::from_utf8(bytes) else {
                findings.push(finding(
                    path,
                    (
                        0,
                        0,
                        "is no stylesheet the rule can read (not UTF-8)".to_owned(),
                    ),
                ));
                continue;
            };
            findings.extend(moving_lines(text).into_iter().map(|line| {
                finding(
                    path,
                    (
                        line,
                        0,
                        format!(
                            "sets a transition or an animation; a control's state moves as \
                             libadwaita's stylesheet has it, a surface flashes by the kit's \
                             motion::FLASH; {INSTEAD}"
                        ),
                    ),
                )
            }));
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the desktop moves by one duration and two curves, atomos-motion's alone",
    verifies: &[],
    // A construction (decision 0279): the desktop's one motion is
    // atomos-motion's and the kit's, and no other code bypasses it.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs", "css"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "libadwaita's timed animation made by an app",
            files: &[(
                "crates/atomos-alpha/src/window/mod.rs",
                "fn f(w: &gtk::Widget) { adw::TimedAnimation::builder().widget(w).build().play(); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/window/mod.rs",
                line: 1,
                says: "names libadwaita's TimedAnimation",
            }]),
        },
        Breaker {
            name: "libadwaita's easing imported under another name",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "use adw::Easing as E;\nfn f() -> E { E::Linear }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "names libadwaita's Easing",
            }]),
        },
        Breaker {
            name: "a curve of the compositor's own",
            files: &[(
                "crates/atomos-compositor/src/desktop/overview.rs",
                "pub fn ease_out_quad(t: f64) -> f64 { t * (2.0 - t) }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-compositor/src/desktop/overview.rs",
                line: 1,
                says: "names a curve of its own, ease_out_quad",
            }]),
        },
        Breaker {
            name: "an animation in a macro's tokens",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { glib::clone!(move || adw::SpringAnimation::builder().build()); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "names libadwaita's SpringAnimation",
            }]),
        },
        Breaker {
            name: "a CSS curve in a macro's string",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() -> String { format!(\"transition: 1s cubic-bezier(0, 0, 1, 1)\") }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "holds a cubic-bezier, a curve of its own",
            }]),
        },
        Breaker {
            name: "a CSS curve in a string",
            files: &[(
                "crates/atomos-alpha/build.rs",
                "const CSS: &str = \"a { transition: 1s cubic-bezier(0, 0, 1, 1); }\";",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/build.rs",
                line: 1,
                says: "holds a cubic-bezier, a curve of its own",
            }]),
        },
        Breaker {
            name: "a stylesheet's transition after a comment that names one",
            files: &[(
                "crates/atomos-alpha/data/style.css",
                "/* A card: no transition\n   here, nor an animation. */\n.card { color: red; }\n\
                 .card { transition: 100ms ease-out; }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/data/style.css",
                line: 4,
                says: "sets a transition or an animation",
            }]),
        },
        Breaker {
            name: "a stylesheet's keyframes after a comment closed on its line",
            files: &[(
                "crates/atomos-alpha/data/icons/style.css",
                ".a { color: red; } /* a */ @keyframes bell { 50% { color: red; } }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/data/icons/style.css",
                line: 1,
                says: "sets a transition or an animation",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f( {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the one motion's own places",
            files: &[
                (
                    "crates/atomos-motion/src/lib.rs",
                    "pub fn ease(t: f64) -> f64 { t }",
                ),
                (
                    "crates/atomos-desktop-kit/src/motion.rs",
                    "pub const fn easing() -> adw::Easing { adw::Easing::Ease }",
                ),
                (
                    "crates/atomos-desktop-kit/data/kit.css",
                    "window.flash .top-bar { animation: flash 200ms ease; }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the kit's motion used, and the curves named in comments and tests",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "//! Upstream blinked by an endless `cubic-bezier(1, 0, 0, 1)`.\n\
                     // Not EASE_OUT_QUAD, gnome-shell's.\n\
                     /// Not `TimedAnimation`'s own `cubic-bezier`.\n\
                     #[derive(Debug)]\nstruct A;\n\
                     fn f(w: &gtk::Widget) { atomos_desktop_kit::motion::FadeOut::new(w).play(); }\n\
                     fn eased(t: f64) -> f64 { atomos_motion::Curve::Move.at(t) }\n\
                     #[cfg(test)]\nmod tests { fn g() { adw::Easing::Ease.ease(0.5); } }\n\
                     #[test]\nfn h() { let _ = adw::TimedAnimation::builder(); }\n\
                     #[cfg(test)]\nimpl A { fn i() { adw::Easing::Linear; } }\n\
                     impl A { #[cfg(test)] fn j() { adw::Easing::Linear; } fn k() {} }\n\
                     fn l() { glib::clone!(move || vec![\"a\", \"b\"]); }\n",
                ),
                (
                    "crates/atomos-alpha/tests/window.rs",
                    "fn f() { adw::TimedAnimation::builder(); }",
                ),
                (
                    "crates/atomos-alpha/data/style.css",
                    "/* No transition here,\n   nor an animation. */\n.card { color: red; }\n",
                ),
                (
                    "crates/atomos-alpha/tests/fixtures/style.css",
                    ".a { transition: 1s; }",
                ),
                ("crates/atomos-alpha/data/notes.txt", "transition"),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, moving_lines};
    use crate::Tree;

    #[test]
    fn a_stylesheet_that_is_no_text_is_found() {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-alpha/data/style.css", vec![0xff, 0xfe]);
        let found = (RULE.check)(&tree);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].message,
            "is no stylesheet the rule can read (not UTF-8)"
        );
    }

    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/src/window/mod.rs:1:30: names libadwaita's TimedAnimation; \
                 the desktop moves by atomos_desktop_kit::motion, and the compositor by \
                 atomos_motion's duration and curves (decision 0257) (C-MOTION-1)"
            ]
        );
        let found = (RULE.check)(&RULE.breakers.all()[6].tree());
        assert_eq!(
            found.iter().map(|finding| finding.line).collect::<Vec<_>>(),
            [4]
        );
    }

    #[test]
    fn a_comment_of_several_lines_hides_what_it_holds() {
        assert_eq!(
            moving_lines("/* transition\nanimation\n*/ .a { }\n.b { animation: x 1s; }"),
            [4]
        );
        assert_eq!(
            moving_lines("/* open */ /* still\nopen"),
            Vec::<usize>::new()
        );
    }
}
