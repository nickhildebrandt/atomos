// SPDX-License-Identifier: GPL-3.0-or-later

//! The trees lib/equation-parser.vala's grammar makes, as far as their
//! shape is this port's own: a call's arguments are parsed each in a
//! window of the one token list, which their trees share, so that nesting
//! copies no token.

use std::sync::Arc;

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::lexer::{self, Names};
use atomos_calculator_model::parser::{self, NodeKind, Tree};

/// The names of the parsed expressions: `sin` and `f` are functions, `x`
/// a variable.
struct SharingNames;

impl Names for SharingNames {
    fn is_function(&self, name: &str) -> bool {
        matches!(name, "sin" | "f")
    }

    fn is_unit(&self, _name: &str) -> bool {
        false
    }

    fn is_variable(&self, name: &str) -> bool {
        name == "x"
    }

    fn is_conversion_keyword(&self, _lowered: &str) -> bool {
        false
    }
}

/// An expression lexed and parsed in decimal.
fn parsed(expression: &str) -> Tree {
    let mut budget = Budget::new(Limits::interactive());
    let lexed = lexer::lex(expression, 10, &SharingNames, &mut budget)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    parser::read(lexed.tokens, &lexed.failures, &SharingNames, &budget, 0)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// The trees of a tree's calls' arguments, depth first.
fn argument_trees(tree: &Tree) -> Vec<&Tree> {
    let mut found = Vec::new();
    for node in &tree.nodes {
        if let NodeKind::FunctionArguments { arguments, .. } = &node.kind {
            for argument in arguments.iter().flatten() {
                found.push(argument);
                found.extend(argument_trees(argument));
            }
        }
    }
    found
}

#[test]
fn nested_arguments_share_the_expressions_tokens() {
    let tree = parsed("sin(f(x;sin(2+3)))+1");
    let arguments = argument_trees(&tree);
    assert_eq!(arguments.len(), 4, "f(...), x, sin(2+3) and 2+3");
    for argument in arguments {
        assert!(
            Arc::ptr_eq(&tree.tokens, &argument.tokens),
            "an argument's tree holds the expression's tokens, not a copy"
        );
    }
}

#[test]
fn an_arguments_nodes_index_its_window_of_the_tokens() {
    let tree = parsed("f(1+2;x)");
    let arguments = argument_trees(&tree);
    let texts: Vec<Vec<&str>> = arguments
        .iter()
        .map(|argument| {
            argument
                .nodes
                .iter()
                .filter(|node| !node.tokens.is_empty())
                .flat_map(|node| node.tokens.clone())
                .map(|index| tree.tokens[index].text.as_str())
                .collect()
        })
        .collect();
    assert_eq!(texts, [vec!["1", "+", "2"], vec!["x"]]);
}
