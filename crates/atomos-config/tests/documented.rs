// SPDX-License-Identifier: Apache-2.0

//! Every example in a module's page goes through the check step (§8).
//!
//! Prose about a field drifts silently; an example that no longer parses
//! cannot. So every ```` ```yaml ```` block under `docs/modules/` is a whole
//! configuration that has to pass, and every ```` ```yaml refused <field> ````
//! block is one that has to be refused **at that field** — `syntax` for one the
//! parser refuses. Refused for any other reason, a pitfall would read as shown
//! while showing something else.
//!
//! What is checked is what `atomos validate` checks short of the files on the
//! disk: syntax and coherence. A page cannot ship the files its example copies.

use std::path::{Path, PathBuf};

/// One block, and where it is.
struct Example {
    page: PathBuf,
    line: usize,
    /// For a refused example, the field it has to be refused at; `Some("")`
    /// when the fence does not say.
    refused: Option<String>,
    text: String,
}

/// Every fenced YAML block in the module pages.
fn examples() -> Vec<Example> {
    let pages = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/modules");
    let mut found = Vec::new();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&pages)
        .expect("docs/modules is there")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "md"))
        .collect();
    files.sort();

    for page in files {
        let text = std::fs::read_to_string(&page).expect("readable");
        let mut lines = text.lines().enumerate();
        while let Some((number, line)) = lines.next() {
            let fence = line.trim();
            let refused = if fence == "```yaml" {
                None
            } else if let Some(field) = fence.strip_prefix("```yaml refused") {
                Some(field.trim().to_owned())
            } else {
                continue;
            };
            let block: Vec<&str> = lines
                .by_ref()
                .map(|(_, line)| line)
                .take_while(|line| line.trim() != "```")
                .collect();
            found.push(Example {
                page: page.clone(),
                line: number + 1,
                refused,
                text: block.join("\n"),
            });
        }
    }
    found
}

#[test]
fn every_example_in_a_module_page_is_what_it_says_it_is() {
    let mut wrong = Vec::new();
    for example in examples() {
        let at = format!(
            "{}:{}",
            example
                .page
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            example.line
        );
        match (atomos_config::parse(&at, &example.text), &example.refused) {
            (Ok(_), None) => {}
            (Err(error), None) => wrong.push(format!("{at}: does not check out: {error}")),
            (Ok(_), Some(_)) => wrong.push(format!("{at}: is marked refused and checks out")),
            (Err(error), Some(expected)) => {
                let field = refused_at(&error);
                if *expected != field {
                    wrong.push(format!(
                        "{at}: refused at {field}, and the fence says {expected:?} -- write \
                         ```yaml refused {field}, if that is the pitfall the page means"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The field a configuration was refused at: the one the error names first.
fn refused_at(error: &atomos_config::ConfigError) -> String {
    match error {
        atomos_config::ConfigError::Parse { .. } => "syntax".to_owned(),
        atomos_config::ConfigError::Invalid(invalid) => invalid.field.clone(),
        atomos_config::ConfigError::Contradiction(contradiction) => {
            contradiction.primary.field.clone()
        }
    }
}
