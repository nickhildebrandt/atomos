// SPDX-License-Identifier: Apache-2.0

//! Every example in a module's page goes through the check step (§8).
//!
//! Prose about a field drifts silently; an example that no longer parses
//! cannot. So every ```` ```yaml ```` block under `docs/modules/` is a whole
//! configuration that has to pass, and every ```` ```yaml refused ```` block is
//! one that has to be refused — the pitfalls a page warns about stay true too.
//!
//! What is checked is what `atomos validate` checks short of the files on the
//! disk: syntax and coherence. A page cannot ship the files its example copies.

use std::path::{Path, PathBuf};

/// One block, and where it is.
struct Example {
    page: PathBuf,
    line: usize,
    refused: bool,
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
            let refused = match fence {
                "```yaml" => false,
                "```yaml refused" => true,
                _ => continue,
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
        match (atomos_config::parse(&at, &example.text), example.refused) {
            (Ok(_), false) | (Err(_), true) => {}
            (Err(error), false) => wrong.push(format!("{at}: does not check out: {error}")),
            (Ok(_), true) => wrong.push(format!("{at}: is marked refused and checks out")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
