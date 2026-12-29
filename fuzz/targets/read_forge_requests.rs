// SPDX-License-Identifier: Apache-2.0

//! The merge or pull requests a forge says brought a commit, as GitLab's
//! and GitHub's REST interfaces answer the upstream watch
//! (`atomos_ci::watch::feeds::gitlab_requests` and `github_requests`;
//! desktop rule R19.3; §7: every parser boundary): what a forge on the
//! network says, read to classify a port's upstream change.
//!
//! Each reader answers or refuses, never panics, and stops. What it
//! answers, written again in the form it was read in, reads back the same.
//! Seeds are an answer of each forge with a label naming security, an
//! empty list and an answer that is no list.
//!
//! Checksums: none.

use atomos_ci::watch::feeds::{github_requests, gitlab_requests};

/// `text` as a JSON string, its characters escaped.
fn quoted(text: &str) -> String {
    atomos_json::to_string(text).expect("a string is written")
}

fn exercise(data: &[u8]) {
    if let Ok(read) = gitlab_requests(data) {
        let again: Vec<String> = read
            .iter()
            .map(|request| {
                let labels: Vec<String> =
                    request.labels.iter().map(|label| quoted(label)).collect();
                format!(
                    "{{\"iid\":{},\"labels\":[{}]}}",
                    request.number,
                    labels.join(",")
                )
            })
            .collect();
        assert_eq!(
            gitlab_requests(format!("[{}]", again.join(",")).as_bytes()).as_ref(),
            Ok(&read),
            "the merge requests answered, written again, read as others"
        );
    }
    if let Ok(read) = github_requests(data) {
        let again: Vec<String> = read
            .iter()
            .map(|request| {
                let labels: Vec<String> = request
                    .labels
                    .iter()
                    .map(|label| format!("{{\"name\":{}}}", quoted(label)))
                    .collect();
                format!(
                    "{{\"number\":{},\"labels\":[{}]}}",
                    request.number,
                    labels.join(",")
                )
            })
            .collect();
        assert_eq!(
            github_requests(format!("[{}]", again.join(",")).as_bytes()).as_ref(),
            Ok(&read),
            "the pull requests answered, written again, read as others"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
