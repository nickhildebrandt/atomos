// SPDX-License-Identifier: Apache-2.0

//! The pace every browse of a process shares (SC-15), in a process of its
//! own: two browses at once, each kept asking by its responder, send no
//! more queries together in any second than the bound.

mod common;

use std::collections::BTreeSet;
use std::time::Instant;

use atomos_journal::said;
use atomos_mdns::browse::{Browse, QUERIES_A_SECOND, WINDOW};
use atomos_mdns::message::{Data, Question};

use common::{Heard, Responder, instance, record, reply, sent, uscan};

/// A responder whose every answer names one more instance, alone, so that
/// the browse asks a follow-up of each at once.
fn chained() -> Responder {
    let mut named = 0;
    Responder::started(move |query, from, socket| {
        named += 1;
        let pointer = record(
            &uscan(),
            Data::Pointer(instance(&format!("Chain {named:03}"))),
        );
        sent(socket, &reply(query, vec![pointer], Vec::new()), from);
    })
}

/// That `heard` asks each question once.
fn each_question_once(heard: &[Heard]) {
    let questions: Vec<&Question> = heard
        .iter()
        .flat_map(|(query, _)| &query.questions)
        .collect();
    let distinct: BTreeSet<&Question> = questions.iter().copied().collect();
    assert_eq!(distinct.len(), questions.len(), "each question asked once");
}

#[test]
fn two_browses_at_once_send_no_more_queries_a_second_together_than_the_bound() {
    let responders = [chained(), chained()];
    let window = WINDOW * 2;
    let started = Instant::now();
    let runs: Vec<_> = responders
        .iter()
        .map(|responder| {
            let browse = Browse::new(vec![uscan()], window).to(responder.address);
            std::thread::spawn(move || browse.run())
        })
        .collect();
    for run in runs {
        let found = run
            .join()
            .expect("the browse's thread ends")
            .unwrap_or_else(|error| panic!("the browse failed: {}", said(&error)));
        assert_eq!(found.instances, [], "no instance said where it is");
    }
    let took = started.elapsed();
    let heard: Vec<Vec<Heard>> = responders.into_iter().map(Responder::ended).collect();
    for each in &heard {
        each_question_once(each);
        assert!(each.len() > 1, "each browse asked on: {}", each.len());
    }
    // Every query went within the span of both runs: no more than the
    // bound in each second of it that has begun. Each browse alone would
    // send as many as the bound allows; paced apart, the two would send
    // twice that.
    let seconds = usize::try_from(took.as_millis().div_ceil(1_000)).expect("a few seconds");
    let bound = QUERIES_A_SECOND * seconds;
    let total: usize = heard.iter().map(Vec::len).sum();
    assert!(
        total > QUERIES_A_SECOND && total <= bound,
        "{total} queries in {took:?}: more than one second's, no more than {bound}"
    );
}
