# scanner-results-open

**A scanner of the project's own leaves results open in a copy.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the machine's file](README.md#acknowledging-a-finding),
naming the copy, the log and the tool as its subject.

## What it says

A copy the configuration makes carries the SARIF log of a scanner the
project runs itself -- CodeQL, Semgrep, a linter of its own -- attached with
`security_documents` ([files](../modules/files.md#a-suppliers-documents);
[decision 0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md),
R2 and R7; roadmap M4.107), and a run of that log leaves results open that
bear on security or correctness, or may. Or the run did not end, and says
nothing of what is open. The software-advisory step says it once for each run
and copy, with how many results it leaves open and of which rules:

```text
warning[scanner-results-open]: shop: CodeQL 2.20.1's run 1 of /usr/local/bin/shop, in reports/shop.sarif: 3 results open: js/xss (2), of no rule (1); 1 of them suppressed by the log itself, and open all the same
```

The report lists each run under the image's `analysed`.

A result is open where it is a failure, a review or an open question
(SARIF's `fail`, `review` and `open`), and not absent since the log's
baseline. What the log suppresses itself is counted, and open all the same:
a scanner's own suppression is not the project's acknowledgement, and a log
raises a finding and never lowers one. A run bears on security or
correctness unless the rules of all its open results are tagged and none of
them `security` or `correctness`, and none has GitHub's
`security-severity`; then it is [`scanner-results-noted`](scanner-results-noted.md).

## Why it is held

What a scanner of the project's own found open in what the image carries is
what the project knows of its weaknesses: it is held as a warning is when in
doubt (Q-479), until someone says, in the machine's file, that the project
knows of it and why it ships. Its severity is its entry's impact, high,
raised by the machine's exposure and held against its project's scale, as
every held finding's.

Its facts are the log's digest and each rule's count: another run of the
scanner, or a result more or fewer, asks again.

## What to do

Mend what the scanner found, run it again and attach its new log. Or
acknowledge it in the machine's file, with why the project accepts it:

```yaml
acknowledge:
  - warning: scanner-results-open
    subject: /usr/local/bin/shop reports/shop.sarif CodeQL
    digest: <the digest its refusal says>
    because: the two results are in the admin page, which only the LAN reaches; mended in 3.2
```
