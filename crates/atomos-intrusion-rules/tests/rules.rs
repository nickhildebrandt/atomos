// SPDX-License-Identifier: Apache-2.0

//! A rule read through the public reader: each option of the carried set
//! into its place of the normal form, each refusal Suricata 8 makes at
//! load made here too, the fast pattern chosen, and a rule file read whole
//! (decision 0402 §1-§4).

use atomos_intrusion_rules::{
    Addresses, Buffer, Chosen, Classifications, Comparison, Condition, Context, Direction,
    Inspection, Match, Ports, Protocol, Reason, Refusal, Rule, Subject, Transform, Variables,
    rules,
};

/// The context the tests read against: two address groups, a port group
/// and two classes.
fn context() -> Context {
    Context {
        variables: Variables::new()
            .address("HOME_NET", "[10.0.0.0/8]")
            .address("EXTERNAL_NET", "!$HOME_NET")
            .port("HTTP_PORTS", "[80,8080]"),
        classifications: Classifications::read(
            "config classification: trojan-activity,A Network Trojan was detected,1\n\
             config classification: misc-activity,Misc activity,3\n\
             config classification: icmp-event,Generic ICMP event,3\n",
        )
        .expect("the tests' classes"),
    }
}

/// The rule of `options` -- `sid:1;` added -- in an HTTP rule's header.
fn read(options: &str) -> Result<Rule, Refusal> {
    Rule::read(
        &format!("alert http any any -> any any ({options} sid:1;)"),
        &context(),
    )
}

/// The rule of `options`, which must read.
fn carried(options: &str) -> Rule {
    read(options).unwrap_or_else(|refusal| panic!("{options}: {}", atomos_error::said(&refusal)))
}

/// The refusal of `options`: its subject and its reason, as said.
fn refused(options: &str) -> (String, String) {
    match read(options) {
        Ok(rule) => panic!("{options}: read as {rule}"),
        Err(refusal) => (refusal.subject.to_string(), refusal.reason.to_string()),
    }
}

/// The rule written in its normal form reads back as itself.
fn round_trip(rule: &Rule) {
    let written = rule.to_string();
    let again = Rule::read(&written, &context()).unwrap_or_else(|refusal| {
        panic!("{written}: {}", atomos_error::said(&refusal));
    });
    assert_eq!(&again, rule, "{written}");
}

/// The inspections of `rule` as their buffers and transforms.
fn shape(rule: &Rule) -> Vec<(Buffer, Vec<Transform>, usize)> {
    rule.inspections
        .iter()
        .map(|inspection| {
            (
                inspection.buffer,
                inspection.transforms.clone(),
                inspection.matches.len(),
            )
        })
        .collect()
}

/// The content at `place` of `inspection`.
fn content(inspection: &Inspection, place: usize) -> &atomos_intrusion_rules::Content {
    match &inspection.matches[place] {
        Match::Content(content) => content,
        other => panic!("no content: {other:?}"),
    }
}

/// Verifies: REQ-IDS-2. Technique: partition. Oracle: specification.
/// The header's seven words: the action, a protocol, the address and port
/// sets with their variables resolved, and either direction.
#[test]
fn the_header_reads_into_its_sets() {
    let rule = Rule::read(
        "alert tcp $HOME_NET any <> $EXTERNAL_NET $HTTP_PORTS (sid:5;)",
        &context(),
    )
    .expect("a header");
    assert_eq!(rule.protocol, Protocol::Tcp);
    assert_eq!(rule.direction, Direction::Either);
    assert_eq!(rule.source_ports, Ports::Any);
    assert_eq!(
        rule.destination_ports,
        Ports::Ranges(vec![(80, 80), (8080, 8080)])
    );
    assert!(rule.source.holds("10.1.2.3".parse().expect("an address")));
    assert!(
        !rule
            .destination
            .holds("10.1.2.3".parse().expect("an address"))
    );
    assert!(matches!(rule.destination, Addresses::Prefixes(_)));
    assert_eq!(rule.gid, 1);
    assert_eq!(rule.rev, 0);
    round_trip(&rule);
    // The last word of the header ends at the parenthesis, a space before
    // it or none.
    let close = Rule::read("alert tcp any any -> any 25(sid:6;)", &context()).expect("a header");
    assert_eq!(close.destination_ports, Ports::Ranges(vec![(25, 25)]));
}

/// Verifies: REQ-IDS-2, REQ-IDS-1. Technique: decision-table. Oracle: specification.
/// A header outside the carried set or the language refuses the rule with
/// its part named: an action, a protocol, a direction, a word too many or
/// too few, a set that does not read or a variable not resolved.
#[test]
fn a_header_outside_the_set_refuses_the_rule() {
    let cases = [
        (
            "drop tcp any any -> any any (sid:7;)",
            "action drop",
            "outside the carried set",
        ),
        (
            "alert modbus any any -> any any (sid:7;)",
            "protocol modbus",
            "outside the carried set",
        ),
        (
            "alert tcp any any <- any any (sid:7;)",
            "the header",
            "<- is no direction of the carried set: -> or <>",
        ),
        (
            "alert tcp any any -> any (sid:7;)",
            "the header",
            "a header is seven words -- action, protocol, source, its ports, direction, destination, its ports -- and this has 6",
        ),
        (
            "alert tcp $NOWHERE any -> any any (sid:7;)",
            "the header",
            "the variable $NOWHERE is not resolved",
        ),
    ];
    for (text, subject, reason) in cases {
        let refusal = Rule::read(text, &context()).expect_err(text);
        assert_eq!(refusal.sid, Some(7), "{text}");
        assert_eq!(refusal.subject.to_string(), subject, "{text}");
        assert_eq!(refusal.reason.to_string(), reason, "{text}");
    }
    let malformed = Rule::read("alert tcp [1.2.3.4 any -> any any (sid:7;)", &context());
    assert!(malformed.is_err());
    let ports = Rule::read("alert tcp any 70000 -> any any (sid:7;)", &context())
        .expect_err("a port past 65535");
    assert_eq!(ports.subject, Subject::Header);
    assert!(matches!(ports.reason, Reason::Malformed(_)));
}

/// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
/// The keywords of identity and description, each in its field, and the
/// rule written back reads as itself.
#[test]
fn identity_and_description_read_into_their_fields() {
    let rule = carried(
        r#"msg:"a \"quoted\" \; message \\ here"; rev:3; gid:2; priority:4; classtype:trojan-activity; reference:URL,example.org/a; reference:cve,2024-1; metadata:created_at 2024_01_01, signature_severity Major; target:dest_ip; noalert;"#,
    );
    assert_eq!(
        rule.message.as_deref(),
        Some(r#"a "quoted" ; message \ here"#)
    );
    assert_eq!((rule.sid, rule.rev, rule.gid), (1, 3, 2));
    assert_eq!(rule.priority, Some(4));
    assert_eq!(rule.classtype.as_deref(), Some("trojan-activity"));
    assert_eq!(rule.references[0].system, "url");
    assert_eq!(rule.references[0].identifier, "example.org/a");
    assert_eq!(rule.references.len(), 2);
    assert_eq!(
        rule.metadata,
        vec![
            ("created_at".to_owned(), "2024_01_01".to_owned()),
            ("signature_severity".to_owned(), "Major".to_owned())
        ]
    );
    assert!(rule.target.is_some());
    assert!(!rule.alerts);
    round_trip(&rule);
}

/// Verifies: REQ-IDS-3. Technique: syntax. Oracle: specification.
/// A message keeps an escape the language does not name as written --
/// Suricata 8 loads `\d` in a message -- and reads back as itself.
#[test]
fn a_message_keeps_an_unnamed_escape_as_written() {
    let rule = carried(r#"msg:"a \d digit \/ slash";"#);
    assert_eq!(rule.message.as_deref(), Some(r"a \d digit \/ slash"));
    round_trip(&rule);
}

/// Verifies: REQ-IDS-3, REQ-IDS-5. Technique: decision-table. Oracle: specification.
/// The identity's values refused: a sid of 0 or not a number, a priority
/// past 255, a class `classification.config` has not, a reference with
/// no identifier, metadata with no value, a keyword named twice, a
/// keyword with no value it needs or a value it takes none of.
#[test]
fn identity_values_outside_the_language_refuse() {
    let cases = [
        ("sid:0;", "keyword sid", "sid:0: a rule's sid is at least 1"),
        ("rev:x;", "keyword rev", "rev:x is no number of 32 bits"),
        ("gid:+1;", "keyword gid", "gid:+1 is no number of 32 bits"),
        (
            "priority:256;",
            "keyword priority",
            "priority:256 is not from 1 to 255",
        ),
        (
            "priority:0;",
            "keyword priority",
            "priority:0 is not from 1 to 255",
        ),
        (
            "classtype:unknown;",
            "keyword classtype",
            "classtype:unknown is no class of classification.config",
        ),
        (
            "reference:url;",
            "keyword reference",
            "reference:url: a system, a comma, an identifier",
        ),
        (
            "reference:,x;",
            "keyword reference",
            "reference:,x: a system, a comma, an identifier",
        ),
        (
            "metadata:lonely;",
            "keyword metadata",
            "metadata: \"lonely\" is no key and value",
        ),
        (
            r#"msg:"a"; msg:"b";"#,
            "keyword msg",
            "msg is named once in a rule",
        ),
        (
            "rev:1; rev:2;",
            "keyword rev",
            "rev is named once in a rule",
        ),
        (
            "gid:1; gid:2;",
            "keyword gid",
            "gid is named once in a rule, or again alike",
        ),
        ("sid:2;", "keyword sid", "sid is named once in a rule"),
        ("msg;", "keyword msg", "msg takes a value"),
        ("noalert:yes;", "keyword noalert", "noalert takes no value"),
        (
            "target:dest_ip; target:src_ip;",
            "keyword target",
            "target is named once in a rule, or again alike",
        ),
        ("target:nowhere;", "keyword target", ""),
        ("msg:unquoted;", "keyword msg", ""),
    ];
    for (options, subject, reason) in cases {
        let (said_subject, said_reason) = refused(options);
        assert_eq!(said_subject, subject, "{options}");
        if !reason.is_empty() {
            assert_eq!(said_reason, reason, "{options}");
        }
    }
    let refusal = Rule::read("alert tcp any any -> any any (msg:\"no sid\";)", &context())
        .expect_err("no sid");
    assert_eq!(refusal.sid, None);
    assert_eq!(refusal.subject, Subject::Keyword("sid".to_owned()));
    assert_eq!(refusal.reason.to_string(), "every rule names its sid");
}

/// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: observation.
/// A keyword named twice as Suricata 8.0.9 takes it (the comparison lab):
/// `target`, `threshold`, `tag` and `gid` alike taken -- the pinned set's
/// sids 2048744 and 2060632 name the first two twice --, unlike refused;
/// `priority` twice the higher, `classtype` twice the class of the higher
/// priority, two classes of one priority refused; `flow`, `sid`, `msg`,
/// `rev` and `detection_filter` once.
#[test]
fn a_keyword_named_twice_is_taken_as_suricata_takes_it() {
    for options in [
        "target:dest_ip; target:dest_ip;",
        "threshold:type limit, track by_src, count 1, seconds 60; threshold:type limit, track by_src, count 1, seconds 60;",
        "tag:session,10,seconds; tag:session,10,seconds;",
        "gid:3; gid:3;",
        "reference:url,a; reference:url,a;",
        "metadata:a b; metadata:c d;",
    ] {
        round_trip(&carried(options));
    }
    assert_eq!(carried("gid:3; gid:3;").gid, 3);
    assert_eq!(
        carried("priority:3; priority:1; priority:2;").priority,
        Some(1)
    );
    for options in [
        "classtype:misc-activity; classtype:trojan-activity;",
        "classtype:trojan-activity; classtype:misc-activity;",
    ] {
        let rule = carried(options);
        assert_eq!(
            rule.classtype.as_deref(),
            Some("trojan-activity"),
            "{options}"
        );
        round_trip(&rule);
    }
    assert_eq!(
        carried("classtype:misc-activity; classtype:misc-activity;")
            .classtype
            .as_deref(),
        Some("misc-activity")
    );
    for (options, subject, reason) in [
        (
            "threshold:type limit, track by_src, count 1, seconds 60; threshold:type limit, track by_dst, count 1, seconds 60;",
            "keyword threshold",
            "threshold is named once in a rule, or again alike",
        ),
        (
            "tag:session,10,seconds; tag:host,20,packets,src;",
            "keyword tag",
            "tag is named once in a rule, or again alike",
        ),
        (
            "classtype:misc-activity; classtype:icmp-event;",
            "keyword classtype",
            "classtype:icmp-event and classtype:misc-activity are of one priority: a rule names one class",
        ),
        (
            "flow:established; flow:to_server;",
            "keyword flow",
            "flow is named once in a rule",
        ),
        (
            "detection_filter:track by_src, count 5, seconds 60; detection_filter:track by_src, count 5, seconds 60;",
            "keyword detection_filter",
            "detection_filter is named once in a rule",
        ),
    ] {
        assert_eq!(
            refused(options),
            (subject.to_owned(), reason.to_owned()),
            "{options}"
        );
    }
}

/// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
/// Every condition outside a buffer in its typed form, in the rule's
/// order, and keyword names read in any case: a flow's in an HTTP rule,
/// the packet's and `app-layer-protocol` in an IP rule (REQ-IDS-5).
#[test]
fn conditions_read_into_their_types_in_order() {
    let rule = carried(
        "Flow:established,to_server; flowbits:set,a; flowbits:isset,a; xbits:set,b,track ip_src; flowint:c,=,1; stream_size:server,>,10; app-layer-event:http.request_field_too_long; urilen:<5; detection_filter:track by_src, count 5, seconds 60; tag:session,10,seconds;",
    );
    let packet = Rule::read(
        "alert ip any any -> any any (app-layer-protocol:http; flags:S; tcp.flags:A; ip_proto:6; dsize:>10; sid:1;)",
        &context(),
    )
    .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    round_trip(&packet);
    let kinds: Vec<&str> = rule
        .conditions
        .iter()
        .chain(&packet.conditions)
        .map(|condition| match condition {
            Condition::Flow(_) => "flow",
            Condition::Flowbits(_) => "flowbits",
            Condition::Xbits(_) => "xbits",
            Condition::Flowint(_) => "flowint",
            Condition::StreamSize(_) => "stream_size",
            Condition::AppLayerProtocol(_) => "app-layer-protocol",
            Condition::AppLayerEvent(_) => "app-layer-event",
            Condition::TcpFlags(_) => "flags",
            Condition::IpProtocol(_) => "ip_proto",
            Condition::Test(_) => "test",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "flow",
            "flowbits",
            "flowbits",
            "xbits",
            "flowint",
            "stream_size",
            "app-layer-event",
            "test",
            "app-layer-protocol",
            "flags",
            "flags",
            "ip_proto",
            "test"
        ]
    );
    assert!(rule.detection_filter.is_some());
    assert!(rule.tag.is_some());
    round_trip(&rule);
}

/// Verifies: REQ-IDS-3. Technique: decision-table. Oracle: specification.
/// `flowbits:noalert` is the rule's `noalert`, no condition.
#[test]
fn flowbits_noalert_is_the_rules_noalert() {
    let rule = carried("flowbits:set,a; flowbits:noalert;");
    assert!(!rule.alerts);
    assert_eq!(rule.conditions.len(), 1);
    round_trip(&rule);
}

/// Verifies: REQ-IDS-1, REQ-IDS-3. Technique: decision-table. Oracle: specification.
/// A condition's value that does not read, a keyword outside the carried
/// set, and `detection_filter` and `tag` named twice refuse the rule with
/// the keyword named.
#[test]
fn conditions_outside_the_language_refuse() {
    for (options, subject) in [
        ("flow:sideways;", "keyword flow"),
        ("flowbits:wave,a;", "keyword flowbits"),
        ("xbits:set;", "keyword xbits"),
        ("flowint:;", "keyword flowint"),
        ("stream_size:x;", "keyword stream_size"),
        ("app-layer-protocol:;", "keyword app-layer-protocol"),
        ("app-layer-event:;", "keyword app-layer-event"),
        ("flags:Q;", "keyword flags"),
        ("ip_proto:x;", "keyword ip_proto"),
        ("dsize:x;", "keyword dsize"),
        ("threshold:x;", "keyword threshold"),
        ("detection_filter:x;", "keyword detection_filter"),
        ("tag:x;", "keyword tag"),
        ("lua:a.lua;", "keyword lua"),
        ("flow;", "keyword flow"),
    ] {
        assert_eq!(refused(options).0, subject, "{options}");
    }
    assert_eq!(refused("lua:a.lua;").1, "outside the carried set");
}

/// Verifies: REQ-IDS-4. Technique: partition. Oracle: specification.
/// A content after a sticky buffer is bound to it, one with none to the
/// payload, and an older content modifier moves the content before it
/// into its buffer: both spellings read into one form.
#[test]
fn contents_are_bound_to_their_buffers() {
    let sticky = carried(r#"http.uri; content:"/a"; http.method; content:"GET";"#);
    let older = carried(r#"content:"/a"; http_uri; content:"GET"; http_method;"#);
    assert_eq!(sticky.inspections, older.inspections);
    assert_eq!(
        shape(&sticky),
        [
            (Buffer::HttpUri, vec![], 1),
            (Buffer::HttpMethod, vec![], 1)
        ]
    );
    let payload = carried(r#"content:"abc"; content:"def"; pkt_data; content:"ghi";"#);
    assert_eq!(shape(&payload), [(Buffer::Payload, vec![], 3)]);
    round_trip(&sticky);
    round_trip(&payload);
    let mixed = carried(r#"content:"a"; http.uri; content:"b"; pkt_data; content:"c"; http_uri;"#);
    assert_eq!(
        shape(&mixed),
        [(Buffer::Payload, vec![], 1), (Buffer::HttpUri, vec![], 2)]
    );
    let moved = carried(r#"content:"a"; http_uri;"#);
    assert_eq!(shape(&moved), [(Buffer::HttpUri, vec![], 1)]);
    round_trip(&mixed);
}

/// Verifies: REQ-IDS-4, REQ-IDS-5. Technique: decision-table. Oracle: specification.
/// An older content modifier looks back to the payload's last match only,
/// takes no value, and needs a content before it.
#[test]
fn an_older_modifier_looks_back_to_the_payloads_last_content() {
    for (options, reason) in [
        ("http_uri;", "a content modifier follows a content"),
        (
            r#"http.uri; content:"a"; http_uri;"#,
            "http_uri looks back to a content of the payload's, the last match, and this one is in http.uri",
        ),
        (
            r#"content:"a"; isdataat:1,relative; http_uri;"#,
            "http_uri looks back to a content of the payload's, the last match, and this one is in pkt_data",
        ),
        (r#"content:"a"; http_uri:x;"#, "http_uri takes no value"),
    ] {
        let (subject, said) = refused(options);
        assert_eq!(subject, "keyword http_uri", "{options}");
        assert_eq!(said, reason, "{options}");
    }
}

/// Verifies: REQ-IDS-4. Technique: state-transition. Oracle: observation.
/// A buffer of one instance named again goes on with its inspection; one
/// of many instances (`dns.query`, `file.data`, ...) named again begins a
/// new one, as Suricata 8's "Multiple Buffer Matching" reads it.
#[test]
fn a_buffer_named_again_goes_on_or_begins_an_instance() {
    let single =
        carried(r#"http.uri; content:"a"; http.host; content:"b"; http.uri; content:"c";"#);
    assert_eq!(
        shape(&single),
        [(Buffer::HttpUri, vec![], 2), (Buffer::HttpHost, vec![], 1)]
    );
    round_trip(&single);
    let multiple = carried(r#"file.data; content:"a"; file.data; content:"b";"#);
    assert_eq!(
        shape(&multiple),
        [(Buffer::FileData, vec![], 1), (Buffer::FileData, vec![], 1)]
    );
    round_trip(&multiple);
    let older = carried(r#"http.response_body; content:"a";"#);
    assert_eq!(shape(&older), [(Buffer::FileData, vec![], 1)]);
}

/// Verifies: REQ-IDS-4, REQ-IDS-5. Technique: state-transition. Oracle: observation.
/// A transform before a buffer's first match is a step of its
/// inspection; one after a match begins a new inspection of the buffer
/// through it, as Suricata 8.0.9 loads the pinned set's sid 2044076 (and
/// a `bsize` stays with the buffer untransformed, the comparison lab);
/// one with no sticky buffer, or after a match of a transformed
/// inspection, refused, as Suricata refuses it.
#[test]
fn a_transform_steps_or_begins_an_inspection() {
    let before = carried(r#"http.uri; to_lowercase; url_decode; content:"a";"#);
    assert_eq!(
        shape(&before),
        [(
            Buffer::HttpUri,
            vec![Transform::ToLowercase, Transform::UrlDecode],
            1
        )]
    );
    round_trip(&before);
    let after = carried(r#"http.header; content:"A"; header_lowercase; content:"b";"#);
    assert_eq!(
        shape(&after),
        [
            (Buffer::HttpHeader, vec![], 1),
            (Buffer::HttpHeader, vec![Transform::HeaderLowercase], 1)
        ]
    );
    round_trip(&after);
    let bsize = carried(r#"http.uri; bsize:<10; to_lowercase; to_sha1; content:"a";"#);
    assert_eq!(
        shape(&bsize),
        [
            (Buffer::HttpUri, vec![], 1),
            (
                Buffer::HttpUri,
                vec![Transform::ToLowercase, Transform::ToSha1],
                1
            )
        ]
    );
    round_trip(&bsize);
    for (options, reason) in [
        ("to_lowercase;", "a transform follows a sticky buffer"),
        (
            r#"content:"a"; to_lowercase;"#,
            "a transform follows a sticky buffer",
        ),
        (
            r#"http.uri; to_lowercase; content:"a"; url_decode;"#,
            "a transform follows a sticky buffer, or a match of http.uri untransformed",
        ),
        (
            "http.uri; to_lowercase; bsize:3; url_decode;",
            "a transform follows a sticky buffer, or a match of http.uri untransformed",
        ),
        (
            r#"pkt_data; to_lowercase; content:"a";"#,
            "a transform follows a sticky buffer",
        ),
        ("http.uri; to_lowercase:x;", "to_lowercase takes no value"),
    ] {
        assert_eq!(refused(options).1, reason, "{options}");
    }
}

/// Verifies: REQ-IDS-4, REQ-IDS-5. Technique: decision-table. Oracle: specification.
/// A sticky buffer takes no value: a direction after it is outside the
/// carried set.
#[test]
fn a_sticky_buffer_takes_no_value() {
    let (subject, reason) = refused("http.uri:to_server;");
    assert_eq!(subject, "keyword http.uri");
    assert_eq!(
        reason,
        "http.uri takes no value: a direction after a buffer is outside the carried set"
    );
}

/// Verifies: REQ-IDS-4. Technique: partition. Oracle: specification.
/// A content's modifiers -- the flags, the places, the fast pattern --
/// each on the content before them, written back in one order.
#[test]
fn content_modifiers_read_onto_their_content() {
    let rule = carried(
        r#"content:"ab"; nocase; rawbytes; offset:1; depth:4; content:"cd"; distance:-2; within:6; content:"ef"; startswith; content:"gh"; endswith; fast_pattern;"#,
    );
    let inspection = &rule.inspections[0];
    let first = content(inspection, 0);
    assert!(first.nocase && first.rawbytes);
    assert!(first.offset.is_some() && first.depth.is_some());
    assert!(content(inspection, 1).distance.is_some() && content(inspection, 1).within.is_some());
    assert!(content(inspection, 2).startswith);
    assert!(content(inspection, 3).endswith);
    assert_eq!(content(inspection, 3).fast_pattern, Some(Chosen::Whole));
    round_trip(&rule);
    let variable =
        carried(r#"content:"a"; byte_extract:1,0,size; content:"b"; distance:size; within:size;"#);
    round_trip(&variable);
}

/// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: specification.
/// Suricata 8's load-time refusals of content modifiers: none with no
/// content of the buffer open before it, none twice on one content, no
/// negative place but a distance, no `depth` or `within` shorter than
/// the content, absolute and relative places never mixed, `startswith`
/// with neither, `fast_pattern:only` on a content neither negated nor
/// placed, and `fast_pattern` once in a rule.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "a table of the refusals, one case each"
)]
fn content_modifiers_refused_at_load_are_refused() {
    for (options, subject, reason) in [
        (
            "nocase;",
            "keyword nocase",
            "a content modifier follows a content of the buffer open",
        ),
        (
            r#"http.uri; content:"a"; http.header; nocase;"#,
            "keyword nocase",
            "a content modifier follows a content of the buffer open",
        ),
        (
            r#"content:"a"; http.uri; fast_pattern;"#,
            "keyword fast_pattern",
            "a content modifier follows a content of the buffer open",
        ),
        (
            r#"content:"abcd"; depth:2;"#,
            "keyword depth",
            "content \"abcd\": depth:2 is shorter than its 4 bytes",
        ),
        (
            r#"content:!"abcd"; offset:3; depth:3;"#,
            "keyword depth",
            "content \"abcd\": depth:3 is shorter than its 4 bytes",
        ),
        (
            r#"content:"x"; content:"abcd"; distance:-2; within:3;"#,
            "keyword within",
            "content \"abcd\": within:3 is shorter than its 4 bytes",
        ),
        (
            r#"content:"a"; nocase; nocase;"#,
            "keyword nocase",
            "nocase is named once for a content",
        ),
        (
            r#"content:"a"; depth:1; depth:2;"#,
            "keyword depth",
            "depth is named once for a content",
        ),
        (
            r#"content:"a"; offset:-1;"#,
            "keyword offset",
            "offset is not negative",
        ),
        (
            r#"content:"a"; within:-1;"#,
            "keyword within",
            "within is not negative",
        ),
        (
            r#"content:"a"; nocase:1;"#,
            "keyword nocase",
            "nocase takes no value",
        ),
        (
            r#"content:"a"; depth;"#,
            "keyword depth",
            "depth takes a value",
        ),
        (r#"content:"a"; depth:x-y;"#, "keyword depth", ""),
        (
            r#"content:"a"; fast_pattern:9,9;"#,
            "keyword fast_pattern",
            "",
        ),
        (
            r#"content:"a"; fast_pattern; content:"b"; fast_pattern;"#,
            "keyword fast_pattern",
            "fast_pattern is named once in a rule",
        ),
        (
            r#"content:"ab"; offset:1; content:"c"; offset:1; distance:1;"#,
            "keyword distance",
            "content \"c\" mixes offset or depth with distance or within",
        ),
        (
            r#"content:"a"; startswith; depth:3;"#,
            "keyword startswith",
            "content \"a\": startswith takes no offset, depth, distance or within",
        ),
        (
            r#"content:"a"; content:"b"; startswith; within:3;"#,
            "keyword startswith",
            "",
        ),
        (
            r#"content:!"a"; fast_pattern:only;"#,
            "keyword fast_pattern",
            "content \"a\": fast_pattern:only is for a content that is neither negated nor placed",
        ),
        (
            r#"content:"a"; depth:2; fast_pattern:only;"#,
            "keyword fast_pattern",
            "",
        ),
        (
            r#"content:"a"; content:"b"; within:2; fast_pattern:only;"#,
            "keyword fast_pattern",
            "",
        ),
        ("content;", "keyword content", "content takes a value"),
        ("content:\"a;", "keyword content", ""),
    ] {
        let (said_subject, said_reason) = refused(options);
        assert_eq!(said_subject, subject, "{options}");
        if !reason.is_empty() {
            assert_eq!(said_reason, reason, "{options}");
        }
    }
}

/// Verifies: REQ-IDS-3. Technique: scenario. Oracle: observation.
/// A place whose `;` is missing, as the pinned set's sid 2016150 writes
/// `within:4 reference:url,...`: refused whole, where Suricata 8.0.9 loads
/// the rule with the number and without the reference -- the one rule of
/// the set this reader refuses, for a rule is never read in part.
#[test]
fn a_place_run_into_the_next_option_is_refused() {
    let (subject, reason) = refused(
        r#"content:"a"; content:"b"; distance:0; within:4 reference:url,tools.ietf.org/html/rfc5389;"#,
    );
    assert_eq!(subject, "keyword within");
    assert_eq!(
        reason,
        "\"4 reference:url,tools.ietf.org/html/rfc5389\" is no number: write decimal digits, a '-' before them for a negative one"
    );
}

/// Verifies: REQ-IDS-4, REQ-IDS-5. Technique: decision-table. Oracle: observation.
/// A content modifier applies to the last content whatever came between
/// -- a `pcre`, a byte test, a condition, `pkt_data` --, and under a
/// sticky buffer to the last content of its buffer, of another inspection
/// of it too; `fast_pattern` to the last content of any buffer but the
/// payload, as the pinned set's sid 2066553 names it (the comparison lab:
/// Suricata 8.0.9 loads each).
#[test]
fn a_modifier_applies_to_the_last_content_of_its_buffer() {
    for (options, buffer) in [
        (r#"content:"a"; pcre:"/b/"; nocase;"#, Buffer::Payload),
        (
            r#"content:"a"; isdataat:1,relative; nocase;"#,
            Buffer::Payload,
        ),
        (r#"content:"a"; dsize:3; nocase;"#, Buffer::Payload),
        (r#"content:"a"; pkt_data; nocase;"#, Buffer::Payload),
        (
            r#"http.uri; content:"a"; http.uri; nocase;"#,
            Buffer::HttpUri,
        ),
        (
            r#"http.header; content:"a"; header_lowercase; nocase;"#,
            Buffer::HttpHeader,
        ),
        (r#"content:"a"; http_uri; nocase;"#, Buffer::HttpUri),
    ] {
        let rule = carried(options);
        let inspection = rule
            .inspections
            .iter()
            .find(|inspection| inspection.buffer == buffer && !inspection.matches.is_empty())
            .expect("the content's inspection");
        assert!(content(inspection, 0).nocase, "{options}");
        round_trip(&rule);
    }
    let rule = carried(r#"content:"a"; pcre:"/b/"; depth:3;"#);
    assert!(content(&rule.inspections[0], 0).depth.is_some());
    let rule = carried(
        r#"http.method; content:"GET"; content:"/a"; http.uri; fast_pattern; pcre:"/b/U";"#,
    );
    assert_eq!(
        content(&rule.inspections[0], 1).fast_pattern,
        Some(Chosen::Whole)
    );
    round_trip(&rule);
}

/// Verifies: REQ-IDS-5. Technique: boundary. Oracle: observation.
/// `bsize` holds the contents named before it to what each needs of the
/// buffer -- an absolute one its offset and length, a relative one what
/// the content before needs, its distance and its length --, refusing
/// one that needs more than it allows: `bsize:N`, `<N` and `A<>N` N
/// bytes, `<=N` N + 1, as Suricata 8.0.9 counts them in the comparison
/// lab; a content after it is not held, as Suricata loads the pinned
/// set's sid 2068345.
#[test]
fn bsize_holds_what_the_contents_before_it_need() {
    for (contents, bsize, needs) in [
        (r#"content:"aaa";"#, "3", None),
        (r#"content:"aaaa";"#, "3", Some(("aaaa", 4, 3))),
        (r#"content:"aaaa";"#, "<4", None),
        (r#"content:"aaaaa";"#, "<4", Some(("aaaaa", 5, 4))),
        (r#"content:"aaaa";"#, "<=3", None),
        (r#"content:"aaaaa";"#, "<=3", Some(("aaaaa", 5, 4))),
        (r#"content:"aaaa";"#, "1<>4", None),
        (r#"content:"aaaaa";"#, "1<>4", Some(("aaaaa", 5, 4))),
        (r#"content:"aaaaaaaaa";"#, ">3", None),
        (r#"content:"aaaaaaaaa";"#, "!3", None),
        (r#"content:!"abcdef";"#, "3", Some(("abcdef", 6, 3))),
        (r#"content:"ab"; offset:1;"#, "3", None),
        (r#"content:"ab"; offset:2;"#, "3", Some(("ab", 4, 3))),
        (r#"content:"ab"; content:"cd";"#, "2", None),
        (r#"content:"ab"; content:"cd"; distance:0;"#, "4", None),
        (
            r#"content:"ab"; content:"cd"; distance:0;"#,
            "3",
            Some(("cd", 4, 3)),
        ),
        (
            r#"content:"ab"; content:"cd"; distance:1;"#,
            "4",
            Some(("cd", 5, 4)),
        ),
        (
            r#"content:"ab"; content:"cd"; within:2;"#,
            "3",
            Some(("cd", 4, 3)),
        ),
        (r#"content:"ab"; content:"cd"; distance:-1;"#, "3", None),
        (r#"content:"ab"; content:!"cd"; distance:0;"#, "3", None),
        (
            r#"content:"ab"; startswith; content:"cd"; distance:0;"#,
            "3",
            Some(("cd", 4, 3)),
        ),
        (
            r#"content:"ab"; content:"cd"; distance:0; content:"ef"; distance:0;"#,
            "5",
            Some(("ef", 6, 5)),
        ),
        (r#"byte_extract:1,0,n; content:"ab"; offset:n;"#, "2", None),
    ] {
        let options = format!("http.uri; {contents} bsize:{bsize};");
        match needs {
            None => drop(carried(&options)),
            Some((pattern, needs, most)) => assert_eq!(
                refused(&options),
                (
                    "keyword bsize".to_owned(),
                    format!(
                        "content {pattern:?} needs {needs} bytes of http.uri, and bsize allows {most}"
                    )
                ),
                "{options}"
            ),
        }
    }
    let after = carried(r#"http.uri; bsize:3; content:"abcdef";"#);
    round_trip(&after);
    assert_eq!(refused("bsize:3;").1, "bsize follows a sticky buffer");
    assert!(matches!(
        carried("http.uri; bsize:3;").inspections[0].matches[0],
        Match::Size(Comparison::Equal(3))
    ));
}

/// Verifies: REQ-IDS-7, REQ-IDS-4. Technique: decision-table. Oracle: specification.
/// A `pcre` in the inspection open, or in the buffer its flag names; a
/// flag naming another buffer than the sticky one open refused.
#[test]
fn a_pcre_goes_to_its_buffer() {
    let payload = carried(r#"pcre:"/a+/i";"#);
    assert_eq!(shape(&payload), [(Buffer::Payload, vec![], 1)]);
    let flagged = carried(r#"content:"x"; pcre:"/a+/U";"#);
    assert_eq!(
        shape(&flagged),
        [(Buffer::Payload, vec![], 1), (Buffer::HttpUri, vec![], 1)]
    );
    round_trip(&flagged);
    let open = carried(r#"file.data; content:"x"; pcre:"/a+/Q";"#);
    assert_eq!(shape(&open), [(Buffer::FileData, vec![], 2)]);
    round_trip(&open);
    let (subject, reason) = refused(r#"http.uri; pcre:"/a/H";"#);
    assert_eq!(subject, "keyword pcre");
    assert!(
        reason.starts_with("the pcre's flag names http.header"),
        "{reason}"
    );
    assert_eq!(refused(r#"pcre:"a";"#).0, "keyword pcre");
}

/// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
/// The byte keywords, `isdataat`, `base64_decode` and `asn1` read into
/// their matches in order, and written back read as themselves.
#[test]
fn byte_keywords_read_into_matches() {
    let rule = carried(
        r#"content:"a"; isdataat:2,relative; byte_test:1,>,3,0; byte_jump:2,0,relative; byte_extract:1,0,size; byte_math:bytes 1, offset 0, oper +, rvalue 1, result sum; base64_decode; base64_data; content:"b"; asn1:oversize_length 10;"#,
    );
    let kinds: Vec<&str> = rule
        .inspections
        .iter()
        .flat_map(|inspection| &inspection.matches)
        .map(|matched| match matched {
            Match::Content(_) => "content",
            Match::Pcre(_) => "pcre",
            Match::Size(_) => "bsize",
            Match::DataAt(_) => "isdataat",
            Match::ByteTest(_) => "byte_test",
            Match::ByteJump(_) => "byte_jump",
            Match::ByteExtract(_) => "byte_extract",
            Match::ByteMath(_) => "byte_math",
            Match::Base64Decode(_) => "base64_decode",
            Match::Asn1(_) => "asn1",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "content",
            "isdataat",
            "byte_test",
            "byte_jump",
            "byte_extract",
            "byte_math",
            "base64_decode",
            "content",
            "asn1"
        ]
    );
    round_trip(&rule);
    let decode = carried("base64_decode:bytes 10, offset 2, relative;");
    round_trip(&decode);
    for (options, subject) in [
        ("isdataat:1,sideways;", "keyword isdataat"),
        ("byte_test:1;", "keyword byte_test"),
        ("byte_jump:x;", "keyword byte_jump"),
        ("byte_extract:1;", "keyword byte_extract"),
        ("byte_math:x;", "keyword byte_math"),
        ("base64_decode:x;", "keyword base64_decode"),
        ("asn1:x;", "keyword asn1"),
        ("isdataat;", "keyword isdataat"),
    ] {
        assert_eq!(refused(options).0, subject, "{options}");
    }
}

/// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: observation.
/// A variable a value names is one a `byte_extract` or a `byte_math`
/// defined before it in the rule: Suricata 8.0.9 refuses one named before
/// its definition or never defined ("unknown `byte_` keyword var seen in
/// within", "Unknown `byte_extract` var seen in `byte_test`", in `isdataat`,
/// `byte_jump` and `offset` alike) and loads one defined before it, a
/// `byte_math` result and one of a buffer opened before among them (the
/// comparison lab). One defined in a buffer opened after the one that
/// uses it, which Suricata loads, is refused: the normal form writes each
/// buffer's matches together, and so would write its use before its
/// definition (REQ-IDS-5's exceptions).
#[test]
fn a_variable_is_one_defined_before_it() {
    for options in [
        r#"content:"a"; byte_extract:1,0,size,relative; content:"b"; within:size;"#,
        r#"content:"a"; byte_math:bytes 1,offset 0,oper +,rvalue 1,result r,relative; content:"b"; distance:r;"#,
        r#"content:"a"; byte_extract:1,0,n,relative; byte_jump:n,0,relative; isdataat:n,relative;"#,
        r#"http.uri; content:"x"; byte_extract:1,0,n,relative; pkt_data; content:"a"; within:n;"#,
        r#"content:"a"; byte_extract:1,0,v,relative; byte_math:bytes 1,offset 0,oper +,rvalue v,result r,relative; byte_test:1,=,r,0,relative;"#,
        r#"content:"a"; byte_test:1,=,1,0,relative; byte_extract:1,0,o,relative; byte_test:1,=,1,o,relative;"#,
        r#"content:"a"; byte_extract:1,0,n,relative; content:"b"; offset:n; content:"c"; distance:n; within:n;"#,
        r#"content:"a"; byte_extract:1,0,n,relative; byte_math:bytes 1,offset 0,oper +,rvalue 1,result n,relative;"#,
    ] {
        round_trip(&carried(options));
    }
    for (options, keyword, name) in [
        (
            r#"content:"a"; content:"b"; within:size;"#,
            "within",
            "size",
        ),
        (
            r#"content:"a"; content:"b"; within:size; byte_extract:1,0,size,relative;"#,
            "within",
            "size",
        ),
        (
            r#"content:"a"; byte_test:1,=,v,0,relative;"#,
            "byte_test",
            "v",
        ),
        (r#"content:"a"; isdataat:x,relative;"#, "isdataat", "x"),
        (r#"content:"a"; byte_jump:k,0,relative;"#, "byte_jump", "k"),
        (r#"content:"a"; offset:o;"#, "offset", "o"),
        (r#"content:"a"; depth:d;"#, "depth", "d"),
        (r#"content:"a"; content:"b"; distance:n;"#, "distance", "n"),
        (
            r#"content:"a"; byte_math:bytes 1,offset 0,oper +,rvalue v,result r,relative;"#,
            "byte_math",
            "v",
        ),
        (
            r#"content:"a"; byte_math:bytes 1,offset 0,oper +,rvalue r,result r,relative;"#,
            "byte_math",
            "r",
        ),
        (
            r#"content:"a"; byte_math:bytes k,offset 0,oper +,rvalue 1,result r,relative;"#,
            "byte_math",
            "k",
        ),
        (r#"content:"a"; byte_jump:1,o,relative;"#, "byte_jump", "o"),
        (
            r#"content:"a"; byte_test:1,=,1,o,relative;"#,
            "byte_test",
            "o",
        ),
    ] {
        assert_eq!(
            refused(options),
            (
                format!("keyword {keyword}"),
                format!("{name} is no variable a byte_extract or a byte_math defines before it")
            ),
            "{options}"
        );
    }
    assert_eq!(
        refused(
            r#"content:"a"; http.uri; content:"x"; byte_extract:1,0,n,relative; pkt_data; content:"b"; within:n;"#
        ),
        (
            "keyword byte_extract".to_owned(),
            "n is defined in a buffer opened after the one that uses it: the rule written in its normal form would use it first".to_owned()
        )
    );
}

/// Verifies: REQ-IDS-6. Technique: decision-table. Oracle: specification.
/// The fast pattern as Suricata 8 chooses it: the content the rule names;
/// else an application buffer's before the payload's and the payload's
/// before `http.method`'s; then the longest; a negated content only where
/// none is positive; none for a rule without content.
#[test]
fn the_fast_pattern_is_chosen_as_suricata_chooses_it() {
    let chosen = |options: &str| {
        let rule = carried(options);
        rule.fast_pattern
            .map(|fast| (fast.buffer, fast.pattern, fast.explicit))
    };
    assert_eq!(
        chosen(r#"content:"longer one"; content:"b"; fast_pattern;"#),
        Some((Buffer::Payload, b"b".to_vec(), true))
    );
    assert_eq!(
        chosen(r#"content:"a longer payload"; http.uri; content:"/u";"#),
        Some((Buffer::HttpUri, b"/u".to_vec(), false))
    );
    assert_eq!(
        chosen(r#"http.method; content:"POST"; pkt_data; content:"ab";"#),
        Some((Buffer::Payload, b"ab".to_vec(), false))
    );
    assert_eq!(
        chosen(r#"content:"ab"; content:"abc";"#),
        Some((Buffer::Payload, b"abc".to_vec(), false))
    );
    assert_eq!(
        chosen(r#"content:!"abc";"#),
        Some((Buffer::Payload, b"abc".to_vec(), false))
    );
    assert_eq!(
        chosen(r#"content:!"abcdef"; content:"ab";"#),
        Some((Buffer::Payload, b"ab".to_vec(), false))
    );
    assert_eq!(
        chosen(r#"content:"abcdef"; fast_pattern:1,3;"#),
        Some((Buffer::Payload, b"bcd".to_vec(), true))
    );
    assert_eq!(chosen("dsize:>1;"), None);
}

/// Verifies: REQ-IDS-6. Technique: scenario. Oracle: observation.
/// The three rules of the pinned set where Suricata 8.0.9's engine analysis
/// prints another pattern than this reader's: a part named by
/// `fast_pattern:offset,length` (sids 2044967 and 2048543), which the
/// analysis prints whole while the prefilter takes the part, and a content
/// both anchored (sid 2052605), which the analysis prints empty while its
/// fast-pattern file names the content.
#[test]
fn the_fast_pattern_where_suricata_s_analysis_prints_another() {
    let chosen = |options: &str| {
        let rule = carried(options);
        rule.fast_pattern
            .map(|fast| (fast.buffer, fast.pattern, fast.explicit))
    };
    assert_eq!(
        chosen(
            r#"http.request_body; content:"form"; content:"|00 24 00|HardwareDetails.txt"; fast_pattern:1,20; content:"|00 24 00|NetworkInformation.txt";"#
        ),
        Some((
            Buffer::HttpRequestBody,
            b"\x24\x00HardwareDetails.tx".to_vec(),
            true
        ))
    );
    assert_eq!(
        chosen(
            r#"flow:established,to_client; http.response_body; content:"<meta name=|22|ajs-version-number|22| content=|22|8."; fast_pattern:23,20;"#
        ),
        Some((Buffer::FileData, b"-number\" content=\"8.".to_vec(), true))
    );
    assert_eq!(
        chosen(
            r#"http.request_header; content:"uuid|3a 20|"; startswith; http.request_header; content:"user|3a 20|Lackycat888"; startswith; endswith; fast_pattern; http.request_body; content:"PK";"#
        ),
        Some((
            Buffer::HttpRequestHeader,
            b"user: Lackycat888".to_vec(),
            true
        ))
    );
}

/// Verifies: REQ-IDS-1. Technique: scenario. Oracle: specification.
/// A file read whole: each rule carried or refused in the file's order,
/// comments and blank lines skipped, a line continued by a backslash one
/// rule, and a second rule of a gid and sid refused.
#[test]
fn a_file_is_read_whole_in_order() {
    let file = "# a comment\n\
                \n\
                alert http any any -> any any (msg:\"one\"; sid:1;)\n\
                alert http any any -> any any (msg:\"two\"; \\\n  lua:x; sid:2;)\n\
                alert http any any -> any any (msg:\"again\"; sid:1;)\n\
                alert http any any -> any any (msg:\"other gid\"; gid:3; sid:1;)\n\
                alert http any any -> any any msg\n";
    let reading = rules(file, &context());
    let sids: Vec<u32> = reading.rules.iter().map(|read| read.rule.sid).collect();
    assert_eq!(sids, [1, 1]);
    assert_eq!(reading.rules[0].at.line(), 3);
    let refused: Vec<(Option<u32>, String)> = reading
        .refusals
        .iter()
        .map(|refusal| (refusal.sid, refusal.subject.to_string()))
        .collect();
    assert_eq!(
        refused,
        [
            (Some(2), "keyword lua".to_owned()),
            (Some(1), "keyword sid".to_owned()),
            (None, "the rule's text".to_owned()),
        ]
    );
    assert_eq!(
        reading.refusals[1].reason.to_string(),
        "gid 1 and sid 1 are a rule's before this one, of rev 0, and rev 0 is no newer"
    );
    assert_eq!(reading.refusals[0].at.line(), 5);
    assert_eq!(
        (
            reading.refusals[1].at.line(),
            reading.refusals[1].at.column()
        ),
        (6, 45)
    );
}

/// Verifies: REQ-IDS-1. Technique: decision-table. Oracle: observation.
/// A gid and sid read again, as Suricata 8.0.9 loads them ("Signature with
/// newer revision, so the older sig replaced", "Duplicate signature"): the
/// rule of the newer `rev` carried, wherever it stands, and the other
/// refused at its `sid`.
#[test]
fn a_sid_read_again_keeps_the_newer_rev() {
    let file = "alert tcp any any -> any any (msg:\"first\"; content:\"abc\"; sid:10; rev:1;)\n\
                alert tcp any any -> any any (msg:\"second\"; content:\"abd\"; sid:10; rev:2;)\n\
                alert tcp any any -> any any (msg:\"first\"; content:\"abc\"; sid:11; rev:2;)\n\
                alert tcp any any -> any any (msg:\"second\"; content:\"abd\"; sid:11; rev:1;)\n";
    let reading = rules(file, &context());
    let carried: Vec<(u32, u32, u64)> = reading
        .rules
        .iter()
        .map(|read| (read.rule.sid, read.rule.rev, read.at.line()))
        .collect();
    assert_eq!(carried, [(10, 2, 2), (11, 2, 3)]);
    let refused: Vec<(Option<u32>, u64, u64, String)> = reading
        .refusals
        .iter()
        .map(|refusal| {
            (
                refusal.sid,
                refusal.at.line(),
                refusal.at.column(),
                refusal.reason.to_string(),
            )
        })
        .collect();
    assert_eq!(
        refused,
        [
            (
                Some(10),
                1,
                59,
                "gid 1 and sid 10 are read again at line 2, of the newer rev 2".to_owned()
            ),
            (
                Some(11),
                4,
                60,
                "gid 1 and sid 11 are a rule's before this one, of rev 2, and rev 1 is no newer"
                    .to_owned()
            ),
        ]
    );
}

/// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: observation.
/// `rawbytes` on the payload's content only: Suricata 8.0.9 refuses it
/// under a sticky buffer ("cannot be combined with the \"`http_uri`\" sticky
/// buffer") and on a content an older modifier binds, before it or after,
/// and loads it after `pkt_data`.
#[test]
fn rawbytes_is_for_the_payload_only() {
    for options in [
        r#"content:"abc"; rawbytes;"#,
        r#"pkt_data; content:"abc"; rawbytes;"#,
    ] {
        round_trip(&carried(options));
    }
    for (options, subject, reason) in [
        (
            r#"http.uri; content:"abc"; rawbytes;"#,
            "keyword rawbytes",
            "content \"abc\": rawbytes is for the payload's content, not http.uri's",
        ),
        (
            r#"content:"abc"; rawbytes; http_uri;"#,
            "keyword rawbytes",
            "content \"abc\": rawbytes is for the payload's content, not http.uri's",
        ),
        (
            r#"content:"abc"; http_uri; rawbytes;"#,
            "keyword rawbytes",
            "content \"abc\": rawbytes is for the payload's content, not http.uri's",
        ),
        (
            r#"file.data; content:"abc"; rawbytes;"#,
            "keyword rawbytes",
            "content \"abc\": rawbytes is for the payload's content, not file.data's",
        ),
        (
            "rawbytes;",
            "keyword rawbytes",
            "a content modifier follows a content of the buffer open",
        ),
    ] {
        assert_eq!(
            refused(options),
            (subject.to_owned(), reason.to_owned()),
            "{options}"
        );
    }
}

/// Verifies: REQ-IDS-1. Technique: boundary. Oracle: specification.
/// `Rule::read` reads one rule's text: none or two refused as the text.
#[test]
fn one_rule_is_read_from_one_rules_text() {
    for text in [
        "",
        "# only a comment\n",
        "alert http any any -> any any (sid:1;)\nalert http any any -> any any (sid:2;)\n",
    ] {
        let refusal = Rule::read(text, &context()).expect_err(text);
        assert_eq!(refusal.subject, Subject::Text, "{text:?}");
        assert_eq!(refusal.sid, None);
    }
}

/// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: observation.
/// A rule inspects one side of a transaction, the request's or the
/// response's, and the raw header only where its flow says which; as
/// Suricata 8.0.9 refuses the others ("mixes keywords with conflicting
/// directions", "`http_raw_header` signature without a flow direction").
#[test]
fn a_rule_inspects_one_side_of_a_transaction() {
    for options in [
        r#"http.uri; content:"a"; http.header; content:"b"; file.data; content:"c";"#,
        r#"http.stat_code; content:"200"; http.server; content:"x";"#,
        r#"flow:to_server; http.header.raw; content:"a"; http.uri; content:"b";"#,
        r#"flow:established,to_client; http.header.raw; content:"a";"#,
    ] {
        round_trip(&carried(options));
    }
    for (options, subject, reason) in [
        (
            r#"http.uri; content:"a"; http.stat_code; content:"200";"#,
            "keyword http.stat_code",
            "http.stat_code is the response's and http.uri the request's: one rule inspects one side",
        ),
        (
            r#"content:"a"; http_method; http.location; content:"b";"#,
            "keyword http.location",
            "http.location is the response's and http.method the request's: one rule inspects one side",
        ),
        (
            r#"http.header.raw; content:"a";"#,
            "keyword http.header.raw",
            "http.header.raw is the request's or the response's as the rule's flow says: flow:to_server or flow:to_client",
        ),
        (
            r#"flow:established; http.header.raw; content:"a";"#,
            "keyword http.header.raw",
            "http.header.raw is the request's or the response's as the rule's flow says: flow:to_server or flow:to_client",
        ),
    ] {
        assert_eq!(
            refused(options),
            (subject.to_owned(), reason.to_owned()),
            "{options}"
        );
    }
    let tls = |options: &str| {
        Rule::read(
            &format!("alert tls any any -> any any ({options} sid:1;)"),
            &context(),
        )
    };
    let refusal = tls(&format!(
        r#"tls.sni; content:"a"; ja3s.hash; content:"{}";"#,
        "0".repeat(32)
    ))
    .expect_err("a client's and a server's hello");
    assert_eq!(refusal.subject, Subject::Keyword("ja3s.hash".to_owned()));
}

/// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: observation.
/// A rule's buffers and keywords inspect one application protocol, its
/// header's where the header names one, and a packet's go with no
/// flow's, as Suricata 8.0.9 holds them (the comparison lab: every buffer
/// and every protocol's keyword under every protocol of the carried set,
/// and every two of them under `tcp`); the payload, a decoded run and
/// `file.magic` under any application protocol; `app-layer-protocol`,
/// `ip_proto` and `app-layer-event` held to their headers and to each
/// other. An ICMP header after an `ip_proto` of another protocol, which
/// Suricata loads, is refused with the one before it (REQ-IDS-5's
/// exceptions).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "a table of the layers carried and refused, one case each"
)]
fn a_rule_inspects_one_application_protocol() {
    let tls = r#"ja3.hash; content:"e7eca2baf4458d095b7f45da28c16c34"; tls.sni; content:"a";"#;
    let read = |header: &str, options: &str| {
        Rule::read(
            &format!("alert {header} any any -> any any ({options} sid:1;)"),
            &context(),
        )
    };
    for (header, options) in [
        ("http2", r#"http.uri; content:"a";"#),
        (
            "http1",
            r#"http.start; content:"a"; file.data; content:"b";"#,
        ),
        ("smb", r#"dcerpc.stub_data; content:"a";"#),
        ("smtp", r#"file.data; content:"a";"#),
        ("ftp-data", r#"file.data; content:"a";"#),
        ("tcp", r#"http.uri; content:"a"; file.data; content:"b";"#),
        ("tls", tls),
        ("udp", r#"dns.query; content:"a";"#),
        ("icmp", r#"http.uri; content:"a";"#),
        ("dns", r#"file.magic; content:"a";"#),
        (
            "tcp",
            r#"file.magic; content:"a"; tls.sni; content:"b"; pkt_data; content:"c";"#,
        ),
        ("ip", r#"icmpv4.hdr; content:"a"; pkt_data; content:"b";"#),
        ("http", r#"ipv6.hdr; content:"a";"#),
        ("tcp-pkt", r#"ipv6.hdr; content:"a";"#),
        ("tcp-pkt", r#"pkt_data; content:"a";"#),
        ("http", "dsize:>11; flags:S; window:2048;"),
        (
            "tcp",
            r#"itype:8; ipv6.hdr; content:"a"; pkt_data; content:"b";"#,
        ),
        (
            "http2",
            r#"http2.frametype:RSTSTREAM; urilen:1; http.uri; content:"a";"#,
        ),
        (
            "tcp",
            r#"filesize:<10000; file.data; content:"a"; http.uri; content:"b";"#,
        ),
        ("smb", "dcerpc.opnum:32;"),
        ("tls", r#"tls.version:1.2; tls.sni; content:"a";"#),
        ("ftp", "ftpbounce;"),
        ("snmp", "snmp.version:<=2;"),
        (
            "http",
            r#"app-layer-event:http.request_auth_unrecognized; http.uri; content:"a";"#,
        ),
        ("tcp", r#"app-layer-protocol:!tls; http.uri; content:"a";"#),
        ("tcp", r#"file.data; content:"a"; app-layer-protocol:http;"#),
        (
            "tcp-pkt",
            "app-layer-protocol:http; stream_size:server,<,5;",
        ),
        ("ip", r#"ip_proto:6; ipv6.hdr; content:"a";"#),
    ] {
        let rule = read(header, options).unwrap_or_else(|refusal| {
            panic!("{header} {options}: {}", atomos_error::said(&refusal))
        });
        round_trip(&rule);
    }
    let other = read("http2", "app-layer-event:http2.gzip_decompression_failed;")
        .expect_err("another protocol's events are outside the carried set");
    assert_eq!(other.reason, Reason::Uncarried);
    for (header, options, keyword, reason) in [
        (
            "dns",
            r#"http.uri; content:"a";"#,
            "http.uri",
            "http.uri inspects http1 or http2, where the header's dns holds the rule to dns",
        ),
        (
            "http",
            r#"tls.sni; content:"a";"#,
            "tls.sni",
            "tls.sni inspects tls, where the header's http holds the rule to http1 or http2",
        ),
        (
            "smb",
            r#"http.uri; content:"a";"#,
            "http.uri",
            "http.uri inspects http1 or http2, where the header's smb holds the rule to smb or dcerpc",
        ),
        (
            "http2",
            r#"http.start; content:"a";"#,
            "http.start",
            "http.start inspects http1, where the header's http2 holds the rule to http2",
        ),
        (
            "ftp",
            r#"file.data; content:"a";"#,
            "file.data",
            "file.data inspects http1 or http2 or smtp or ftp-data or smb, where the header's ftp holds the rule to ftp",
        ),
        (
            "dcerpc",
            r#"file.data; content:"a";"#,
            "file.data",
            "file.data inspects http1 or http2 or smtp or ftp-data or smb, where the header's dcerpc holds the rule to dcerpc",
        ),
        (
            "tcp",
            r#"tls.sni; content:"a"; dns.query; content:"b";"#,
            "dns.query",
            "dns.query inspects dns, where tls.sni holds the rule to tls",
        ),
        (
            "tcp",
            r#"file.data; content:"a"; tls.sni; content:"b";"#,
            "tls.sni",
            "tls.sni inspects tls, where file.data holds the rule to http1 or http2 or smtp or ftp-data or smb",
        ),
        (
            "tcp",
            r#"ssh.proto; content:"2"; http.uri; content:"a";"#,
            "http.uri",
            "http.uri inspects http1 or http2, where ssh.proto holds the rule to ssh",
        ),
        (
            "tcp",
            r#"file.data; content:"a"; dcerpc.stub_data; content:"b";"#,
            "dcerpc.stub_data",
            "dcerpc.stub_data inspects dcerpc, where file.data holds the rule to http1 or http2 or smtp or ftp-data or smb",
        ),
        (
            "tcp",
            r#"icmpv4.hdr; content:"a";"#,
            "icmpv4.hdr",
            "icmpv4.hdr is ICMP's header: the rule's protocol is icmp or ip, not tcp",
        ),
        (
            "tcp-stream",
            r#"ipv6.hdr; content:"a";"#,
            "ipv6.hdr",
            "ipv6.hdr is a packet's and tcp-stream the reassembled stream",
        ),
        (
            "tcp-pkt",
            r#"file.magic; content:"a";"#,
            "file.magic",
            "file.magic is a flow's and tcp-pkt a packet's alone",
        ),
        (
            "tcp",
            r#"http.uri; content:"a"; ipv6.hdr; content:"b";"#,
            "ipv6.hdr",
            "ipv6.hdr is a packet's and http.uri a flow's",
        ),
        (
            "http",
            r#"dsize:>11; http.uri; content:"a";"#,
            "dsize",
            "dsize is a packet's and http.uri a flow's",
        ),
        (
            "tcp-stream",
            "flags:S;",
            "flags",
            "flags is a packet's and tcp-stream the reassembled stream",
        ),
        (
            "http1",
            "http2.window:>2147483000;",
            "http2.window",
            "http2.window inspects http2, where the header's http1 holds the rule to http1",
        ),
        (
            "tcp",
            r#"tls.version:1.2; http.uri; content:"a";"#,
            "tls.version",
            "tls.version inspects tls, where http.uri holds the rule to http1 or http2",
        ),
        (
            "tcp",
            r#"filesize:<10000; dns.query; content:"a";"#,
            "filesize",
            "filesize inspects http1 or http2 or smtp or ftp-data or smb, where dns.query holds the rule to dns",
        ),
        (
            "tcp-pkt",
            "urilen:1;",
            "urilen",
            "urilen is a flow's and tcp-pkt a packet's alone",
        ),
        (
            "http",
            r#"urilen:1; http.stat_code; content:"200";"#,
            "http.stat_code",
            "http.stat_code is the response's and urilen the request's",
        ),
        (
            "tcp",
            "app-layer-protocol:!tls; app-layer-protocol:!http;",
            "app-layer-protocol",
            "app-layer-protocol is named once in a rule",
        ),
        (
            "udp",
            "app-layer-event:http.request_auth_unrecognized;",
            "app-layer-event",
            "app-layer-event names HTTP/1's events, which are over TCP, not udp",
        ),
        (
            "tcp",
            r#"http.uri; content:"a"; app-layer-protocol:!tls;"#,
            "app-layer-protocol",
            "app-layer-protocol follows http.uri, which sets the rule's application protocol",
        ),
        (
            "http",
            "app-layer-protocol:http;",
            "app-layer-protocol",
            "app-layer-protocol compares the flow's protocol: the rule's protocol is one of the network or the transport, not http",
        ),
        (
            "tcp",
            "app-layer-protocol:http; app-layer-protocol:!tls;",
            "app-layer-protocol",
            "app-layer-protocol is named once in a rule",
        ),
        (
            "tcp",
            "app-layer-protocol:http; app-layer-protocol:http;",
            "app-layer-protocol",
            "app-layer-protocol is named once in a rule",
        ),
        (
            "tcp",
            "ip_proto:6;",
            "ip_proto",
            "ip_proto is the IP header's: the rule's protocol is ip, not tcp",
        ),
        (
            "ip",
            "ip_proto:6; ip_proto:17;",
            "ip_proto",
            "an ip_proto that is one protocol is the rule's one ip_proto",
        ),
        (
            "ip",
            r#"ip_proto:6; icmpv4.hdr; content:"a";"#,
            "icmpv4.hdr",
            "icmpv4.hdr is ICMP's header and the rule's ip_proto another protocol's",
        ),
        (
            "ip",
            r#"icmpv6.hdr; content:"a"; ip_proto:6;"#,
            "icmpv6.hdr",
            "icmpv6.hdr is ICMP's header and the rule's ip_proto another protocol's",
        ),
        (
            "tcp",
            r#"ipv6.hdr; content:"a"; file.magic; content:"b";"#,
            "file.magic",
            "ipv6.hdr is a packet's and file.magic a flow's",
        ),
    ] {
        let refusal = read(header, options).expect_err(options);
        assert_eq!(
            refusal.subject,
            Subject::Keyword(keyword.to_owned()),
            "{header} {options}"
        );
        let said = refusal.reason.to_string();
        assert!(said.starts_with(reason), "{header} {options}: {said}");
    }
}

/// Verifies: REQ-IDS-4, REQ-IDS-5. Technique: decision-table. Oracle: observation.
/// `base64_data` follows a `base64_decode` of its own, anywhere before
/// it, and after it the payload alone opens another buffer, and no
/// transform applies to it, as Suricata 8.0.9 holds it (the comparison
/// lab: "seen without preceding `base64_decode`", "Rule buffer cannot be
/// reset after `base64_data`", "transforms must directly follow
/// stickybuffers").
#[test]
fn base64_data_follows_its_decode() {
    for options in [
        r#"content:"x"; base64_decode:relative; base64_data; content:"a"; base64_decode:relative; base64_data; content:"b";"#,
        r#"http.uri; content:"x"; base64_decode:relative; pkt_data; base64_data; content:"a";"#,
        r#"content:"x"; base64_decode:relative; base64_data; content:"a"; pkt_data; content:"b"; http.uri; content:"c";"#,
        r#"content:"x"; base64_decode:relative; content:"y"; base64_decode:relative; base64_data; content:"a";"#,
        r#"content:"x"; base64_decode:relative; base64_data; content:"a"; byte_test:1,=,1,0,relative;"#,
    ] {
        round_trip(&carried(options));
    }
    for (options, subject, reason) in [
        (
            r#"content:"x"; base64_data; content:"a";"#,
            "keyword base64_data",
            "base64_data follows a base64_decode, one for each",
        ),
        (
            r#"content:"x"; base64_decode:relative; base64_data; content:"a"; base64_data; content:"b";"#,
            "keyword base64_data",
            "base64_data follows a base64_decode, one for each",
        ),
        (
            r#"content:"x"; base64_decode:relative; base64_data; content:"a"; http.uri; content:"b";"#,
            "keyword http.uri",
            "http.uri follows base64_data: pkt_data comes between",
        ),
        (
            r#"content:"x"; base64_decode:relative; base64_data; to_lowercase; content:"a";"#,
            "keyword to_lowercase",
            "a transform follows a sticky buffer other than base64_data",
        ),
    ] {
        assert_eq!(
            refused(options),
            (subject.to_owned(), reason.to_owned()),
            "{options}"
        );
    }
}

/// Verifies: REQ-IDS-4, REQ-IDS-5. Technique: partition. Oracle: observation.
/// A hash's or a fingerprint's text is read in lower case and of its
/// length, a certificate's serial in upper case and between colons, as
/// Suricata 8.0.9 reads them (the comparison lab); another refused.
#[test]
fn hashes_and_serials_are_read_in_their_case_and_form() {
    let tls = |options: &str| {
        Rule::read(
            &format!("alert tls any any -> any any ({options} sid:1;)"),
            &context(),
        )
    };
    let hash = "0123456789ABCDEF0123456789ABCDEF";
    let fingerprint = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67";
    for (options, buffer, pattern) in [
        (
            format!(r#"ja3.hash; content:"{hash}";"#),
            Buffer::Ja3Hash,
            hash.to_ascii_lowercase(),
        ),
        (
            format!(r#"ja3s.hash; content:!"{hash}";"#),
            Buffer::Ja3sHash,
            hash.to_ascii_lowercase(),
        ),
        (
            format!(r#"tls.cert_fingerprint; content:"{fingerprint}";"#),
            Buffer::TlsCertFingerprint,
            fingerprint.to_ascii_lowercase(),
        ),
        (
            r#"tls.cert_serial; content:"ab:cd:ef";"#.to_owned(),
            Buffer::TlsCertSerial,
            "AB:CD:EF".to_owned(),
        ),
        (
            r#"tls_cert_serial; content:"0a:1b"; nocase;"#.to_owned(),
            Buffer::TlsCertSerial,
            "0A:1B".to_owned(),
        ),
    ] {
        let rule = tls(&options)
            .unwrap_or_else(|refusal| panic!("{options}: {}", atomos_error::said(&refusal)));
        assert_eq!(rule.inspections[0].buffer, buffer, "{options}");
        assert_eq!(
            content(&rule.inspections[0], 0).pattern,
            pattern.as_bytes(),
            "{options}"
        );
        round_trip(&rule);
    }
    for (options, reason) in [
        (
            r#"ja3.hash; content:"0123";"#,
            "content \"0123\": ja3.hash holds a text of 32 characters",
        ),
        (
            r#"tls.cert_fingerprint; content:"ab:cd";"#,
            "content \"ab:cd\": tls.cert_fingerprint holds a text of 59 characters",
        ),
        (
            r#"tls.cert_serial; content:"ABCDEF";"#,
            "content \"ABCDEF\": tls.cert_serial holds a serial's bytes between colons",
        ),
    ] {
        let refusal = tls(options).expect_err(options);
        assert_eq!(
            refusal.subject,
            Subject::Keyword("content".to_owned()),
            "{options}"
        );
        assert_eq!(refusal.reason.to_string(), reason, "{options}");
    }
}
