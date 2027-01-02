# Specification: the browser's seam protocol

The requirements of the protocol the browser's surface and its engine host
speak over their seam -- `atomos-web-protocol`, its generator
`atomos-cddl`, and the channel and sealed memory files of
`atomos-confinement` that carry it, roadmap M22.701 -- each once, with a
stable identifier that is never reused (decision 0259, proposed: the test
strategy's specification, a page per area). A test names the requirement
it verifies in the first line of its doc comment, as
`Verifies: REQ-WEBPROTOCOL-<n>`. The surface reads every message of the
engine host as untrusted -- the engine renders the web -- so the decoder,
the greeting and the transport are critical (decision 0259, section 6);
the generator runs in the repository alone, and a fault of it shows as two
ends that disagree, which the differential test and the lint stage find,
or as a secret held in plain text, which the test that reads the tree's
schema apart from the generator finds (REQ-WEBPROTOCOL-15).
The decoder is fuzzed by the target `decode_web_protocol` and the reader of
CDDL by `read_cddl`; the C++ codec generated for Chromium's tree is fuzzed by
the `FUZZ_TEST` of its generated GN gtest once the engine host's build
compiles it in the engine host's own folder (02-webengine1, roadmap
M22.701), and no build runs it before.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-WEBPROTOCOL-1 | The generator shall read a schema of CDDL (RFC 8610) in the part of the grammar its crate's page names -- rules, arrays of named members, choices, enumerations, `.size` and `.le`, integer ranges and bounded lists, with the comments directly above a rule, a member or a value as its documentation -- and shall refuse any other text, a schema past one mebibyte and types nested deeper than 32, at the line and column of what it does not take, without a panic. | M22.701; RFC 8610 section 3 and appendix B | in force | functional.correctness | major | test: syntax, partition, boundary, property |
| REQ-WEBPROTOCOL-2 | If a schema leaves a string's length, an integer's range or a list's count unbounded, or a message of it may take more than 65,536 bytes encoded, nest more than 16 arrays or name more than 253 descriptors, or a name is resolved through more than 64 others, then the generator shall refuse it at the rule that makes it so, before any code is generated. | M22.701 | in force | security.integrity | major | test: partition, boundary, property |
| REQ-WEBPROTOCOL-3 | If a rule, a member or an enumeration's value is named other than in plain kebab-case of words each begun with a letter, or by a name the generated Rust or C++ reserves, then the generator shall refuse the name where it stands. | M22.701 | in force | functional.correctness | major | test: partition |
| REQ-WEBPROTOCOL-4 | If bytes are not one message of the schema in CBOR's deterministic form (a float, a tag, a longer head, bytes after the item, a kind, a member's count, a value, a length or a range the schema does not admit, nesting deeper or bytes longer than its bounds), then the decoder shall refuse them with what is wrong and where, without a panic; and the encoder shall refuse to write a message that breaks a bound of the schema. | M22.701; RFC 8949 section 4.2.1 | in force | security.integrity | critical | test: partition, boundary, property |
| REQ-WEBPROTOCOL-5 | Every message the encoder writes shall decode as the same message, and every message the decoder reads shall encode again as the very bytes it was read from. | M22.701; RFC 8949 section 4.2.1 | in force | functional.correctness | critical | test: partition, property |
| REQ-WEBPROTOCOL-6 | Each side shall send the FNV-1a of 128 bits of the schema its code was generated from as its first message and read the peer's first; if the peer's first message is another, or states another digest, then the side shall refuse the seam before it reads anything else, and for good; each side shall take each step of its greeting once and in its turn, without waiting past what its caller waits; and until both hellos have passed, a side shall neither send nor read another message. | M22.701 | in force | security.integrity | critical | test: state-transition |
| REQ-WEBPROTOCOL-7 | A message shall name the descriptors that travel beside it by their index from 0, each once in the order they are sent; the schema shall type each as a sealed memory file or a socket; if a message arrives with another count of descriptors than it names, or one is sent with another count than it names, or a descriptor arrives that is not of the kind its message names, then the seam shall refuse it. | M22.701 | in force | security.integrity | critical | test: partition |
| REQ-WEBPROTOCOL-8 | The channel shall carry each record and its descriptors whole, in order, over a `SOCK_SEQPACKET` socket; if a record is empty, longer than its bound or arrives cut short, or its descriptors are more than its bound or cut short, then the channel shall refuse it, and the peer's end shall be told apart from a record. | M22.701 | in force | security.integrity | critical | test: partition, boundary, state-transition, fault-injection, property |
| REQ-WEBPROTOCOL-9 | A sealed memory file shall be sealed against writing, growing, shrinking and further seals before it is sent; if a file arrives without all four seals or longer than its receiver's bound, then the receiver shall refuse it before reading a byte. | M22.701 | in force | security.integrity | critical | test: partition, boundary, fault-injection, property |
| REQ-WEBPROTOCOL-10 | The C++ codec generated for Chromium's tree shall decode every message the Rust codec writes and encode it again as the same bytes, and shall refuse every message the Rust codec refuses. | M22.701 | in force; not met until M22.701 | functional.correctness | critical | test: differential, partition |
| REQ-WEBPROTOCOL-11 | If a generated file of a protocol is not what the schema the tree holds generates, byte for byte, or the schema is not there, then the lint stage shall refuse the tree, naming the file and its first line that differs. | M22.701 | in force | maintainability.modifiability | major | test: partition, boundary, exhaustive |
| REQ-WEBPROTOCOL-12 | Where a member of a message is named as a secret by the words of CONTRIBUTING §5d rule 48 and its value holds what that rule withholds, the generated code shall print the member without its value; and where a record is named as carrying a secret, the generator shall refuse a member of it that holds text or bytes and is named by no such word. | M22.701 | superseded by M22.797 | security.confidentiality | major | test: decision-table, exhaustive |
| REQ-WEBPROTOCOL-15 | Where the generator's options name a rule of the schema a secret, the generated Rust shall hold every member of that rule -- alone, as an optional, in a list, through any alias -- in `atomos_secret::SecretString`, and shall derive no `Clone` and no `PartialEq` for a record or a choice that holds one, itself or through a member; and if a rule named a secret is no text string, a rule named a secret or public is no alias of the schema or is named both, or a member is named as a secret by the words of CONTRIBUTING §5d rule 48 and its rule is none of the secrets, then the generator shall refuse the schema. | M22.797 | in force | security.confidentiality | major | test: decision-table, partition, exhaustive |
| REQ-WEBPROTOCOL-16 | Every text and byte string of a message whose rule is neither named a secret nor public shall be held in a type whose `Debug` prints its length alone. | M22.797 | in force | security.confidentiality | major | test: partition |
| REQ-WEBPROTOCOL-17 | The encoder and the decoder shall wipe every copy of a message's texts and bytes they make in ordinary memory -- the CBOR values a message is written from and read into, the members of a record written before a later one is refused, the bytes written, a record the seam received and handed to the decoder -- before the copy is freed, whatever the outcome (a record the channel refuses for its length or its descriptors is not one: the channel drops it unwiped); and a refusal of a member that holds a secret shall name the member and the kind of its breach, never its value. | M22.797 | in force | security.confidentiality | critical | test: partition, boundary |

REQ-WEBPROTOCOL-8 binds the channel wherever it is used: it is also the
framed channel between a confined helper and its parent (decision 0350).
Its rule on an empty record holds at every end but one (the coordinator,
2026-12-31 11:14): a helper's end as the parent that started it handed it
at its start -- `atomos_confinement::channel::Handed`, made from that
descriptor alone -- reads an empty record as its parent's end without
asking the socket, as a helper's list of system calls holds no `poll(2)`
and no send of the channel, its parent's among them, sends an empty
record.
