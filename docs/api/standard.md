# The atomos API Standard

One normative standard for every API atomos builds -- the management API on
the Management Server (Q-354) first, and every HTTP interface after it. It
merges the Microsoft Azure REST API Guidelines, Google's API Improvement
Proposals (AIP) and Zalando's RESTful API Guidelines, with the IETF's RFCs
normative over all three, in the precedence the owner fixed once (Q-355).
The roadmap item is [M0.35](../planning/roadmap.md); the first API built to it
is [M9.17](../planning/roadmap.md)'s.

Q-355 names "every API atomos ever builds". This page reads that as every
interface a program of another party reads or writes: the HTTP APIs, which
this page governs whole, and every interface of atomos's own that is not
HTTP -- the CLI's machine-readable output, a service's own socket protocol --
which follows [Names](#names), [Values and representations](#values-and-representations)
and [Versioning and compatibility](#versioning-and-compatibility) wherever
they apply to its form, the rest of the page being HTTP's.

**Status.** Written 2026-12-13, before any API exists, and revised the same
day after an independent review. The rules are binding from the first line
of an OpenAPI document; the checks that hold them (the lint, the
breaking-change diff, the fuzzing from the description and the system tests)
are built with the first API, and until a check exists its rule binds review.
Every claim about an outside source was read at the source on 2026-12-13,
and every claim the review questioned was read there a second time: the
guidelines on their current pages, the RFCs and drafts in the RFC Editor's
and the IETF's records. A claim that cannot be read at its source is marked
**[source check]**, a task until it is read.

Revised 2026-12-25 for the owner's decisions of 2026-12-13: the description
is OpenAPI 3.2 (Q-418), atomos's identifiers are in its one namespace
(Q-417), the contact is the project's one address (Q-420), and SCIM's two
exceptions are decided (Q-419). The lint was built the same day ([The
checks](#the-checks)). The places this revision cites inside OpenAPI 3.2 --
its Discriminator, Security Scheme and Media Type Objects -- could not be
read at the source in the session that wrote it, and are marked
**[source check]** until they are.

## Contents

- [How to read this standard](#how-to-read-this-standard)
- [Precedence](#precedence)
- [Scope: the native API, dialects and protocol endpoints](#scope-the-native-api-dialects-and-protocol-endpoints)
- [The description](#the-description)
- [The resource model](#the-resource-model)
- [Names](#names)
- [Values and representations](#values-and-representations)
- [Methods and status codes](#methods-and-status-codes)
- [Errors](#errors)
- [Concurrency](#concurrency)
- [Idempotency](#idempotency)
- [Collections: pagination, filtering, ordering](#collections-pagination-filtering-ordering)
- [Long-running operations](#long-running-operations)
- [The event stream](#the-event-stream)
- [Behaviour under load](#behaviour-under-load)
- [Versioning and compatibility](#versioning-and-compatibility)
- [Security](#security)
- [Observability](#observability)
- [Dialects](#dialects)
- [The checks](#the-checks)
- [Conflicts between the sources, and how the precedence resolves each](#conflicts-between-the-sources-and-how-the-precedence-resolves-each)
- [Sources](#sources)

## How to read this standard

- **Requirement levels.** The key words MUST, MUST NOT, REQUIRED, SHALL,
  SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY and
  OPTIONAL are to be interpreted as described in BCP 14 ([RFC 2119], [RFC
  8174]) when, and only when, they appear in all capitals. A SHOULD that an
  API departs from is said in its description, at the place, with the reason
  (`x-atomos-departure`, [API-012](#the-description)); a departure nobody
  wrote down is a defect.
- **Rule identifiers.** Every rule has an identifier, `API-` and a number
  of three digits or more, given once and never reused or renumbered. A rule that is changed
  keeps its identifier and says since when; a rule that is withdrawn keeps
  its row, its level `withdrawn`, its check `--` and its text the reason --
  as the roadmap keeps its rows.
  Each section owns a block of numbers (the description `API-0xx`, the
  resource model `API-1xx`, names `API-2xx`, and so on to the dialects'
  `API-13xx`); a new rule takes the number after the highest in its
  section's block and stands in that section, so the numbers within a
  section do not always run in the order of its rows.
- **Roles.** **The owner** is the person who decides atomos's product and
  risk questions ([docs/QUESTIONS.md](../QUESTIONS.md)). **The builder** is
  whoever builds atomos -- its developers and their agents -- to whom Q-355
  gives the conflicts the sources leave open.
- **One level per rule.** A rule's level is the level of every obligation
  in its text; a point of another level is a rule of its own.
- **Every rule names its source** -- the RFC and its section, the rulebook's
  section, the AIP, the Azure guideline, the Zalando rule -- or `builder`
  where the sources leave the point open and Q-355 gives it to the builder;
  each such decision is also a row of the
  [conflicts table](#conflicts-between-the-sources-and-how-the-precedence-resolves-each)
  or said in its section.
- **Every rule names its check**, one or more of:

  | Check | What it is | When it runs |
  | --- | --- | --- |
  | `lint` | A static check of the OpenAPI document, rule by rule | Stage 1, with the repository's other rules (`cargo xtask test lint`): it compiles nothing of the API's crate, and reads its document as a file |
  | `diff` | The document compared with the one of the last release, every difference classed compatible or breaking ([Versioning and compatibility](#versioning-and-compatibility)) | Stage 2 |
  | `fuzz` | Requests generated from the description -- valid, boundary and invalid -- sent to the implementation in process, each response, ledger entry, log line and metric held to the description and to the rule | Stage 2 for the fixed corpus and every input that ever failed; around the clock on the server (CONTRIBUTING §10) |
  | `system` | The API served on a booted machine and reached over the network, a claim of `atomos test` with its breaker: the transport, the client certificates, the source addresses, a foreign machine | Stage 3 |
  | `review` | A person or an agent reads it: a word's sense or a model's fitness is not a program's to judge | Every change |

  A rule whose check is `review` alone is one no program can hold; a rule
  that a program could hold and does not is a debt, named in
  [The checks](#the-checks).

## Precedence

Q-355 fixes the order once. Each source rules **in its own domain**; an
earlier source overrides a later one wherever both speak:

| Rank | Source | Rules over |
| --- | --- | --- |
| 1 | **The IETF's RFCs**, and the specifications the owner's decisions name: OpenAPI 3.2 with JSON Schema 2020-12 (Q-354, Q-418), and Server-Sent Events as the WHATWG's HTML defines them (Q-354) | Everything they specify. An RFC is followed as written; where it leaves a choice, the ranks below choose |
| 2 | **The configuration's rulebook** ([docs/schema/rules.md](../schema/rules.md)) and its principles | Names and values: how a field, a collection, an enumeration value and every kind of value is spelled, and the words of its glossary |
| 3 | **Google's AIP** | The resource model: resources, names, collections, standard and custom methods, standard fields, long-running operations as resources |
| 4 | **Microsoft's Azure REST API Guidelines** | Behaviour under load: throttling, retries, timeouts, the mechanics of long-running operations, limits |
| 5 | **Zalando's RESTful API Guidelines** | Compatibility: evolution, versioning, deprecation, the tolerant reader |

Four further rules complete it:

1. **A source outside its domain ranks below the domain's owner**, and among
   sources none of which owns the point the order of the table holds.
2. **An Internet-Draft is not an RFC.** Where this standard adopts one --
   the `Idempotency-Key` field, which Q-355 names, and the `RateLimit`
   fields, which the builder chose -- its draft version is cited, and the
   rule follows the RFC when one is published.
3. **Another specification ranks as the choice that adopts it.** A
   specification that is neither an RFC nor named by a decision -- W3C Trace
   Context, CloudEvents -- binds only through a rule of this page that
   adopts it and says whose choice that is; once adopted, it is followed as
   written in what it specifies.
4. **A conflict the sources leave open is the builder's** (Q-355), decided by
   what is best and most usual, and written in the conflicts table with the
   reason. CONTRIBUTING stands above all of it: nothing here relaxes a rule
   of the contract -- above all §6a (no silent behaviour), §11a (correctness,
   stability, integrity and security first) and §12 (hardening).

## Scope: the native API, dialects and protocol endpoints

| Kind | What it is | What binds it |
| --- | --- | --- |
| **The native API** | Every HTTP API atomos designs itself: the management API of Q-354, its event stream, and every API a service of atomos's own exposes | This whole standard |
| **A dialect** | A standard interface carried by the management API and served by it, in its own protocol: SCIM 2.0 (Q-354) | Its RFCs, literally, in everything they specify; of this standard only [Security](#security), [Behaviour under load](#behaviour-under-load) and [Observability](#observability) ([Dialects](#dialects)) |
| **A protocol endpoint** | An endpoint whose protocol another body defines and atomos implements: OIDC and OAuth 2.0 (atomos Identity, Q-346), ACME (atomos CA, Q-345), RADIUS (Q-348), IPP (Q-366), the Secret Service API (Q-366) | Its specification, literally (Q-355); of this standard only [Security](#security), [Behaviour under load](#behaviour-under-load) and [Observability](#observability), where the protocol runs over HTTP, as for a dialect |

Configuration is not data of any API: it changes by editing the project's
YAML and `atomos publish` (Q-356), and **no API of atomos changes
configuration**. The native API carries runtime data -- records of registered
kinds -- and reads observed state.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-001 | MUST | An API of atomos changes runtime data alone. No method creates, changes or removes configuration -- a role, a machine, a network, a right -- and none writes persistent state other than runtime data and the API's own records of its operations and requests. | Q-354, Q-356 | review, fuzz |
| API-002 | MUST | Every kind of runtime data is reached through exactly one interface, the management API; a dialect maps onto the same kinds and the same records, never onto a store of its own. | Q-354 | review |
| API-003 | MUST | A protocol endpoint follows its specification literally, and of this standard only the rules of [Security](#security), [Behaviour under load](#behaviour-under-load) and [Observability](#observability) apply to it, as [API-1300](#dialects) and [API-1302](#dialects) say for a dialect; it is never described as a resource of a native API. | Q-355 | review |

## The description

Every API is described before it is built, in one document, and the document
is the contract: the CLI's verbs are generated from it (M6.19), the lint and
the diff read it, the fuzzing is generated from it.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-010 | MUST | Every native API is described by one OpenAPI 3.2 document, in JSON that is I-JSON ([RFC 7493]), named `openapi.json`, written before its implementation and kept in the repository beside the crate that serves it. It uses the objects and members of OpenAPI 3.2 and JSON Schema 2020-12 that the profile of [The checks](#the-checks) reads, and no other; every `$ref` names a component the document holds. | Q-354; Q-418; Zalando #100, #101; OpenAPI 3.2 | lint |
| API-011 | MUST | The description is complete: every path, method, parameter, header, request body, response status, response header and media type the implementation accepts or sends is in it, and nothing else is accepted or sent. | Zalando #151; builder | fuzz |
| API-012 | MUST | The document uses no specification extension (`x-`) except those this standard names: `x-atomos-immutable` ([API-139](#the-resource-model)), `x-atomos-departure` (a SHOULD departed from, with its rule's ID and the reason), `x-atomos-personal-data` ([API-1115](#security)), and Zalando's `x-api-id` and `x-audience` ([API-013](#the-description)). | builder; Zalando #218 | lint |
| API-013 | MUST | `info.version` is the API's version in Semantic Versioning 2.0.0, `MAJOR.MINOR.PATCH` with no pre-release or build suffix. `info.title`, `info.description` and `info.license` are given, and `info.contact` with its `name`, `url` and `email`, all three the atomos project's and never a person's: `url` the project's website, `https://` and the namespace's domain, and `email` the project's one address, both as `atomos-namespace` spells them. `info.x-api-id` is a UUID given once and never changed; `info.x-audience` is `external-partner` for an API third parties reach (the management API, Q-354) and `component-internal` for one that only atomos's own components call. | Zalando #116; Zalando #218, #219; Q-417; Q-420 | lint, diff |
| API-014 | MUST | Every operation has an `operationId` in `snake_case` that names it as its method and resource: `list_people`, `create_person`, `get_person`, `update_person`, `delete_person`, `cancel_operation`. The `operationId` is the CLI verb's source and never changes: `list_` is `list`, `get_` is `show`, `update_` is `set`, `create_` and `delete_` are themselves, a custom method is its own verb ([CLI-011](../cli/standard.md#c2-verbs)). | AIP-131--136; Rulebook "Words" | lint, diff |
| API-015 | MUST | Every schema, parameter, response and operation has a `description`: a sentence for a human reader, in the project's British English. | Rulebook "The glossary" (`description`); Zalando #103 (overridden, see conflicts) | lint |
| API-016 | MUST | Every example in the document is valid against its schema, and every schema that a request or response uses has at least one example. | builder (CONTRIBUTING §8) | lint |
| API-017 | MUST | The running API serves its own description at `/openapi.json` and announces it with a `Link` field of relation `service-desc` ([RFC 8631]) on every response to `GET /`; a host that serves several APIs lists them in an API catalogue at `/.well-known/api-catalog` ([RFC 9727], [RFC 8615]). | RFC 8631; RFC 9727; builder | fuzz |
| API-018 | MUST | Every schema of a request body is closed -- `additionalProperties: false`, or `unevaluatedProperties: false` where it composes schemas -- and every schema of a response body is open, with neither: a request names nothing the API does not know, and a client reads a response that says more than it knew of. The request schemas are the ones [API-306](#values-and-representations) derives; the response schema is the kind's resource schema. | Rulebook "The files" (a field not known is refused); Azure `rest-fail-for-unknown-fields`; Zalando #108, #111 | lint |
| API-019 | MUST | A value type of [Values and representations](#values-and-representations) is referred to by `$ref` to its one component (`#/components/schemas/size`, `.../duration`, ...), generated from the Rust type that reads it; no schema restates a value type's pattern inline. | Rulebook "Values" (one type, one reader) | lint |
| API-020 | MUST NOT | A value type of the rulebook does not carry a JSON Schema `format` whose meaning is another form: `format: duration` is RFC 3339 Appendix A's ISO 8601 duration (`PT30S`), not the rulebook's `30s`. Such a type is described by its `pattern` and its component's name alone. | JSON Schema 2020-12 Validation §7.3.1; Rulebook "Values" | lint |
| API-021 | MUST | A value whose form is exactly that of a JSON Schema format carries it: `format: date` for a day, `date-time` for an instant, `uuid` for a UUID. | JSON Schema 2020-12 Validation §7.3.1, §7.3.5; builder | lint |
| API-022 | MUST NOT | A member whose value may be one of several kinds of object is not described by `oneOf` with a `discriminator`: each kind is a member of its own, and exactly one of them is written ([API-305](#values-and-representations)). `oneOf` appears only to say that exactly one of such a set of members is present, its branches differing in `required` alone; `discriminator` is not used. | Rulebook "One spelling per field"; OpenAPI 3.2, the Discriminator Object **[source check]** (a `discriminator` changes no validation, and readers differ in what they make of it) | lint |
| API-023 | MUST | The document declares its means of authentication in `components.securitySchemes` and requires them by a top-level `security`: a scheme of type `mutualTLS` for the client certificate ([API-1102](#security)), an `http` scheme `Bearer` only for a certificate-bound token ([API-1103](#security)), and for SCIM's access token, the owner's exception ([API-1304](#dialects)), a scheme of type `oauth2` with the `clientCredentials` flow alone, whose `tokenUrl` is atomos's token endpoint, required by a dialect's own operations and by no other. No scheme of type `apiKey` or `openIdConnect`, no `http` scheme `basic` and no other OAuth 2.0 flow is declared. An operation open without a credential ([API-1101](#security)) says so with `security: []`, and no other operation does. | OpenAPI 3.2, the Security Scheme Object **[source check]**; RFC 8705; Q-419 (SCIM's token, [API-1304](#dialects)); D-20261229-1822 (2026-12-29: DPoP struck, so no `DPoP` scheme) | lint, fuzz |

## The resource model

The model is AIP's: an API is a set of **resources**, each of a **kind**, held
in **collections** and named by a path; it is changed through a small set of
**standard methods**, and a **custom method** only where a change is not a
change of the resource's fields. The kinds of runtime data are a register
(M9.17): each kind is declared once, owned by one service, and every API that
carries it refers to it.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-100 | MUST | An API is modelled as resources, each of a registered kind, never as procedures: a path names a thing, and the method says what is done to it. | AIP-121; Zalando #138, #141 | review, lint |
| API-101 | MUST | A resource's path is its collection and its name, `/<collection>/<name>`, and a resource that belongs to another -- whose life ends with its parent's -- is in its parent's collection, `/<collection>/<name>/<collection>/<name>`. Nothing is nested to group resources that merely sit well together. | AIP-122; Rulebook "Blocks" (nesting only where something belongs to something) | lint, review |
| API-102 | SHOULD | A path is at most two resources deep, a parent and its child; a third level is argued in the description. | builder (stricter than Zalando #147's three levels) | lint |
| API-103 | MUST | A collection's identifier is the kind's plural noun, the same word the configuration uses for a block of that kind where one exists (`people`, `groups`, `devices`, `role_assignments`, `operations`). | AIP-122; Rulebook "Blocks"; Zalando #134 | lint, review |
| API-104 | MUST | A singleton -- a resource of which its parent has exactly one -- is named by its singular noun with no name after it (`/devices/<name>/settings`), and is read and updated, never created or deleted. | AIP-156 | lint |
| API-105 | MUST | The standard methods are these, and a resource offers those of them it supports with exactly these shapes: **list** `GET /<collection>`, **get** `GET /<collection>/<name>`, **create** `POST /<collection>`, **update** `PATCH /<collection>/<name>`, **delete** `DELETE /<collection>/<name>`. | AIP-131--135; RFC 9110 §9.3; RFC 5789 | lint |
| API-106 | MUST NOT | `PUT` is not used on a resource of the native API: a resource is created by `POST` and changed by `PATCH`, one way each. | AIP-134 (`PUT` strongly discouraged); Rulebook "One thing, one spelling" | lint |
| API-107 | MUST | A custom method is `POST /<collection>/<name>:<verb>` (or `/<collection>:<verb>` on a collection), its verb a `snake_case` English verb, and `GET` in place of `POST` only where the method is safe; it is used only where the effect is not a change of the resource's own fields -- `:cancel` an operation, `:rotate` a key, `:test` a profile. A change of a field is an update, never a custom method (`state` is set by `PATCH`, not by `:disable`). | AIP-136 (its `camelCase` verbs overridden, see conflicts); Zalando #141 (overridden in part, see conflicts) | lint, review |
| API-108 | MUST | `GET` is supported wherever a resource or collection can be read, and `HEAD` answers wherever `GET` does, with the same fields and no content. | RFC 9110 §9.1, §9.3.2 | fuzz |
| API-109 | MUST NOT | `OPTIONS`, `TRACE` and `CONNECT` are not implemented by a native API, and are answered `501 Not Implemented`, as every method the server does not implement is; there is no browser client to serve (Q-358). A method the server implements and the resource does not offer is answered `405` with `Allow`. | RFC 9110 §9.1, §9.3.6--9.3.8, §15.5.6, §15.6.2; Q-358 | fuzz |
| API-130 | MUST | Every resource carries the standard fields that apply to it, each with the same name, type and meaning in every kind: `name` (the resource's name, [Names](#names)); `uuid` (a UUID the server assigns once and never reuses, so that a record deleted and made again under its name is told apart in the ledger); `description`; `display_name` (a person's label, free text, Q-380); `created` and `updated` (instants); `entity_tag`; `state` where the resource has a life cycle. | AIP-148 (overridden in its `uid`, `etag` and `_time` names, see conflicts); AIP-216; Rulebook "Words", "The glossary" | lint |
| API-131 | MUST | `uuid`, `created`, `updated` and `entity_tag` are output only (`readOnly: true`), and a request that writes one is refused with `422`, naming it. | Rulebook "Present, absent, empty" (a field that does nothing is refused); RFC 9110 §15.5.21; AIP-203 (its silent clearing not taken, see conflicts) | lint, fuzz |
| API-132 | MUST | A resource's `name` is the last segment of its path and nothing else. A reference from one resource to another is the bare name of the resource referred to, in a field named for its kind ([API-207](#names)): `"group": "staff"`, never a path, a URI or a name prefixed by its kind. A reference to a child resource is two fields, the parent's bare name in the field named for the parent's kind and the child's in the field named for its own (`"device": "kiosk-7", "interface": "eth0"`). Where a field could refer to resources of several kinds, each kind is a field of its own and exactly one is written ([API-305](#values-and-representations)). | Rulebook "References" (a reference is the bare name; there is no path); Rulebook "One spelling per field"; AIP-122, AIP-124 (their resource name in reference fields not taken, see conflicts) | lint, review |
| API-133 | MUST | A resource whose name the client chooses is created with the name in the body (`POST /people` with `{"name": "ada", ...}`); a resource whose name the server assigns -- an operation -- gets a UUID ([RFC 9562], version 7) as its name. | Rulebook "Names"; AIP-133 (overridden in its `{resource}_id` parameter, see conflicts); RFC 9562 | lint, fuzz |
| API-134 | MUST | A create returns `201 Created`, the `Location` field naming the new resource, its `ETag`, and its whole representation. | RFC 9110 §15.3.2, §10.2.2; AIP-133 | fuzz |
| API-135 | MUST | A create of a name that exists is refused with `409 Conflict`, never taken as an update. | AIP-133; RFC 9110 §15.5.10 | fuzz |
| API-136 | MUST | An update is `PATCH` with a JSON Merge Patch document ([RFC 7396], `application/merge-patch+json`): a member present sets the field, a member `null` removes it (sets it to its default), a member absent leaves it; a list is replaced whole. It returns `200 OK` with the whole representation and the new `ETag`. | RFC 7396; RFC 5789; Azure "PATCH: use JSON Merge Patch"; AIP-134 (its `update_mask` not taken, see conflicts) | lint, fuzz |
| API-137 | MUST | A delete returns `204 No Content`; a delete of a resource that does not exist is `404 Not Found`. Deleting a resource deletes what belongs to it, or is refused with `409` naming what still belongs to it -- the description says which, per kind. | RFC 9110 §9.3.5, §15.3.5; AIP-135 | fuzz |
| API-138 | MUST | A change that would leave a reference pointing at nothing is refused with `409`, naming the reference: a group is not deleted while a role assignment names it, unless the description says the delete takes the assignments with it. | Rulebook "References" (every reference resolves); builder | fuzz |
| API-139 | MUST | A field that can be written at creation and never changed is marked `x-atomos-immutable: true`, and an update that changes it is refused with `422`, naming it; one that repeats its value changes nothing, as any member does. | AIP-203 (IMMUTABLE); builder | lint, fuzz |
| API-140 | SHOULD | A batch of changes to one kind is a custom method on the collection (`POST /people:batch_create`). | AIP-233, AIP-234 | review |
| API-141 | MAY | A mutating method accepts `validate_only=true`. | AIP-163 | lint |
| API-142 | MUST | A batch is applied all or nothing, in one transaction and one ledger entry; there is no partial success and no `207`. | AIP-233, AIP-234 (a synchronous batch is atomic); Zalando #152 (overridden, see conflicts) | fuzz |
| API-143 | MUST | A method that accepts `validate_only=true` checks the request in full -- authorisation, preconditions, references -- and changes nothing; its answer is the one the request would get, with `200` in place of `201`, and a refusal wherever the request would be refused. | AIP-163 | fuzz |
| API-144 | MUST NOT | A native API offers no soft delete: a `DELETE` removes the record, the ledger keeps what happened (its personal data as M6.21 decides), and a resource that is to be set aside and taken back is given a `state` that says so, changed by `PATCH` ([API-107](#the-resource-model)). There is no `:undelete`, no `show_deleted` and no deleted record answering `GET`. | builder; AIP-164 (optional, not taken, see conflicts) | lint, fuzz |

## Names

The rulebook's words are the API's words: a person who reads a project's YAML
and an API's JSON reads one language (Q-355: "`snake_case` as in the YAML").

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-200 | MUST | Every JSON member name, query parameter, collection identifier, custom-method verb and `operationId` is English words in `snake_case`, lowercase ASCII letters and digits joined by single underscores, beginning with a letter: `^[a-z][a-z0-9]*(_[a-z0-9]+)*$`. | Rulebook "Words"; Q-355; Zalando #118, #130 | lint |
| API-201 | MUST | A name is a whole word, never an abbreviation, except where the abbreviation is the thing's own name, as the rulebook allows (`dns`, `dhcp`, `vlan`, `mac`, `ssh`, `tls`, `url`, `vm`, ...); of the standard fields this is `uuid` alone, RFC 9562's name for the value it holds. The entity tag is `entity_tag`, the trace `trace`. | Rulebook "Words" | review |
| API-202 | MUST | One word for one thing, everywhere: a field takes the word the rulebook's glossary gives -- `name`, `address`, `network`, `port`, `from`, `to`, `reachable_from`, `user`, `command`, `timeout`, `every`, `at`, `keep`, `size`, `description` -- and never a word the glossary refuses for it (`id`, `ip`, `source`, `interval`, `retention`, `comment`, ...). | Rulebook "The glossary" | review |
| API-203 | MUST | Spelling is the project's British English (`cancelled`, `licence`, `authorisation` in prose and names); a name another specification fixes -- an HTTP field (`Authorization`), a SCIM attribute (`userName`), a CloudEvents attribute (`specversion`) -- keeps its owner's spelling. | CONTRIBUTING §5d rule 15; Rulebook "Words"; Zalando #103 (overridden, see conflicts) | review |
| API-204 | MUST | A yes/no field names the property positively (`locked`, `primary`, `mirrored`): never `is_`, `has_`, `enable_`, `disable_`, `no_`, `use_`. | Rulebook "Yes, no, or one of several"; AIP-140 (no `is` prefix); Azure "DO NOT use 'is' prefix" (ConsiderationsForServiceDesign) | review |
| API-205 | MUST | Where a yes/no would hide a third answer, the field is an enumeration that names the values. | Rulebook "Yes, no, or one of several" | review |
| API-206 | MUST | An enumeration's values are `snake_case` English words (`running`, `succeeded`, `cancelled`); a term of another specification keeps its owner's spelling. There is no `unspecified` value: an absent field means its documented default, and a field without a safe default is required. A problem's `code` is no enumeration of this rule: it is an identifier of the catalogue of errors, in the catalogue's own grammar ([API-502](#errors)). | Rulebook "Words", "Present, absent, empty"; AIP-126, Zalando #240 (overridden, see conflicts); decision 0042 | lint |
| API-207 | MUST | A field holding a reference is named for what it refers to -- `person`, `group`, `device`, `network` -- and the plural for a list of them; or for the relation, where the relation is the point (`member_of`, `reachable_from`). | Rulebook "References" | review |
| API-208 | MUST | An instant or a day is named for the event as the configuration names it, a past participle or the verb: `created`, `updated`, `deleted`, `expires`, `started`, `finished`. Never a `_at`, `_time`, `_date` or `_timestamp` suffix. | Rulebook "The glossary", the configuration's `created` and `expires` ([the schema](../schema/README.md)); AIP-142, Zalando #235 (overridden, see conflicts) | review |
| API-209 | MUST | A quantity names what it counts or measures, and its unit is in its value, never in its name: `size: "8GiB"`, `timeout: "30s"`; a count is a plural noun or ends in `count` where the plural alone would name the things themselves (`member_count`). | Rulebook "Values"; AIP-141 (overridden in its unit suffixes, see conflicts) | review |
| API-210 | MUST | A path segment is a collection identifier, a resource's name, or a custom method; never a verb (except a custom method's, after `:`), never a file extension, never an empty segment or a trailing slash, never `/api`, never a version. | AIP-122, AIP-136; Zalando #135, #136, #115 | lint |
| API-211 | SHOULD | An HTTP field atomos defines is avoided where a registered one says the thing; one that must be defined is named in letters, digits and hyphens, beginning with a letter, each word capitalised as the registered fields are (`Idempotency-Key`), and never with an `X-` prefix. | RFC 9110 §16.3.1, §16.3.2.1 (letters, digits and hyphens; no `X-`); RFC 6648; Zalando #132; builder (the capitals, since field names are case-insensitive, RFC 9110 §5.1) | lint |

**A resource's name** follows the rulebook's grammar for what an operator
names: lowercase letters `a`--`z`, digits and hyphens, beginning with a
letter, not ending with a hyphen, at most 63 characters. **A name the server
assigns** is a UUID in its lowercase canonical form. The two are told apart
by their spelling -- as the rulebook tells atomos's own names apart -- so a
name a person gives that has a UUID's form (`8-4-4-4-12` hexadecimal digits)
is refused.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-220 | MUST | A name a client chooses matches `^[a-z][a-z0-9-]{0,62}$`, does not end in a hyphen, and is refused when it has a UUID's form; it is unique within its collection. | Rulebook "Names" | lint, fuzz |
| API-221 | MUST | A name never changes. A resource that is to be called otherwise is created anew; what a person reads and may change is `display_name`. | AIP-180 (a resource must not change its name) | lint, diff |
| API-222 | MUST | Names, paths and member names are compared exactly, byte for byte: `Ada` and `ada` are different names, and the first is refused by the grammar. | RFC 3986 §6.2.1; builder | fuzz |

## Values and representations

A value is written in the API as the configuration writes it. The rulebook's
table of values is the API's: one type and one reader for each kind of value,
the same Rust type behind the YAML and the JSON, so that a size is a size
wherever it is written. What the rulebook does not have, an RFC gives.

| A value that is | Is written | Source |
| --- | --- | --- |
| Yes or no | `true`, `false` | Rulebook; RFC 8259 |
| A count | a JSON integer, `0` to `2^53 - 1`; a count the description says may exceed it is, in every value it takes, a string of decimal digits | Rulebook; RFC 7493 §2.2 |
| Free text | a string a person reads -- `display_name`, `description` -- by [API-309](#values-and-representations) | RFC 9839; UAX #15 |
| A size | a string, a whole number and a binary unit: `"512MiB"` | Rulebook |
| A share | a string, a whole number and `%`: `"40%"` | Rulebook |
| A duration | a string, a whole number and one unit, `ms`, `s`, `min`, `h`, `d`: `"30s"` | Rulebook |
| No limit | `"unlimited"` | Rulebook |
| A rate | a string: `"100/s"`, `"10MiB/s"`, `"100Mbit/s"` | Rulebook |
| An address, a network's range, a run, a port | the rulebook's forms: `"192.168.10.5"`, `"192.168.10.0/24"`, `"tcp/22"` | Rulebook |
| A time of day | `"03:30"` | Rulebook |
| A day | `"2026-12-13"`, RFC 3339's `full-date`, as the configuration's `created` and `expires` | RFC 3339 §5.6; the schema |
| An instant | `"2026-12-13T14:05:09Z"`, RFC 3339's `date-time` in UTC with `Z`, whole seconds or up to nine digits of fraction | RFC 3339 §5.6; builder |
| A secret | never in a representation; a method whose purpose is to hand one over says its form ([API-1108](#security), [API-1113](#security)) | Rulebook "Secrets" |
| A name, a reference | as in [Names](#names) | Rulebook |

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-300 | MUST | Every request and response body is JSON ([RFC 8259]) that is also I-JSON ([RFC 7493]): UTF-8, no duplicate member names, no number beyond IEEE 754 double precision -- a count that may exceed `2^53 - 1` is a string of digits. | RFC 8259; RFC 7493 | lint, fuzz |
| API-301 | MUST | The media type of a body is `application/json`, except `application/merge-patch+json` for an update, `application/problem+json` for a problem and `text/event-stream` for the event stream; each carries a `version` parameter only where [API-1002](#versioning-and-compatibility) serves two representations of a kind side by side. A request in another media type is refused with `415`, a request whose `Accept` excludes the answer with `406`. | RFC 9110 §15.5.7, §15.5.16; RFC 7396; RFC 9457; Zalando #114 | lint, fuzz |
| API-302 | MUST | Every value is written in the form of the table above, through its one component ([API-019](#the-description)); a value in a request body in any other form is refused with `422`, naming the member by its JSON Pointer ([RFC 6901]), and a parameter's with `400`, naming the parameter. | Rulebook "Values"; RFC 9457 §3 (its example) | lint, fuzz |
| API-303 | MUST | `null` is not written in a response and not accepted in a request, except in a JSON Merge Patch, where it removes a member and the kind's update schema allows it ([API-306](#values-and-representations)). An absent member means the documented default. | Rulebook "Present, absent, empty"; RFC 7396 §2; Azure (nulls only in merge-patch requests); Zalando #122, #123 | lint, fuzz |
| API-304 | MUST | A list is written as a JSON array, `[]` where it is empty, and never as `null`; in a request an empty list is accepted only where empty means something of its own, as in the configuration. A list names nothing twice; a duplicate is refused naming the first. | Rulebook "Present, absent, empty"; Zalando #124 | lint, fuzz |
| API-305 | MUST | A field has one type. Never a string or a list, a number or an object; where a thing comes from one of several sources, each source is a field of its own and exactly one is written. | Rulebook "One spelling per field" | lint |
| API-306 | MUST | Every kind has one **resource schema**, `<kind>` (`person`), generated from the Rust type that holds the kind: the schema of every response that carries the resource, open by [API-018](#the-description), its output-only members `readOnly` and its secrets `writeOnly`. Its two request schemas are derived from it by the same generator and never written by hand. **`<kind>_create`**, the body of a create: the resource schema without its `readOnly` members, at every depth; closed; requiring what the resource schema requires and does not mark `readOnly`. **`<kind>_update`**, the JSON Merge Patch body of an update: the same members, closed at every depth; no member required and no `oneOf`; `null` added to the type of every member that has a default or may be absent, and to no other, since a required member cannot be removed; a list's items in the create schema's form, since a list is replaced whole. The resource after the merge is held to the resource schema's rules, and one that breaks a rule is refused with `422`. Nothing is defined twice, and the lint derives both request schemas afresh and compares them with the document. | Zalando #252 (a single resource schema for reading and writing, which the derived request schemas restate and never redesign); RFC 7396 §2; AIP-203; builder (the derivation) | lint |
| API-307 | MUST | A map from names to values (`additionalProperties` with a schema) is used only where the keys are names of the rulebook's grammar the client chooses; a fixed set of keys is an object with named members. | Zalando #216 (map keys exempt from its #118); builder | lint, review |
| API-308 | MUST NOT | A floating-point number is not used for a value the rulebook writes in its own form, nor for money or an identifier; JSON numbers with a fraction appear only for a measured quantity of observed state, documented with its unit in its description. | Rulebook "Values"; builder | lint |
| API-309 | MUST | Free text is held to these rules, and a value that breaks one is refused with `422`, naming the member and the rule, never altered: it is in Unicode Normalization Form C; its code points are RFC 9839's Unicode Assignables (no surrogate, no noncharacter, no legacy control); it holds no control character except the line feed, U+000A, and that only in a member the description says is several lines (`description`); it holds none of the directional embedding, override and isolate controls U+202A--U+202E and U+2066--U+2069, which RFC 8264's FreeformClass disallows and which make a text read otherwise than it is stored (CVE-2021-42574); and its length in code points is bounded by `maxLength`, at most 256 for `display_name` and 4096 for `description`, a higher bound argued in the description. atomos's own clients normalise to NFC before they send. | RFC 9839 §2.2, §3, §4; UAX #15; RFC 8264 §4.3, §9.13; Rulebook "Values" (a value in another form is refused); CONTRIBUTING §6a; builder (the bounds) | lint, fuzz |

## Methods and status codes

The method's semantics are RFC 9110's; the status codes are its and RFC
6585's, the most specific that fits, and nothing outside the IANA registry.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-400 | MUST | `GET` and `HEAD` are safe: they change no resource, write no ledger entry and start nothing. | RFC 9110 §9.2.1 | fuzz, review |
| API-401 | MUST | A request sent twice has the effect of one. `DELETE` is idempotent by its method; `PATCH`, which is not, is made so by its required `If-Match` ([API-602](#concurrency)), the second request being refused with `412` and changing nothing; every `POST` carries an `Idempotency-Key` ([Idempotency](#idempotency)). | RFC 9110 §9.2.2; RFC 5789 §2 (PATCH neither safe nor idempotent, and can be made idempotent) | fuzz |
| API-402 | MUST | Every response status is one IANA registers, and the most specific one that fits; the description lists, per operation, every status it sends. | RFC 9110 §15; Zalando #243, #220, #151 | lint, fuzz |
| API-403 | MUST | These statuses, for these conditions, and no other status for them: `200` a read, an update, a custom method done; `201` a create; `202` a long-running operation accepted; `204` a delete; `400` a request that cannot be read -- a body that is not I-JSON, a parameter or header that does not parse or is out of its range, a query parameter the operation does not define, a required header missing, a framing fault ([API-1116](#security)); `401` a bound token missing or not valid, where the operation takes one, with its scheme's `WWW-Authenticate` challenge; `403` no valid client certificate where the operation requires one ([API-1112](#security)), a fresh signature missing, not valid or seen before ([API-1104](#security)), or a credential without the right; `404` no such resource; `405` a method the server implements and the resource does not have, with `Allow`; `406`; `409` a state that does not allow it -- the name exists, a reference still points at it, an `Idempotency-Key` in use; `410` an event position the stream no longer holds; `412` a precondition false; `413`; `414`; `415`; `422` a body that is read but refused -- an unknown or output-only member, a member of the wrong type or form, a required one missing, a rule of its kind broken -- or an `Idempotency-Key` sent again with another request ([API-612](#idempotency)); `428` a precondition required and absent; `429` a client's limit reached; `431`; `500` a fault of the server; `501` a method the server does not implement ([API-109](#the-resource-model)); `503` the service unable for now. | RFC 9110 §9.1, §15, §15.5.2, §15.5.21; RFC 6585 §3--§5; RFC 9457 §3 (its example answers a body's faults with `422`); draft-ietf-httpapi-idempotency-key-header-09 §2.7; builder | lint, fuzz |
| API-404 | MUST NOT | `3xx` is not sent by a native API, except `304 Not Modified` to a conditional `GET`; a resource never moves. | RFC 9110 §15.4; builder | fuzz |
| API-405 | MUST | A `2xx` is sent only when everything the request asked was done; an error is never a `200` with a body that says it failed. | RFC 9110 §15.3 | fuzz |
| API-406 | MUST | Before it says whether a resource exists, the API checks that the caller may read it: a caller without the right gets `403` for a resource that exists and for one that does not, alike, so that existence does not leak. A caller with the right to read and not to change gets `404` for a resource that does not exist and `403` for a change of one that does. | AIP-211 | fuzz |
| API-407 | MUST | A conditional `GET` whose `If-None-Match` holds the current entity tag is answered `304`; every response of the management API carries `Cache-Control: no-store`, since what it holds is decided by the caller's right, and no shared cache may keep it. | RFC 9110 §13.1.2; RFC 9111 §5.2.2.5 | fuzz |
| API-408 | MUST NOT | `Prefer` is not honoured: every preference -- `return`, `respond-async`, `handling`, `wait` -- is ignored as RFC 7240 allows, the request is answered as the description says, and no `Preference-Applied` is sent. A response has one shape ([API-708](#collections-pagination-filtering-ordering)), a method is long-running by its description alone ([API-801](#long-running-operations)), and a request is refused wherever it is not valid. | RFC 7240 §2, §3; Rulebook "One thing, one spelling"; builder | fuzz |
| API-409 | MUST | A request with a query parameter the operation does not define is refused with `400`, naming the parameter, never served as if it were not there. | Azure `collections-error-on-unknown-parameter`, `http-parameter-validation`; CONTRIBUTING §6a; builder (the status) | lint, fuzz |
| API-410 | MUST | A request header field the description and HTTP's own specifications do not define is ignored and never refused: gateways, libraries and the platform add fields of their own. A field the description defines is read by its rule, and one that does not parse is refused with `400`, naming it. | RFC 9110 §5.1 (recipients SHOULD ignore unrecognized fields); Azure `http-allow-unrecognized-headers`, `http-parameter-validation` | fuzz |

## Errors

Every error of a native API is a problem detail of [RFC 9457], extended by
atomos's members. It is the API's form of CONTRIBUTING §6's rule that an
error names where, what was expected and what was found, and what to do --
and of §6's rule that an error quotes no value a secret could be.

```json
{
  "type": "https://atomos.ts13.de/problems/precondition-failed",
  "title": "The resource was changed since it was read",
  "status": 412,
  "detail": "The person was changed after the entity tag the request carries was read. Read the person again, apply the change to what it is now, and send the request with the new entity tag.",
  "code": "precondition-failed",
  "trace": "4bf92f3577b34da6a3ce929d0e0e4736"
}
```

```json
{
  "type": "https://atomos.ts13.de/problems/invalid-request",
  "title": "The request has values that are not valid",
  "status": 422,
  "detail": "Two members of the request are not valid; each is named below.",
  "code": "invalid-request",
  "errors": [
    {
      "pointer": "#/name",
      "code": "name-grammar",
      "detail": "A name is lowercase letters, digits and hyphens, beginning with a letter; the value has an uppercase letter."
    },
    {
      "pointer": "#/keep",
      "code": "duration-form",
      "detail": "A duration is a whole number and one unit -- ms, s, min, h, d -- such as '90d'; the value has no unit."
    }
  ],
  "trace": "4bf92f3577b34da6a3ce929d0e0e4736"
}
```

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-500 | MUST | Every `4xx` and `5xx` of a native API has an `application/problem+json` body of RFC 9457. | RFC 9457 §3; Q-355 | lint, fuzz |
| API-501 | MUST | `type` is an absolute URI, the same for one problem wherever it is raised, and its documentation page; `title` is the problem's one sentence, the same every time; `status` equals the response's status; `detail` says this occurrence and what the client can do about it. `instance` is not sent: RFC 9457 makes it the identifier of the occurrence, not of the resource concerned, and the occurrence is found by `trace` ([API-505](#errors)). `about:blank` is not used. | RFC 9457 §3.1, §3.1.1 (absolute URIs recommended), §3.1.5, §4.2.1; CONTRIBUTING §6 | lint, fuzz |
| API-502 | MUST | `code` is the problem's identifier in atomos's catalogue of errors -- lowercase words joined by hyphens, never reused, the grammar of the warnings' catalogue (decision 0042) -- and every `code` an API raises has its entry and its page; `type` ends in it. | decision 0042; builder | lint |
| API-503 | MUST | A request refused for its content names each member at fault in `errors`, an array of objects with `pointer` (a JSON Pointer into the request body in its URI fragment form, `#/name`, [RFC 6901] §6, as RFC 9457's example writes it), `code` and `detail`; a query parameter or a header at fault is named by `parameter` or `header` in place of `pointer`. All faults found are named at once, not the first alone. | RFC 9457 §3 (the example's `errors`); RFC 6901; CONTRIBUTING §6 | fuzz |
| API-504 | MUST NOT | A problem quotes no value other than that of a member the schema does not mark as a secret or as personal data ([API-1115](#security)), and never a credential, a header's value, a stack trace, an internal path, a query or a library's message. | RFC 9457 §5; Zalando #177; CONTRIBUTING §6 ("The line, every value masked") | fuzz, review |
| API-505 | MUST | Every problem carries `trace`, the trace identifier of the request ([Observability](#observability)), so that the server's log of it can be found. | builder; W3C Trace Context (adopted by API-1200) | fuzz |
| API-506 | MUST | A client identifies a problem by its `type`, and the problem's `code` is the `type`'s last segment ([API-502](#errors)), so that the two never disagree; `title` and `detail` are for a person, and an API may improve their wording in any release. | RFC 9457 §3.1.1 (consumers MUST use `type` as the primary identifier), §3.1.3; builder | lint, review |
| API-507 | MUST | The base of every `type` URI is `https://atomos.ts13.de/problems/`, in atomos's one namespace, its domain as `atomos-namespace` spells it, the same for every API of atomos; no description spells another. | Q-417; builder (the path `problems/`) | lint |
| API-508 | MUST | `title` and `detail` are in the project's British English, and every problem carries `Content-Language: en-GB`; the language is not negotiated, and `Accept-Language` is ignored. A client that shows a problem in another language translates it by its `type`. | RFC 9457 §1 (negotiation allowed, not required); RFC 9110 §12.5.4, §8.5; CONTRIBUTING §5d rule 15; builder | fuzz |

## Concurrency

Every change of a resource is conditional on the state the client saw. A
lost update in an audited management API is a change nobody made, and the
ledger would record it as somebody's; so the native API requires the
precondition, where the three guidelines only offer it.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-600 | MUST | Every response that carries a resource's representation carries its strong entity tag in `ETag`, and the representation carries the same value in its `entity_tag` member, so that a resource read in a list can be changed without reading it again. | RFC 9110 §8.8.3; AIP-154; Azure (ETags SHOULD be returned) | fuzz |
| API-601 | MUST | An entity tag changes with every change of the resource and only then; it is opaque to the client and reveals nothing (no counter of other resources, no time). | RFC 9110 §8.8.3; builder | fuzz, review |
| API-602 | MUST | Every `PATCH`, every `DELETE` and every custom method that changes a resource requires `If-Match` with the entity tag the client holds; a request without it is refused with `428 Precondition Required`, and one whose tag is not the current one with `412 Precondition Failed` and the current `ETag`. `If-Match: *` is refused with `428`: a change is made to a state somebody saw. | RFC 9110 §13.1.1, §15.5.13; RFC 6585 §3; builder (stronger than AIP-154, Azure and Zalando #182, which offer it; AIP-154's `409` for a stale tag not taken, see conflicts) | lint, fuzz |
| API-603 | MUST | Preconditions are evaluated in RFC 9110's order and only where the request would otherwise succeed: a `DELETE` of a resource that does not exist is `404`, not `412`. | RFC 9110 §13.2.1, §13.2.2 | fuzz |
| API-604 | MUST | A change and its ledger entry are one transaction: either both are made or neither is, and the entity tag returned is that of the state the ledger records. | M9.17 (the ledger in the same transaction); builder | review, fuzz |

## Idempotency

A request that creates or acts is sent again when its answer is lost; the
second must not act twice. Q-355 names the `Idempotency-Key` field for it.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-610 | MUST | Every `POST` of a native API requires the `Idempotency-Key` field, a Structured Field string ([RFC 9651] §3.3.3) holding a version-4 or version-7 UUID the client makes for this request; a `POST` without it is refused with `400` and the problem `idempotency-key-missing`. | Q-355; draft-ietf-httpapi-idempotency-key-header-09 §2, §2.7; Zalando #230; builder (required, where the draft and Zalando offer) | lint, fuzz |
| API-611 | MUST | The server keeps each key with a digest of the request -- the method, the path, the credential's subject and the body's SHA-256 -- and the answer it gave, for at least 24 hours; the description says how long. | draft-ietf-httpapi-idempotency-key-header-09; builder (Azure's repeatability window is at least five minutes) | review, fuzz |
| API-612 | MUST | A request with a key the server holds and the same digest gets the first answer again -- its status, its fields and its body -- without acting; with another digest it is refused with `422` and the problem `idempotency-key-reused`. | draft-ietf-httpapi-idempotency-key-header-09 §2.7 | fuzz |
| API-613 | MUST | A request with a key whose first request is still being processed is refused with `409` and the problem `idempotency-key-in-use`, and a `Retry-After`. | draft-ietf-httpapi-idempotency-key-header-09 §2.7 | fuzz |
| API-614 | MUST | A key is bound to the credential's subject: another client's key is another key, and can never return another client's answer. | builder (security) | fuzz |
| API-615 | MUST | The key and its digest are written in the ledger entry of the change it made, so that an audit can tell a retried request from a second one. | builder; Q-356 (audited in the ledger) | fuzz, review |

## Collections: pagination, filtering, ordering

Every list is paged by an opaque cursor (Q-355). The shape is AIP's, the
names are the rulebook's, and one envelope serves every collection -- the
same thing said the same way everywhere.

```json
{
  "items": [
    {"name": "ada", "uuid": "01938d6f-2c1e-7a55-b0c4-6f1d2e8a9b30", "display_name": "Ada Lovelace", "entity_tag": "\"kq3Vx9Lw\"", "created": "2026-12-13T09:12:44Z", "updated": "2026-12-13T09:40:02Z"}
  ],
  "next_page_token": "CiAKGjAuMDI1NjM4OTQ0NTM2Nzk0NzQ1"
}
```

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-700 | MUST | Every list method is paged from its first version: adding paging later is a breaking change. | AIP-158; Zalando #159 | lint |
| API-701 | MUST | A list answers an object with `items`, the array of the resources' whole representations, and `next_page_token` where a further page exists; on the last page `next_page_token` is absent. No collection answers a bare array. | AIP-158; Zalando #248; Rulebook "One thing, one spelling", "Present, absent, empty" | lint, fuzz |
| API-702 | MUST | A client asks for a page size with `page_size`, an integer, and for the next page with `page_token`, the URL-safe string the last page gave; the description gives each collection's default and maximum; `page_size` absent or `0` is the default, one above the maximum is answered with the maximum, and a negative one is refused with `400`. A page may hold fewer items than asked, and none, while a next page exists; only the absence of `next_page_token` says the end. | AIP-158 | lint, fuzz |
| API-703 | MUST | A page token is opaque, protected against tampering (authenticated by the server's key), bound to the credential's subject and to the request's parameters other than `page_size`, which a client may change from page to page and the server honours, and expires; a token changed, another's, combined with other parameters or expired is refused with `400` and the problem `page-token-invalid`. | AIP-158 (the new page size honoured, other arguments kept); builder (security) | fuzz |
| API-704 | MUST NOT | Offset paging (`offset`, `skip`, page numbers) is not offered, and a list does not count its total. | Q-355 (cursor); Zalando #160; AIP-158 (total optional, not taken) | lint |
| API-705 | MUST | Paging is stable under change: an item that exists for the whole walk and matches the filter is returned exactly once, whatever is created or deleted meanwhile. | builder | fuzz |
| API-706 | SHOULD | Where a collection is filtered, it takes `filter`, one expression in AIP-160's syntax reduced to what the collection documents -- comparisons, `AND`, `OR`, `NOT`, `:` for membership; one parser reads it (CONTRIBUTING §5d rule 17), and it is fuzzed. An expression naming a field the collection does not filter on is refused with `400`. | AIP-160 | lint, fuzz |
| API-707 | SHOULD | Where a collection can be ordered, it takes `order_by`, a list of fields separated by commas, each optionally followed by ` desc`; the order without it is documented and stable. | AIP-132 | lint, fuzz |
| API-708 | MUST NOT | There is no parameter selecting fields of a representation (`fields`, `read_mask`) and none embedding other resources: a representation is whole and one shape. | Rulebook "As little as can be written"; builder (AIP-157 and Zalando #157, #158 not taken) | lint |
| API-709 | MUST | A right is granted per kind and per method, never per member: whoever may read a resource reads it whole. Members that need a narrower right than the rest of their kind -- a person's private address beside the name every colleague sees -- are a child resource of their own, a singleton with its own right (`/people/<name>/private_details`), and a representation is never filtered by who reads it. | builder; OWASP API Security Top 10 2023, API3 (object property level authorisation); AIP-211 (permissions per method); [API-708](#collections-pagination-filtering-ordering) | lint, fuzz |

## Long-running operations

A change that cannot be finished within a request's time is a resource of its
own, an **operation**, which the client reads until it is done. The model --
the operation as a resource, in one collection, with standard methods -- is
AIP-151's; the mechanics of accepting and polling under load are Azure's;
the status code is RFC 9110's.

```json
{
  "name": "01938d7e-5b8a-7c41-9d2f-5a0e3c7b1f22",
  "state": "running",
  "progress": "40%",
  "device": "kiosk-7",
  "created": "2026-12-13T14:05:09Z",
  "updated": "2026-12-13T14:05:31Z",
  "entity_tag": "\"Z8pR2mQe\""
}
```

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-800 | MUST | A method that may not finish within its documented time answers `202 Accepted` with the operation's representation as its body, `Content-Location` naming the operation (`/operations/<uuid>`), and `Retry-After` saying when to read it again. | RFC 9110 §15.3.3, §8.7; AIP-151; Azure (`202`; `lro-status-monitor-retry-after` for `Retry-After` on a status monitor, which RFC 9110 §10.2.3 defines for `503` and `3xx` alone; its `operation-location` not taken, see conflicts) | lint, fuzz |
| API-801 | MUST | A method is long-running or not by its description, always the one or always the other, never by the load of the moment. | builder; AIP-151 (no explicit rule; a long-running method's signature returns an `Operation`, and so does every call of it) | lint |
| API-802 | MUST | Every operation is a resource of the one collection `/operations`, read by `GET`, listed by `GET /operations` (paged and filtered like any collection), and cancelled by `POST /operations/<uuid>:cancel`. | AIP-151 | lint |
| API-803 | MUST | An operation's `state` is one of `queued`, `running`, `succeeded`, `failed`, `cancelled`; the last three are final and never change. A failed operation carries `problem`, a problem detail of RFC 9457; an operation that makes or changes a resource carries the reference to it from its creation, in the field named for that resource's kind ([API-132](#the-resource-model)), exactly one such field per operation. | AIP-151 (`done`, `error`, `response`); Azure (`NotStarted`, `Running`, `Succeeded`, `Failed`, `Canceled`); Rulebook "Yes, no, or one of several" | lint, fuzz |
| API-804 | SHOULD | A running operation says its `progress` as a share (`"40%"`) where it can be measured, and never one it cannot honestly measure. | builder; Rulebook "Values" | review |
| API-805 | MUST | While an operation is not final, every `GET` of it carries `Retry-After` in seconds; a client reads it no sooner than that. | Azure `lro-status-monitor-retry-after`; RFC 9110 §10.2.3 (the field's syntax) | fuzz |
| API-806 | MUST | An operation is kept for at least 7 days after it is final, and the description says for how long; it is never deleted by a client. | builder; AIP-151 (retention left to the API) | lint, fuzz |
| API-807 | MUST | Cancelling a final operation is refused with `409`; cancelling a running one answers `202`, and the operation ends either `cancelled`, every change it made undone, or `succeeded` where it finished first. | AIP-151 and its `google.longrunning.Operations` service (`CancelOperation`); builder | fuzz |
| API-808 | MUST | Changes an operation makes are written to the ledger as they are made, each under the operation's name, and the operation and the resource it changes are read consistently: once the operation is `succeeded`, a `GET` of the resource it names shows the result. | Q-356; builder | review, fuzz |

## The event stream

Whoever follows changes reads one stream of Server-Sent Events, the ledger's
position as each event's id (Q-354). Each event is a CloudEvent (M9.18).

```text
id: 7f3a9c-000000000000412a
event: change
data: {"specversion":"1.0","id":"7f3a9c-000000000000412a","source":"https://management.example.org/","type":"de.ts13.atomos.person.updated","subject":"ada","time":"2026-12-13T14:05:31Z","datacontenttype":"application/json","data":{"name":"ada","entity_tag":"\"kq3Vx9Lw\""}}
```

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-820 | MUST | The stream is `GET /events` answering `text/event-stream` as the WHATWG's Server-Sent Events define it; each event's `id` is the position in the ledger of the change it reports, and the stream is in the ledger's order. | Q-354; WHATWG HTML §9.2 | lint, fuzz |
| API-821 | MUST | A client that reconnects sends `Last-Event-ID` with the last position it read, and gets every event after it, none twice and none missed; a position the server no longer holds is answered `410 Gone` with the problem `position-expired`, and the client reads the collections afresh. A position of another epoch of the ledger (after a restore) is answered alike. | Q-354; WHATWG HTML §9.2; M9.18 (epochs); builder | fuzz |
| API-822 | MUST | Each event's `data` is one CloudEvent 1.0 in its JSON form: `id` the ledger position; `source` the API's root as an absolute URI; `type` the reverse-DNS form of atomos's namespace, `de.ts13.atomos.` as `atomos-namespace` spells it, then the kind and the change (`de.ts13.atomos.person.created`, `.updated`, `.deleted`); `subject` the resource's bare name, the kind being in `type` ([API-132](#the-resource-model)); `time` the instant of the change. Its own `data` holds the resource's `name`, its new `entity_tag` and, for a child resource, the reference to its parent, never the whole record unless the description says so. | CloudEvents 1.0.2 (`source` an absolute URI RECOMMENDED; `type` prefixed by a reverse-DNS name, SHOULD), adopted by M9.18; M9.18; Q-417 | lint, fuzz |
| API-823 | MUST | A client sees the events of exactly the resources it may read; an event of a resource it may not read is left out, and nothing in the stream says it was. | builder (security); Q-354 (scoped) | fuzz |
| API-824 | MUST | The server sends a comment line at least every 15 seconds while nothing happens, and a `retry:` field, in milliseconds, when the stream opens; it closes a stream at the latest after an hour, so that a credential that expired is asked again. | WHATWG HTML §9.2.7 (a comment "every 15 seconds or so"); builder (the hour) | fuzz |
| API-825 | MUST | `type` values of CloudEvents keep their spelling across releases: renaming one is a breaking change. | Zalando #106; builder | diff |
| API-827 | MUST | A subject holds at most 8 open streams at once, and a further one is refused with `429` ([API-901](#behaviour-under-load)). The server holds at most 1000 events or 1 MiB unsent per stream; a stream whose reader falls further behind is closed, and the client resumes with `Last-Event-ID`, losing nothing ([API-821](#the-event-stream)). The description states both bounds. | CONTRIBUTING §12; builder (the figures) | fuzz |
| API-828 | MUST | An event's `data` changes compatibly within a major version, by the diff's rules for a response ([API-1003](#versioning-and-compatibility), [API-1004](#versioning-and-compatibility)), and incompatibly only in a new major version. `dataschema` is not sent: the description served at `/openapi.json` ([API-017](#the-description)) holds the schema of every event's `data`, and the API's major version is the version of each. | CloudEvents 1.0.2 (`dataschema` OPTIONAL); CloudEvents Primer, "Versioning of CloudEvents"; Zalando #106 | diff |
| API-829 | MUST NOT | No native API offers webhooks or any other call from the server to an address a client names: whoever follows changes reads the stream. The OpenAPI document has no `webhooks` and no `callbacks`. | Q-354 (the stream serves whoever follows changes); builder (a call to an address a client names exposes the server to request forgery, OWASP API Security Top 10 2023, API7) | lint |
| API-826 | MUST | The event stream is described in the OpenAPI document as a `text/event-stream` response of `GET /events` whose media type describes each event by its `itemSchema` -- the event's `id`, `event` and `data`, all three required, the `data` a string, as Server-Sent Events carry text, of `contentMediaType` `application/cloudevents+json`, the CloudEvent in its JSON form, whose `contentSchema` refers to the component that is the CloudEvent -- and never the stream by a whole `schema`; each CloudEvent's own `data` is a schema per `type` under `components`, so that the lint, the diff and the CLI read the events as they read the resources. | Q-354; Q-418; OpenAPI 3.2, the Media Type Object's `itemSchema` and its sequential media types **[source check]**; WHATWG HTML §9.2 (an event's `data` is text); JSON Schema 2020-12 Validation §8 (`contentMediaType`, `contentSchema`); CloudEvents' JSON Event Format (`application/cloudevents+json`) **[source check]** | lint, diff |

## Behaviour under load

Azure's domain: an API stays useful under a flood, and one client never
exhausts it for the others (CONTRIBUTING §12: everything has a rate limit,
counted per source, and nobody has to switch it on).

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-900 | MUST | Every native API limits the rate of requests per authenticated subject, and before authentication per source address; no client can reach a limit for another. The limits are on without configuration and sit high enough that ordinary use never meets them. | CONTRIBUTING §12 | fuzz, system |
| API-901 | MUST | A request over a limit is refused with `429 Too Many Requests`, a problem `rate-limited`, and `Retry-After` in seconds. | RFC 6585 §4; RFC 9110 §10.2.3; Zalando #153 (its `X-RateLimit-*` not taken, see conflicts) | fuzz |
| API-902 | SHOULD | Responses carry the `RateLimit-Policy` and `RateLimit` fields of draft-ietf-httpapi-ratelimit-headers, so that a client slows before it is refused; the rule follows the draft's field names until it is an RFC. | draft-ietf-httpapi-ratelimit-headers-12 §2, §3; builder | fuzz |
| API-903 | MUST | A server that cannot take a request for now -- overloaded, its database failing over -- answers `503 Service Unavailable` with `Retry-After`, never a request that waits without bound. | RFC 9110 §15.6.4, §10.2.3 | review, fuzz |
| API-904 | MUST | Every request is bounded: the body's size (`413`), the target's length (`414`), the fields' size (`431`), the time the server works on it, and the depth and length of every JSON value; each bound is in the description, and a request over one is refused before it is read further. | RFC 9110 §15.5.14, §15.5.15; RFC 6585 §5; CONTRIBUTING §12; builder | lint, fuzz |
| API-905 | MUST | atomos's own clients -- the CLI first -- retry only `429`, `503`, and a connection lost before an answer; only a request that is safe, idempotent or carries an `Idempotency-Key`; after `Retry-After` where it is given, else after an exponentially growing pause with full jitter; and within a total deadline, after which they say what failed (decision 0051: every step has a time limit). | AIP-194 (`UNAVAILABLE` retryable; `RESOURCE_EXHAUSTED` retryable where the wait is short, which `Retry-After` states); RFC 6585 §4 (`429` MAY carry `Retry-After`); Azure (the note under `rest-error-additional-properties-allowed`: `Retry-After` is what clients rely on to back off); decision 0051 | review |
| API-906 | MUST | A method's work is bounded in the number of resources it touches; a change of more than the description's bound is a long-running operation or is refused. | builder | fuzz, review |

## Versioning and compatibility

Zalando's domain. An API evolves without breaking its clients, and a change
that would break them is caught by the diff against the last release before it
is merged -- not by a client in the field.

**These rules bind from the release of 1.0.** Before it there is no
compatibility of any kind ([decision 0082](../decisions/0082-no-compatibility-before-1-0.md)):
the diff's last release is 1.0's, so until then every description is
compared with nothing, and a change that would be breaking needs no
deprecation and no new major version.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-1000 | MUST | An API changes compatibly within a major version: nothing a client of the last release sends is refused, and nothing it reads is gone or means another thing. | Zalando #106, #107; AIP-180 | diff |
| API-1001 | MUST | The version is not in the path, not in a query parameter and not in a field: the API's major version is its OpenAPI document's `info.version` major, and a client learns it from the description. | Zalando #113, #115; builder (AIP-185's `/v1` and Azure's `api-version` not taken, see conflicts) | lint |
| API-1002 | MUST | A breaking change is made only in a new major version of the API, only in a major release of atomos, and only after the part it removes or changes was deprecated for the period of [API-1012](#versioning-and-compatibility). Where two incompatible representations of one kind must be served side by side, they are told apart by a media type's parameter, never by the path. | Zalando #106, #114, #185; builder | diff |
| API-1003 | MUST | These are breaking, and the diff refuses them within a major version: a path, method, parameter, response member, enumeration value of a request, status the client is told to expect, or media type removed or renamed; a request's type, form, pattern or bound tightened, or a response's loosened; an optional request member or parameter made required, or a new required one added; a default changed; a response member that was always present made optional; an `operationId`, a problem's `code` or a CloudEvent `type` changed; a method made long-running or no longer so; a field made immutable; a limit lowered below what the last release documented. | Zalando #106, #107; AIP-180; builder | diff |
| API-1004 | MUST | These are compatible, and the diff passes them: a path, method, optional request member or parameter, response member, response status of a new condition, enumeration value, problem `code`, or CloudEvent `type` added; a request's bound loosened, or a response's tightened; a description's prose improved. | Zalando #107; AIP-180 | diff |
| API-1005 | MUST | Every client of atomos's own reads as a tolerant reader: it ignores a response member it does not know, takes an enumeration value it does not know as the documented `other` case of that field -- never as an error and never as a known value -- and follows only the fields it needs. | Zalando #108; Azure (extensible enums: a service may return values a client does not know) | review, fuzz |
| API-1006 | MUST | Every enumeration of a response is open to new values. In the resource schema it is a `string` whose `examples` list every value the release knows and whose description begins with Zalando's marker, `[Extensible enum]`, and says the reading a client gives a value it does not know; no closed `enum` stands in a response, where a client generated from it would refuse a value added later. The request schemas derived from it ([API-306](#values-and-representations)) carry the same values as a closed `enum`, since a request names only what the API knows, and the lint holds the two lists equal. | Zalando #112 (`examples` and the marker); Azure (extensible enums); builder (the closed request form) | lint, diff |
| API-1007 | MUST | The diff runs against the description of the last release, kept in the repository as a golden file under the API's crate and written by the release itself; a document without a last release is compared with nothing and says so. | Q-355 (a diff against the last release); builder | diff |
| API-1010 | MUST | What is to be removed is first deprecated: marked `deprecated: true` in the description at the operation, parameter, schema or member, said in the release notes, and from then on answered with the `Deprecation` field on every response that uses it -- its value the instant of deprecation as a Structured Field Date (`Deprecation: @1796256000`), never `true`. No `Link` of relation `deprecation` is sent: the description says where the part's page is. | RFC 9745 §2.1; Zalando #187, #189 (its `true` refused by the RFC; its advice against the `Link` relations taken) | lint, fuzz |
| API-1011 | MUST | Once the day of removal is fixed, every such response also carries `Sunset` ([RFC 8594], an HTTP-date) with that day, never earlier than the deprecation, and the description names it. | RFC 8594 §3; RFC 9745 §4; Zalando #187, #189 | lint, fuzz |
| API-1012 | MUST | A deprecated part stays for at least 180 days and at least until the next major release of atomos, whichever is later. | builder (Zalando #186 asks for an agreed span and sets no figure) | review |
| API-1013 | MUST | The use of every deprecated part is counted per client and shown in the dashboards, so that removal is decided on what is still used. | Zalando #188; Q-359 (Grafana for every view) | fuzz, review |
| API-1014 | MUST | atomos's own clients use no deprecated part, and the CLI warns, through the warnings' catalogue, when an answer carries `Deprecation` or `Sunset`. | Zalando #191, #190; decision 0042 | review |

## Security

The management API is the control plane's door (Q-392): what it guards is
every record of every person and device. Its security rules are the
hardening maxim (CONTRIBUTING §12) applied to HTTP, with the RFCs' current
practice.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-1100 | MUST | Every native API is served over TLS 1.3 alone, by OpenSSL, with a certificate of atomos CA; there is no plaintext listener, not even a redirect. | Q-202 (TLS 1.3 only); Q-204, Q-363 (OpenSSL); CONTRIBUTING §12; RFC 9846; RFC 9325 | system, review |
| API-1101 | MUST | Every request is authenticated, except `GET /`, `GET /openapi.json` and the API catalogue; there is no anonymous access to a resource. | CONTRIBUTING §12; Zalando #104 | lint, fuzz |
| API-1102 | MUST | A client authenticates with a certificate, never a password (Q-264): an administrator by the session certificate `atomos login` obtains, a third party by a client certificate of atomos CA bound to its registered client and its scopes (M9.17). SCIM's provisioning client is the one exception, by the owner's decision ([API-1304](#dialects)). | Q-264; Q-353; M9.17; RFC 8446 §4.4.2 | system, review |
| API-1103 | MUST NOT | A bearer credential alone is not accepted: where a token is used, it is bound to the client's key by the client's certificate ([RFC 8705]) alone, so that a copied token cannot be used without that key. SCIM's access token is the one exception, by the owner's decision ([API-1304](#dialects)). | RFC 9700 §2.2.1; RFC 8705; Q-264; Q-419 (the exception); D-20261229-1822 (2026-12-29: DPoP struck, so no proof of possession) | system, review |
| API-1102 | MUST | A client authenticates with a certificate, never a password (Q-264): an administrator by the session certificate `atomos login` obtains, a third party by a client certificate of atomos CA bound to its registered client and its scopes (M9.17). | Q-264; Q-353; M9.17; RFC 9846 §4.5.1 | system, review |
| API-1104 | MUST | A change that extends somebody's rights or reaches the vault carries a signature of the administrator's personal key over the request, as an HTTP Message Signature ([RFC 9421]): its covered components `@method`, `@target-uri`, `content-digest` ([RFC 9530]) and, where sent, `idempotency-key`; its parameters `created`, `expires` at most 300 seconds after `created`, a `nonce` of at least 128 random bits, `keyid` and `alg` `ed25519`. The server checks it against the key the configuration lists and accepts it only while its own clock lies between `created` less 60 seconds and `expires`, and only once: it keeps every nonce until its signature's `expires` has passed. A request without such a signature, or with one that is not valid, expired or seen before, is refused with `403` and the problem `signature-required`, `signature-invalid` or `signature-replayed`. | M9.17 (fresh signatures); decisions 0057, 0060 (Ed25519); RFC 9421 §2.3, §3.2.1 (maximum age, expiry, unique nonce), §3.3.6, §7.2.2 (replay); RFC 9530; builder (the form and the figures) | fuzz, review |
| API-1105 | MUST | Authorisation follows the configuration alone: a right exists only by a role the configuration declares (Q-356), every method states in the description the right it requires, and every request is checked against it before anything is read. | Q-356; Zalando #105; AIP-211 | lint, fuzz |
| API-1106 | MUST | Every change, every read of a secret and every refusal for want of a right is written to the ledger, with who, what, when and the request's trace. | Q-354 (audited), Q-393 (vault reads logged), Q-356 | review, fuzz |
| API-1107 | MUST NOT | No secret, credential or token is ever in a path or a query string, and no personal data in a query string, where logs and proxies keep them, SCIM's filter alone excepted ([API-1305](#dialects)); a path holds personal data only as a resource's own name, which no log line records ([API-1201](#observability)). | CONTRIBUTING §12; RFC 9110 §17.9; Q-393; Q-419 (the exception) | lint, review |
| API-1108 | MUST | A member that holds a secret is `writeOnly` in the description, and no representation, problem, event or log line repeats it -- but the answer of the custom method whose purpose is to hand it over ([API-1113](#security)), whose schema is a component of its own. | OpenAPI 3.2 (`writeOnly`, JSON Schema 2020-12 Validation §9.4); CONTRIBUTING §6 | lint, fuzz |
| API-1109 | MUST NOT | No native API answers Cross-Origin Resource Sharing: there is no browser client (Q-358), and a request with `Origin` gets no `Access-Control-*` field. | Q-358; builder | fuzz |
| API-1110 | MUST | Every request body, parameter and header is read by a parser that is a pure `read` function and fuzzed (CONTRIBUTING §5d rule 17, §7); the API's whole surface is fuzzed from its description. | CONTRIBUTING §7; Q-355 | fuzz |
| API-1111 | MUST | Requests from a machine outside the project's networks reach only the restricted tier the description marks: no method that changes rights or reaches secrets answers there. | M9.17 (a restricted tier from a foreign machine) | review, system |
| API-1112 | MUST | A request to an operation that requires a client certificate and comes without a valid one is refused with `403` and the problem `certificate-required`. The TLS handshake asks for a certificate and continues without one, so that the operations open without a credential stay reachable; no HTTP authentication scheme exists for a TLS client certificate, and RFC 9110 requires a `401` to carry a challenge, so `401` is sent only where an operation takes a bound token ([API-1103](#security)), with that token's scheme. | RFC 9846 §4.5.1.3 (the server MAY continue without a certificate); RFC 9110 §15.5.2, §15.5.4; builder | fuzz, system |
| API-1113 | MUST | A secret is in a response only where the method's purpose is to hand it over, and every such response is written to the ledger as a read of it. | CONTRIBUTING §12; Q-393 | lint, fuzz |
| API-1114 | MUST | A native API is served over HTTP/2 ([RFC 9113]), chosen by ALPN `h2`, and over HTTP/1.1 ([RFC 9112]) for a client that speaks nothing newer; HTTP/1.0, HTTP/2 without TLS (`h2c`) and HTTP/3 are not offered. | RFC 9113 §3.2; RFC 9112; Q-202; builder | system, fuzz |
| API-1115 | MUST | Every member that holds personal data is marked `x-atomos-personal-data: true` in the description, and the lint holds what follows from it: such a member is never a query parameter and never a path segment other than its own resource's `name` ([API-1107](#security)), never quoted in a problem ([API-504](#errors)), never in a log line or a metric ([API-1201](#observability)), and never in an event's own `data` other than as its resource's `name` ([API-822](#the-event-stream)). How a person's data is exported, erased and pseudonymised in the ledger is M6.21's, and every kind that holds such a member names in its description the method by which it is exported and erased. | GDPR Art. 4(1), 15, 17, 20; M6.21; builder | lint, fuzz |
| API-1116 | MUST | Message framing is read strictly. An HTTP/1.1 request with both `Content-Length` and `Transfer-Encoding`, with a transfer coding other than `chunked` alone, with a `Content-Length` that is not one valid number, with an obsolete line folding or with a bare CR is refused with `400`, and the connection is closed. An HTTP/2 message with a connection-specific field, or whose `content-length` is not the sum of its DATA frames, is malformed and answered with a stream error of type `PROTOCOL_ERROR`. | RFC 9112 §2.2, §5.2, §6.1, §6.3 (request smuggling); RFC 9113 §8.1.1, §8.2.2 | fuzz |
| API-1117 | MUST NOT | No content coding is used in either direction: a request body with a `Content-Encoding` other than `identity` is refused with `415` and `Accept-Encoding: identity`, so that no request is decompressed and no bound of [API-904](#behaviour-under-load) is evaded; and no response is compressed, so that no secret a response hands over can be recovered from its compressed length. | RFC 9110 §8.4, §15.5.16; builder (decompression bombs; the compression side channel of TLS) | fuzz |
| API-1118 | MUST | Every connection is bounded: the HTTP/2 concurrent streams, the stream resets and the header list a client may send in a span of time, the time a client may take to send a request's fields and body, and the connections per source address; a client over a bound is refused or its connection closed, and each bound is a builder value the description states. | RFC 9113 §6.5.2, §10.5 (denial of service); CONTRIBUTING §12; builder | fuzz, system |

## Observability

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-1200 | MUST | Every request is traced by W3C Trace Context: the server takes `traceparent` and `tracestate` from the request and starts a trace where none came. A response carries no trace field, since neither Level of the specification defines one; the client learns the trace from a problem's `trace` ([API-505](#errors)). No other request identifier is used. | W3C Trace Context Level 1 §3, adopted by the builder; Azure (`traceparent` a request field; its `x-ms-client-request-id` and `x-ms-request-id` not taken); Zalando #233 (`X-Flow-ID`, a MUST overridden, see conflicts) | fuzz |
| API-1201 | MUST | Every request is logged once, at its end, as one structured line: method, route template (never the filled path's names, which may be personal data), status, problem `code`, duration, the subject's identifier, the trace; never a body, a query string or a credential. | Q-366 (telemetry in `atomos-node`); CONTRIBUTING §12d; builder | fuzz, review |
| API-1202 | MUST | Every API exports its request counts, durations, refusals by `code` and limits reached as metrics, by route template and status, to the project's dashboards. | Q-359; Q-388; builder | fuzz, review |

## Dialects

A dialect speaks its RFCs literally (Q-355). Of this standard, only
[Security](#security), [Behaviour under load](#behaviour-under-load) and
[Observability](#observability) bind it; no other rule of this page does.

**SCIM 2.0** (Q-354, roadmap M6.18) is served under `/scim/v2/` on the
management API's origin, the version in the path as RFC 7644 §3.13 gives it.
Its media type (`application/scim+json`), schemas and extension schemas,
attribute names (`userName`, `displayName`), methods (`PUT` and the
`PatchOp` of `PATCH`), status codes and errors (`400` with a `scimType`),
filter syntax, paging and bulk operations are SCIM's ([RFC 7643],
[RFC 7644]), with cursor paging by [RFC 9865] (October 2025). It maps onto
the kinds of the native API and their records, never onto records of its own
(API-002), and every change through it is a change of the same record, in
the same ledger.

SCIM is served fully by its standard, so that every identity provider
provisions through it (Q-419, F39); no one provider is a target in itself.
Two parts of RFC 7644 that [Security](#security) forbids are the owner's
accepted exceptions, each made safe as the decision says
([API-1304](#dialects), [API-1305](#dialects)), and SCIM as a whole stays
off unless the configuration declares it ([API-1301](#dialects)).

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| API-1300 | MUST | A dialect's endpoints follow its RFCs in everything they specify -- path and version, names, media types, methods, status codes and errors, paging, filtering -- and no rule of this page outside [Security](#security), [Behaviour under load](#behaviour-under-load) and [Observability](#observability) applies to them. They are described in the API's OpenAPI document under their own tag, of `kind` `dialect`, and their paths below the dialect's base, SCIM's `/scim/v2/`; the lint holds them to those three sections alone. | Q-355; RFC 7643; RFC 7644; OpenAPI 3.2, the Tag Object's `kind` **[source check]** | lint |
| API-1301 | MUST | A dialect is declared, off by default, scoped and audited: the configuration switches it on, the client that uses it has its own credential with its own scopes, and each change through it is in the ledger as the dialect's. | Q-354 | fuzz, review |
| API-1302 | MUST | [Security](#security), [Behaviour under load](#behaviour-under-load) and [Observability](#observability) bind a dialect wholly. Where its RFC requires what a rule of these sections forbids, the part is not offered until the owner decides the conflict, and the part and the rule are named in [Open points](#open-points); where its RFC offers a choice, these sections choose. An ETag the dialect offers is honoured as its RFC says. | Q-355; CONTRIBUTING §11a, §12; RFC 7644 §3.14 | review, fuzz |
| API-1303 | MUST | Where a dialect's RFCs leave a choice of paging, the cursor form is offered ([RFC 9865] for SCIM), and index paging only where the RFC requires it; this is a choice among the RFC's own forms, made under [Behaviour under load](#behaviour-under-load), since a cursor costs the server the same on every page. | Q-355 (cursor); RFC 9865 | review, fuzz |
| API-1304 | MUST | SCIM accepts an OAuth 2.0 access token by the client-credentials grant, sent as a `Bearer` token ([RFC 6750]), as the owner's exception to [API-1102](#security) and [API-1103](#security); the description declares it as an `oauth2` scheme with the `clientCredentials` flow alone, its `tokenUrl` atomos's token endpoint, and the dialect's operations alone require it ([API-023](#the-description)). The identity provider holds the client secret, and atomos only a verifier of it, in the TPM-sealed vault. An access token lives minutes, is scoped to SCIM alone, is shown once, and can be rotated and revoked; every one issued, used, rotated or revoked is in the ledger. | Q-419; RFC 6749 §4.4; RFC 7644 §2 | fuzz, review |
| API-1305 | MUST | SCIM's `filter` is accepted in the query string of a `GET` ([RFC 7644] §3.4.2.2), as the owner's exception to [API-1107](#security), beside `POST /.search`; a request's log line records its path alone, never the query string ([API-1201](#observability)), and no other part of SCIM puts personal data in a URL. | Q-419; RFC 7644 §3.4.2.2, §3.4.3 | fuzz, review |

## The checks

Q-355 asks for three static checks in CI -- a lint, a diff and fuzzing from
the description -- and every rule above names which of them holds it; the
system tests hold what only a booted machine shows. What they are, and where
they are to be built:

- **The lint** reads every OpenAPI 3.2 document of the workspace -- each
  file named `openapi.json` under `crates/` and `docs/api/` -- and checks
  every rule whose check is `lint`. It reports each finding with the rule's
  ID, the JSON Pointer into the document, what was expected and what was
  found, and what to do -- CONTRIBUTING §6's shape:
  `API-701 at '/components/schemas/person_page': expected ..., found ...; ...`.
  It reads this page's tables too, as it is built with them, and fails
  when a rule marked `lint` has no implementation or an implementation
  names a rule that is not here, so that the standard and its check cannot
  drift apart (roadmap M0.2, the rule registry). It is built (2026-12-25) and lives in two places:
  - **`atomos-openapi`** reads a document: an I-JSON text, a member named
    twice refused, into a typed model of the **profile** -- the objects
    and members of OpenAPI 3.2 and the JSON Schema 2020-12 keywords this
    page's rules use, each with the JSON Pointer it was read at. What the
    standard forbids has no place in the model, and the reader refuses it
    where it stands, by its rule: `webhooks` and `callbacks`
    ([API-829](#the-event-stream)), `put` outside a dialect
    ([API-106](#the-resource-model)), `options`, `trace`, `query` and
    `additionalOperations` ([API-105](#the-resource-model)), a
    `discriminator` ([API-022](#the-description)), a scheme of type
    `apiKey` or `openIdConnect`, an `http` scheme other than `Bearer`
    and an `oauth2` flow other than `clientCredentials`
    ([API-023](#the-description)), `format: duration`
    ([API-020](#the-description)), an extension this page does not name
    ([API-012](#the-description)), a `pattern` that is no ECMA-262
    pattern the workspace's matcher reads, and every other member the
    profile does not read ([API-010](#the-description)). A native API's
    parameter is refused by its name where the name is for what this page
    forbids, as `put` is: `offset`, `skip`, `page`, `page_number` and
    `start` ([API-704](#collections-pagination-filtering-ordering)),
    `fields`, `read_mask`, `select`, `expand`, `embed` and `view`
    ([API-708](#collections-pagination-filtering-ordering)), `version`,
    `api_version` and `api-version`
    ([API-1001](#versioning-and-compatibility)), and `show_deleted`, with
    a path whose custom method is `:undelete`
    ([API-144](#the-resource-model)); a dialect's paths speak their RFC's
    names, and are read with them. The extensions are
    `x-atomos-departure`, an array of objects `{"rule": "API-<n>",
    "reason": "..."}` on a path, an operation or a schema;
    `x-atomos-immutable` and `x-atomos-personal-data`, `true` on a schema;
    and `x-api-id` and `x-audience` in `info`.
  - **`atomos-conformance`**'s rule `Q-355 lint`, in
    `crates/atomos-conformance/src/api/`, holds the document the reader
    returns to every other `lint` rule, one check per rule or per few
    related ones, and holds the registry. It is a rule of the repository
    like any other, so stage 1 runs it with the others: locally
    `cargo xtask test lint` (or `cargo test --locked -p atomos-conformance`
    for its own tests). The breaker table of its tests edits the example
    once per rule and asserts that the rule's ID and pointer are found.

  The example [docs/api/example/openapi.json](example/openapi.json) is a
  small API written to this page -- people, their long-running operations
  and the event stream -- which the lint holds like every other document
  and which keeps every rule; a new API starts from it. A dialect's
  operations carry a tag of `kind` `dialect` and stand below its base
  ([API-1300](#dialects)): the lint holds them to Security, Behaviour under
  load and Observability, and reads their RFC's own forms -- SCIM's `PUT`,
  its names, its `filter` in the query string ([API-1305](#dialects)).
  The rules of a name's words -- whole words, the glossary's word, British
  spelling, a yes/no field named positively, an instant named for its
  event, a quantity without its unit ([API-201](#names) to
  [API-204](#names), [API-208](#names), [API-209](#names)) -- are held by
  review: their positive form is the one dictionary of every name atomos
  writes, the YAML's, the command line's, the code's and an API's ([decision
  0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md),
  item 12.5; the owner's F6), and without it the only mechanical form is a
  list of refused words, a scan decision 0279 admits as no new check
  (section 2, class R). They become `lint` when the dictionary is built
  (2026-12-25).
  A `pattern` is ECMA-262's, as JSON Schema 2020-12 asks: the reader
  reads it, and the lint matches an example against it, by
  `atomos-ecmascript-pattern`, the workspace's one matcher of that
  dialect, which CycloneDX's checker shares -- so that `\d`, `.` and `\s`
  mean in the lint what they mean in a client generated from the
  description. A match that takes more steps than it is granted is a
  finding of the example held to it ([API-016](#the-description)), never a
  pass. A string whose `contentMediaType` is JSON -- `application/json`, or
  a type of the suffix `+json` such as `application/cloudevents+json` -- is
  decoded and held to its `contentSchema`, as an event's `data` is. A
  component a request reaches is judged as the request's, closed at every
  depth and in its enumerations, as [API-306](#values-and-representations)
  derives a request's schemas; the rules of a response's schema read the
  components only responses reach.
- **The diff** compares an API's document with the last release's, classes
  every difference by [API-1003](#versioning-and-compatibility) and
  [API-1004](#versioning-and-compatibility), and fails on a breaking one
  within a major version.
- **The fuzzing** generates requests from the description -- valid ones,
  boundary ones and each kind of invalid one -- sends them to the
  implementation in process, and holds every answer to the description and to
  the rules marked `fuzz`: the status and its problem, the fields, the
  representation's schema, the preconditions, the idempotency, the limits,
  and what the request left in the ledger, the log and the metrics. Its
  corpus is committed and grows; every input that ever failed is a
  regression test in stage 2 (CONTRIBUTING §7, §10). It cannot see the
  transport, and holds no rule that depends on it.
- **The system tests** reach the API on a machine booted in QEMU over the
  network, as claims of `atomos test`, each with its breaker (CONTRIBUTING
  §7): TLS 1.3 alone and no plaintext listener, the client certificates,
  the bound tokens, the HTTP versions, the limits per source address and per
  connection, and a request from a foreign machine. They run in stage 3.

**Debts.** Rules a program could hold and none of the checks above does yet,
each to get its check when the program it needs exists:

- [API-905](#behaviour-under-load) and [API-1014](#versioning-and-compatibility)
  bind atomos's own clients; they are held by the tests of the client
  library the CLI is generated around (M6.19), which do not exist yet.
- [API-1012](#versioning-and-compatibility) needs the day each part was
  deprecated; the diff holds it once the release's golden file records that
  day beside the document ([API-1007](#versioning-and-compatibility)).

The lint's place is written above and in CONTRIBUTING §5. The diff, the
fuzzing and the system tests read a document by the same reader,
`atomos-openapi`; where each of them lives is written in CONTRIBUTING §5
before the first line of it is (roadmap M0.35). Beside the lint, the docs
stage holds the form of this page:
every rule row has an identifier used once, a level of BCP 14 or
`withdrawn`, a source and a check of the five kinds, and every rule the page
names is one of its rows (the rule Q-355 of `atomos-conformance`, which
the docs stage's `docs/rules` job holds the index to).

## Conflicts between the sources, and how the precedence resolves each

Each row is a point on which the sources disagree, or on which atomos departs
from all of them, with the rank that decides it. "Builder" marks a point Q-355
gives to the builder, decided by what is best and most usual.

| # | Point | RFCs | Rulebook | AIP | Azure | Zalando | atomos | Decided by |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| C-01 | Case of JSON members and query parameters | -- | `snake_case` | `lower_snake_case` in proto, `lowerCamelCase` in JSON by the proto3 JSON mapping; query parameters `snake_case` | `camelCase`, members and query parameters | `snake_case`, members (#118) and query parameters (#130) | `snake_case` (API-200) | Rulebook (rank 2), as Q-355 names it |
| C-02 | Case of path segments | RFC 3986 allows any | keys `snake_case`, names lowercase with hyphens | `lowerCamelCase` collection identifiers | `kebab-case` preferred, `camelCase` allowed | `kebab-case` (#129) | collections `snake_case` as the YAML's blocks, names by the name grammar (API-103, API-220) | Rulebook (rank 2) |
| C-03 | Enumeration values | -- | `snake_case` words | `UPPER_SNAKE_CASE`, `<ENUM>_UNSPECIFIED = 0` first (AIP-126) | strings, extensible (`x-ms-enum`, `modelAsString`) | `UPPER_SNAKE_CASE` (#240, SHOULD) | `snake_case`, no `unspecified` (API-206) | Rulebook (rank 2) |
| C-04 | Name of an instant | RFC 3339 gives the value, not the name | the configuration writes `created`, `expires`; the glossary refuses `time` | `create_time`, the imperative and `_time` (AIP-142, AIP-148) | `createdAt`, the suffix `At` (SHOULD) | `_at`, or a name containing date, time or timestamp (#235, SHOULD) | `created`, `updated`, `expires` (API-208) | Rulebook (rank 2) |
| C-05 | Quantities and durations | RFC 3339 App. A has ISO 8601 durations, informative; JSON Schema's `format: duration` means them | `"30s"`, `"8GiB"`, one reader each | integers with the unit in the name (AIP-141); `Duration` as `"3.5s"` | integers with the unit in the name, `backupTimeInMinutes` (DO); ISO 8601 only where a month varies | ISO 8601 durations (#127, SHOULD) | the rulebook's forms, no `format: duration` (API-020, API-302) | Rulebook (rank 2); the RFC's form is informative, and JSON Schema's `format` is kept off a value it does not describe |
| C-06 | `null` | RFC 7396: `null` removes a member in a merge patch | `null` refused | proto3 optional fields | `null` only in merge-patch requests, never in responses | null and absent mean the same (#123, MUST); no null booleans (#122) | refused, except in a merge patch, whose derived schema alone allows it (API-303, API-306) | RFC (rank 1) over the rulebook, for merge patch alone; Azure says the same |
| C-07 | Unknown request members, query parameters and header fields | RFC 9110 §5.1: unrecognized fields SHOULD be ignored; §15.5.21 `422` for content understood and refused | a field not known is refused | ProtoJSON rejects unknown fields by default | unknown body fields `400` (`rest-fail-for-unknown-fields`, DO); an unsupported parameter an error (`collections-error-on-unknown-parameter`, DO); an unrecognized header never refused (`http-allow-unrecognized-headers`, DO NOT fail) | open for extension (#111); tolerant reader on the client (#108) | members refused with `422`, parameters with `400`, unknown header fields ignored (API-018, API-409, API-410) | Rulebook (rank 2) for refusing, which AIP's JSON mapping and Azure share, with CONTRIBUTING §6a (ignoring what a client meant is a guess); RFC 9110 (rank 1) for `422`, the most specific status, over Azure's `400`, and for ignoring unknown header fields |
| C-08 | Unknown response members and enum values | -- | -- | clients ignore unknown fields | extensible enums; a service may return values a client does not know | tolerant reader (#108, MUST) | atomos's clients are tolerant readers (API-1005) | Zalando (rank 5, its domain), Azure the same |
| C-09 | The field `name`, and references | -- | `name` is what the operator calls a thing, by its grammar; a reference is the bare name, no path | `name` holds the resource name, `publishers/123/books/les-miserables`, and a reference field holds the other resource's resource name (AIP-122, AIP-124) | -- | `id`, an opaque string (#174) | `name` is the last segment; a reference is the bare name in a field named for its kind, a child's reference two such fields (API-132) | Rulebook (rank 2), whose domain is names and values |
| C-10 | How a client-chosen name is given at creation | -- | `name` is one field, written once | `POST` with `{resource}_id` as a parameter (AIP-133) | `PUT` or `PATCH` to the name (SHOULD), wholesale create or replace by `PUT` (DO) | `POST`, with a secondary key for idempotency (#231); `PUT` "sometimes" creates (#148) | `POST` with `name` in the body (API-133) | Rulebook (rank 2) over AIP: one spelling, one place; AIP (rank 3) over Azure for the method |
| C-11 | `PUT` | RFC 9110 defines it | one way for one thing | strongly discouraged for update (AIP-134) | create or replace (DO) | update, sometimes create (#148) | not used (API-106) | AIP (rank 3), with the rulebook's principle |
| C-12 | Partial update | RFC 7396, RFC 6902, RFC 5789 | one thing, one spelling | `PATCH` with `update_mask`, optional, an omitted mask meaning the fields populated (AIP-134) | JSON Merge Patch (DO) | JSON Merge Patch first, JSON Patch second, one per endpoint (#148) | JSON Merge Patch alone, no mask (API-136) | RFC 7396 (rank 1) for the body, which says what AIP-134's omitted mask says; the rulebook's one spelling (rank 2) against offering the mask as a second way to say it |
| C-13 | Custom methods | -- | -- | `:verb` after the name, `GET` or `POST` (AIP-136) | `POST .../<id>:<action>` and `.../<collection>:<action>`, never for create, read, update, delete or list | actions avoided (#138), URLs verb-free (#141), both MUST | allowed where no field changes (API-107) | AIP (rank 3, the resource model), Azure the same |
| C-14 | Error format | RFC 9457 | errors name the place, what, and what to do | `google.rpc.Status` with an `ErrorInfo` always (AIP-193) | `{"error": {"code", "message", "target", "details", "innererror"}}` and the `x-ms-error-code` field | Problem JSON (#176) | RFC 9457, members `code`, `errors[]` with `pointer`, `trace`; no `instance` (API-500--505) | RFC (rank 1) |
| C-15 | Machine-readable error identity | RFC 9457: the `type` URI | warnings have identifiers in kebab case (decision 0042) | `ErrorInfo.reason` in `UPPER_SNAKE_CASE`, at most 63 characters, and `domain` | `code`, also in `x-ms-error-code` | `type` | the `type` URI ending in `code`, `code` in the catalogue's grammar (API-502) | RFC (rank 1) for `type`; the catalogue's grammar for `code`; no second carrier in a field |
| C-16 | Optimistic concurrency | RFC 9110 `ETag`, `If-Match`, `412`; RFC 6585 `428` | -- | `etag` member; a stale one is `409 ABORTED` (AIP-154) | conditional requests honoured (DO), ETags returned (SHOULD) | MAY (#182) | `If-Match` required on every change, `428` without it, `412` when stale (API-602) | RFC (rank 1) for `412` over AIP's `409`; required by the builder, since a management API with a ledger must not lose an update (§11a) |
| C-17 | Idempotent retries | draft `Idempotency-Key` (09): missing `400`, reused `422`, in progress `409` | -- | `request_id` member, UUIDs allowed and recommended, not required (AIP-155) | OASIS Repeatable Requests: `Repeatability-Request-ID`, `Repeatability-First-Sent`, `Repeatability-Result`; a window of five minutes at least | `Idempotency-Key` (#230, MAY), a reused key `400` | `Idempotency-Key` required on every `POST`, the draft's statuses, 24 hours (API-610--613) | Q-355 names the field; the IETF draft over a vendor's headers and Zalando's status; required by the builder |
| C-18 | Page envelope | RFC 8288 `Link` possible | one spelling everywhere | the resources' plural and `next_page_token` (AIP-158) | `value` and an absolute `nextLink` | a page object with `items` and links (#248, #161); no `Link` field with JSON (#166) | `items` and `next_page_token` for every collection (API-701) | AIP (rank 3) for the token; the rulebook's "one spelling" (rank 2) for one envelope |
| C-19 | Last page | -- | absent, not null | `next_page_token` empty | `nextLink` left out, never null | `next` absent | absent (API-701) | Rulebook (rank 2) |
| C-20 | Page size | -- | -- | `page_size`: `0` the default, above the maximum coerced, negative refused | `maxpagesize` (MAY), the server may return fewer | `limit` (#137) | `page_size` as AIP-158 (API-702) | AIP (rank 3); coercion is no guess under §6a, since a page may always be shorter |
| C-21 | Total count, offset paging | -- | -- | `total_size` optional | `top`, `skip` (MAY) | cursor preferred, offset avoided (#160) | neither (API-704) | Q-355 (cursor); AIP |
| C-22 | Field selection and embedding | -- | as little as can be written | view enumerations the primary pattern since 2026-10-08; `read_mask` as a request field deprecated since 2021-10-06 (AIP-157) | `select`, `expand` (MAY) | `fields`, `embed` (#157, #158, SHOULD) | none (API-708); narrower rights by child resources (API-709) | Builder: one shape per kind, no combinations to test (§11b) |
| C-23 | Batch results | RFC 4918's `207` is WebDAV's | -- | a synchronous batch atomic; an asynchronous one may return partial success when asked (AIP-233, AIP-234) | -- | `207` for batch or bulk (#152, MUST) | atomic batch, no `207` (API-140) | AIP (rank 3); a ledger entry is all or nothing |
| C-24 | Where a long-running operation is read | RFC 9110: `202` points to or embeds a status monitor (§15.3.3); `Location` is defined for `201` and `3xx` (§10.2.2); `Content-Location` names the resource the content represents (§8.7) | -- | the `Operation` returned as the response (AIP-151) | `202` with `operation-location`, an absolute URL, and `retry-after` for an action or a delete | a job resource created with `201` preferred, `202` the alternative (#253, MAY) | `202`, the operation as the body, `Content-Location` naming it, `Retry-After` (API-800) | RFC (rank 1): `Content-Location` has the meaning RFC 9110 gives; `operation-location` is no registered field; AIP (rank 3) for the operation as a resource |
| C-25 | Operation state | -- | an enumeration where a yes/no hides a third answer | `done`, with `error` or `response` (AIP-151) | `status`: `NotStarted`, `Running`, `Succeeded`, `Failed`, `Canceled` | -- | `state`: `queued`, `running`, `succeeded`, `failed`, `cancelled` (API-803) | AIP (rank 3) for the resource; the rulebook (rank 2) for the names, the enumeration over a boolean, and British spelling |
| C-26 | Versioning | -- | no version of the format | the major version as the first path segment, `/v1` (AIP-185) | `api-version`, a required query parameter, `YYYY-MM-DD` with `-preview` | avoid versioning (#113); never in the URL (#115); a media type where it must be (#114) | no version in path, query or field; compatible evolution, breaking only at a major release after deprecation (API-1001, API-1002) | Zalando (rank 5, its domain: compatibility) |
| C-27 | Deprecation signal | RFC 9745 `Deprecation` as a Structured Field Date, the `deprecation` link relation; RFC 8594 `Sunset` as an HTTP-date, the `sunset` relation; Sunset never before Deprecation | -- | -- | -- | `Deprecation` and `Sunset` (#189, SHOULD), `Deprecation: true` allowed, the link relations discouraged | `Deprecation` required and a date, `Sunset` once the day of removal is fixed, no link relations (API-1010, API-1011) | RFC (rank 1) against `true`; Zalando (rank 5) for leaving out the optional relations |
| C-28 | Rate-limit fields | RFC 6585 `429`, RFC 9110 `Retry-After`; draft `RateLimit`, `RateLimit-Policy` (12) | -- | -- | `retry-after` in its table of fields | `429` with `Retry-After` or `X-RateLimit-Limit`, `-Remaining`, `-Reset` (#153) | `429` and `Retry-After` required, the draft's fields recommended, no `X-` field (API-901, API-902) | RFC (rank 1); RFC 6648 against `X-` |
| C-29 | Request tracing | W3C Trace Context defines request fields alone | one word for one thing | -- | `traceparent` a request field; `x-ms-client-request-id` optional, `x-ms-request-id` required | `X-Flow-ID` (#233, MUST) | `traceparent` alone, no trace field in a response, the trace in a problem's `trace` (API-1200, API-505) | Azure (rank 4) for the W3C specification, adopted by the builder; RFC 6648 and "one word" against a second identifier |
| C-30 | Language of names | -- | English words | -- | "correct English" for collection names | U.S. English (#103, MUST) | the project's British English, foreign names in their owners' spelling (API-203) | Rulebook with CONTRIBUTING §5d rule 15 (rank 2 for names) |
| C-31 | The `403`/`404` order | RFC 9110 permits `404` for a hidden resource | -- | permission first, `403` whether or not it exists; argues against hiding by `404` (AIP-211) | -- | -- | `403` alike for existing and absent, to a caller without the right (API-406) | AIP (rank 3) |
| C-32 | Deleting what does not exist | RFC 9110 permits `200`, `202`, `204`, `404` | -- | `NOT_FOUND` (AIP-135) | `204` even for a resource that does not exist, never `404` (DO) | `404`, or `410` when it was deleted (#148) | `204`; `404` for one that does not exist (API-137) | AIP (rank 3) over Azure: a delete that says it deleted what was never there tells the client something false, and the ledger records only what happened |
| C-33 | Event attribute names | CloudEvents: lowercase letters and digits (`specversion`) | a term of its owner's keeps its owner's spelling | -- | -- | -- | CloudEvents' spelling inside the envelope (API-822) | A normative specification (rank 1), with the rulebook's own exception |
| C-34 | SCIM's media type, names, methods, errors, paging, version | RFC 7643, RFC 7644: `application/scim+json`, `camelCase`, `PUT` and `PatchOp`, `400` with a `scimType`, index paging, `/v2` in the path; RFC 9865: cursor paging | `snake_case` | -- | -- | -- | SCIM literally, bound only by Security, Behaviour under load and Observability; cursor where RFC 9865 gives it (API-1300, API-1302, API-1303) | RFC (rank 1): a dialect follows its RFC literally (Q-355) |
| C-35 | Bearer tokens | RFC 6750 bearer; RFC 9700 recommends sender-constrained tokens | across the network a certificate, never a password (Q-264) | -- | -- | OAuth 2.0 with scopes (#104, #105) | sender-constrained only (API-1103); SCIM's client-credential token the owner's exception (API-1304) | RFC 9700 (rank 1) with Q-264; the owner's Q-419 for SCIM |
| C-36 | An open enumeration in the description | JSON Schema's `enum` is closed | -- | -- | `x-ms-enum` with `modelAsString` | `examples` and the marker `[Extensible enum]` (#112, SHOULD); `x-extensible-enum` historic, by the rule's note "until October 2025", by the changelog since 2025-11-27 | `examples` and the marker in the resource schema, a closed `enum` in the derived request schemas (API-1006) | Zalando (rank 5, its domain: compatibility); a closed `enum` in a response would make a client generated from it refuse a value added later |
| C-37 | A create or an update that takes long | RFC 9110 permits `202` for any method | -- | a method that may take long should return an operation, and Create, Update and Delete may (AIP-151) | no long-running create through `POST`, no long-running `PATCH` (DO NOT) | a job resource (#253) | any method may be long-running, by its description (API-800, API-801) | AIP (rank 3, the resource model); Azure's rule follows from its `PUT` create, which atomos does not use (API-106) |
| C-38 | An output-only member in a request | -- | a field that does nothing where it is written is refused | cleared silently, no error (AIP-203) | -- | ignored or rejected, documenting a rejection suggested (#252) | refused with `422` (API-131) | Rulebook (rank 2) over AIP; the cost, that a representation read cannot be sent back whole, is none under merge patch, which sends what changes |
| C-39 | The document's meta information | -- | -- | -- | -- | `info.contact` with `name`, `url` and `email`, `x-api-id`, `x-audience` (#218, MUST; the audiences of #219) | all of it, the contact the project's and never a person's (API-012, API-013) | Zalando (rank 5): the only source that speaks, so rule 1 of the precedence gives it the point |
| C-40 | The names of the identifier and entity tag members | -- | whole words, an abbreviation only where it is the thing's own name | `uid`, `etag` (AIP-148, AIP-154) | `etag` | -- | `uuid`, `entity_tag` (API-130, API-201) | Rulebook (rank 2): `uuid` is RFC 9562's name for the value, as `url` is; `uid` and `etag` are abbreviations of no thing's own name |
| C-41 | The case of a custom method's verb | -- | `snake_case` words | `camelCase` where words are separated, `:translateText` (AIP-136, MUST) | `:<action>` | -- | `snake_case`, `:batch_create` (API-107, API-200) | Rulebook (rank 2), whose domain is names |
| C-42 | Soft delete | -- | -- | soft delete optional: `delete_time`, `purge_time`, `:undelete`, `show_deleted` (AIP-164) | -- | -- | none; a reversible setting aside is a `state` (API-144) | Builder, where AIP offers an optional pattern: a deleted record that answers `GET` keeps personal data past its erasure (M6.21), and its name taken; the ledger already keeps what happened |

## Sources

### The precedence's sources

- **Microsoft Azure REST API Guidelines**, the Azure guidelines of
  `microsoft/api-guidelines`, branch `vNext`: `azure/Guidelines.md` and
  `azure/ConsiderationsForServiceDesign.md`,
  <https://github.com/microsoft/api-guidelines/blob/vNext/azure/Guidelines.md>.
  The guidelines have no rule numbers; they are cited by their section.
- **Google API Improvement Proposals**, <https://google.aip.dev/>, cited as
  `AIP-<n>`, each at `https://google.aip.dev/<n>`.
- **Zalando RESTful API and Event Guidelines**,
  <https://opensource.zalando.com/restful-api-guidelines/>, cited as
  `Zalando #<n>` by the rule's number there.
- **The configuration's rulebook**, [docs/schema/rules.md](../schema/rules.md),
  cited as `Rulebook` and the section's title.

### Specifications

Each specification below binds through the rules that cite it, in the rank
[Precedence](#precedence) gives it. Not all are on the standards track: RFC
8594 is Informational, the two drafts are working-group drafts, and the
Unicode, OWASP and CloudEvents Primer documents are cited for what they
define or describe.

[RFC 9112]: https://www.rfc-editor.org/rfc/rfc9112
[RFC 9113]: https://www.rfc-editor.org/rfc/rfc9113
[RFC 7240]: https://www.rfc-editor.org/rfc/rfc7240
[RFC 9839]: https://www.rfc-editor.org/rfc/rfc9839
[RFC 8264]: https://www.rfc-editor.org/rfc/rfc8264
[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
[RFC 8174]: https://www.rfc-editor.org/rfc/rfc8174
[RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259
[RFC 7493]: https://www.rfc-editor.org/rfc/rfc7493
[RFC 6901]: https://www.rfc-editor.org/rfc/rfc6901
[RFC 7396]: https://www.rfc-editor.org/rfc/rfc7396
[RFC 9457]: https://www.rfc-editor.org/rfc/rfc9457
[RFC 9562]: https://www.rfc-editor.org/rfc/rfc9562
[RFC 9745]: https://www.rfc-editor.org/rfc/rfc9745
[RFC 8594]: https://www.rfc-editor.org/rfc/rfc8594
[RFC 8631]: https://www.rfc-editor.org/rfc/rfc8631
[RFC 9727]: https://www.rfc-editor.org/rfc/rfc9727
[RFC 8615]: https://www.rfc-editor.org/rfc/rfc8615
[RFC 6750]: https://www.rfc-editor.org/rfc/rfc6750
[RFC 8705]: https://www.rfc-editor.org/rfc/rfc8705
[RFC 9421]: https://www.rfc-editor.org/rfc/rfc9421
[RFC 9530]: https://www.rfc-editor.org/rfc/rfc9530
[RFC 7643]: https://www.rfc-editor.org/rfc/rfc7643
[RFC 7644]: https://www.rfc-editor.org/rfc/rfc7644
[RFC 9865]: https://www.rfc-editor.org/rfc/rfc9865
[RFC 9651]: https://www.rfc-editor.org/rfc/rfc9651

| Specification | What this standard takes from it |
| --- | --- |
| [RFC 2119], [RFC 8174] (BCP 14) | The requirement levels |
| RFC 9110, HTTP Semantics, <https://www.rfc-editor.org/rfc/rfc9110> | Methods, status codes, `ETag`, `If-Match`, `Retry-After`, `Location`, `Content-Location`, unrecognized fields, content codings, `Content-Language` |
| [RFC 9112], HTTP/1.1; [RFC 9113], HTTP/2 | Message framing, request smuggling, the HTTP versions, limits per connection |
| [RFC 7240], Prefer | `Prefer`, ignored |
| RFC 9111, HTTP Caching | `Cache-Control: no-store` |
| RFC 5789, PATCH; [RFC 7396], JSON Merge Patch | Updates |
| RFC 6585, Additional HTTP Status Codes | `428`, `429`, `431` |
| [RFC 8259], JSON; [RFC 7493], I-JSON | Every body |
| RFC 3339, Date and Time on the Internet | Days and instants |
| RFC 3986, URI | Paths and their comparison |
| [RFC 6901], JSON Pointer | The members a problem names |
| [RFC 9457], Problem Details for HTTP APIs (obsoletes RFC 7807) | Every error |
| [RFC 9562], UUIDs | Names the server assigns; idempotency keys |
| [RFC 9745], the `Deprecation` HTTP response field (March 2025) | Deprecation |
| [RFC 8594], the `Sunset` HTTP field (Informational) | Removal |
| RFC 8288, Web Linking | `Link` with `service-desc` |
| [RFC 8631], link relations for web services; [RFC 9727], `api-catalog` (June 2025); [RFC 8615], well-known URIs | Discovery |
| RFC 6648, deprecating the `X-` prefix | Field names |
| [RFC 9651], Structured Field Values (September 2024, obsoletes RFC 8941) | The syntax of `Deprecation`, `Idempotency-Key`, `RateLimit` |
| RFC 9846, TLS 1.3; RFC 9325, BCP 195 | Transport; continuing a handshake without a client certificate |
| [RFC 9839], Unicode character repertoire subsets (August 2025); Unicode Standard Annex #15, Normalization Forms; [RFC 8264], PRECIS framework | Free text |
| Regulation (EU) 2016/679 (GDPR), Articles 4, 15, 17, 20 | Personal data |
| OWASP API Security Top 10 2023, <https://owasp.org/API-Security/editions/2023/en/0x11-t10/> | Rights per property (API3), request forgery (API7) |
| [RFC 8705], mutual-TLS client authentication and certificate-bound tokens; RFC 9700, OAuth 2.0 Security BCP (January 2025) | Credentials |
| [RFC 9421], HTTP Message Signatures; [RFC 9530], Digest Fields | Fresh signatures over a request |
| [RFC 7643], [RFC 7644], SCIM 2.0; [RFC 9865], SCIM cursor paging (October 2025) | The SCIM dialect |
| RFC 6749, OAuth 2.0, its client-credentials grant; [RFC 6750], bearer tokens | SCIM's access token, the owner's exception |
| draft-ietf-httpapi-idempotency-key-header-09 (21 November 2026), a working-group draft, <https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/> | `Idempotency-Key` |
| draft-ietf-httpapi-ratelimit-headers-12 (20 November 2026), a working-group draft, <https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/> | `RateLimit`, `RateLimit-Policy` |
| OpenAPI Specification 3.2, <https://spec.openapis.org/oas/v3.2.0>, and its patches -- 3.2.1 of 10 September 2026 the latest -- **[source check]**, with JSON Schema 2020-12 | The description (Q-354, Q-418) |
| JSON Schema 2020-12 Validation, <https://json-schema.org/draft/2020-12/json-schema-validation> | `format`, among it `duration` |
| W3C Trace Context, <https://www.w3.org/TR/trace-context/> | `traceparent`, `tracestate` |
| WHATWG HTML, Server-sent events, <https://html.spec.whatwg.org/multipage/server-sent-events.html> | The event stream |
| CloudEvents 1.0.2, <https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md>, and its Primer | The events' envelope (M9.18), the versioning of events |
| Semantic Versioning 2.0.0, <https://semver.org/> | `info.version` |

### Open points

- **Decided.** Four points that stood here are the owner's decisions of
  2026-12-13, written into the rules on 2026-12-25: the namespace of
  atomos's identifiers, `atomos.ts13.de` and `de.ts13.atomos` (Q-417;
  [API-507](#errors), [API-822](#the-event-stream)); OpenAPI 3.2, whose
  `itemSchema` describes the event stream (Q-418; [API-010](#the-description),
  [API-826](#the-event-stream)); and SCIM's access token and its filter in
  the query string, which an identity provider such as Microsoft Entra ID
  needs (Q-419; [API-1304](#dialects), [API-1305](#dialects)).
- **The guidelines move.** Zalando's #112 changed its form in November 2025
  (its changelog dates the change 2025-11-27; the rule's own note says
  October) and AIP-157 its pattern in October 2026; each source is read again when an
  API's first version is released, and a change that touches a rule here is
  a change of this page.
