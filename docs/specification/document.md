# Specification: the release document

The requirements of the release document's model, `atomos.doc/1`, and of
the project's metadata it begins with (decision
[0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md),
roadmap M14.1): the model's canonical JSON and its schema, the design
digest the approvers' plan will name (M9.16, not built yet), the parts collected from the project's
sources and what they never hold, each with a stable identifier that is
never reused (decision 0259: the test strategy's specification, a page per
area). A test names the requirement it verifies in the first line of its
doc comment, as `Verifies: REQ-DOCUMENT-<n>`. The model is read back by
anyone who holds a release's archive and will be what the approvers sign, so its
reader and every requirement on what it says are major; nothing it holds is
secret, and a fault is a refused or a wrong document, seen before it is
signed, so none is critical.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-DOCUMENT-1 | The model shall be written as canonical JSON by RFC 8785, holding integers from -(2^53 - 1) to 2^53 - 1 and strings alone, and the model's reader shall take only bytes that are such canonical JSON, each object's members named once. | [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md) | in force | functional.correctness | major | test: partition, boundary, syntax, property, differential |
| REQ-DOCUMENT-2 | No field of the model shall be empty: a text shall hold a character that is not white space as ECMA-262 reads it, a list an item at least, a list that may be empty shall be its items or none with its reason, and a part shall be present with its content or not applicable with its reason. | Q-461 | in force | functional.correctness | major | test: partition, boundary, property |
| REQ-DOCUMENT-3 | The model's schema shall be JSON Schema 2020-12 generated from the model's types, its identifier `urn:atomos:schema:doc:1`, published in the manual's reference, and every model shall be an instance of it as a checker that shares no code with the model judges it. | [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md) | in force | functional.correctness | major | test: partition, property, differential |
| REQ-DOCUMENT-4 | The design digest shall be the SHA-512 of the canonical JSON of the model's design part, so that it changes when the design does. | Q-358 | in force | security.integrity | major | test: property, metamorphic |
| REQ-DOCUMENT-5 | The model shall hold no person's name of its own making: no administrator, no account's name -- a claim that names an account shall name it as `account-<n>`, its place among the machine's accounts --, no finding's text and no acknowledgement's reason; what the project writes for the model as it is -- an emergency contact's telephone number and mail address, the names of machines and WireGuard peers -- it shall hold as written. | Q-489 | in force | security.confidentiality | major | test: partition, property |
| REQ-DOCUMENT-6 | A project shall state its organisation, its title and the language of its document as a BCP 47 tag; `atomos init` shall write those it is told and the language as recommended, and `atomos validate` shall refuse a project that states one of them not, at its line, naming Q-504. | Q-504 | in force | functional.completeness | major | test: partition, boundary |
| REQ-DOCUMENT-7 | An emergency contact shall be written by its duty with a telephone number or a mail address that reaches it; where its duty, or its mail address's mailbox, reads like a person's name, `atomos validate` shall raise the held finding `contact-named-like-a-person` at that value's line. | Q-504; Q-489 | in force | security.confidentiality | major | test: partition |
| REQ-DOCUMENT-8 | Where a part's source is not built or not given, the model shall leave the part out, with nothing in it naming the absence; where its source is read and holds nothing for it, the model shall hold the part as not applicable, with its reason. | [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md); Q-461 | in force | functional.completeness | major | test: partition |
| REQ-DOCUMENT-9 | `atomos doc show` shall answer the project's model, the same bytes for the same project and bills, each bill of a machine of the project and at most one bill of each. | [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md) | in force | functional.correctness | major | test: partition, metamorphic |
| REQ-DOCUMENT-10 | The design's parts shall each be once, in the table of contents' order, by the model's type and by its reader. | [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md) | in force | functional.correctness | major | test: partition |
| REQ-DOCUMENT-22 | Each field of the model shall hold only the values its kind admits -- a count 0 or more, a claim's level 1 to 4, a language a tag of BCP 47 in the forms `language[-Script][-REGION]`, a SHA-512 digest 128 hexadecimal digits in small letters -- by the field's type, by the model's reader and by the schema, and the project's `language` shall be held to the same predicate. | Q-461; [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md) | in force | functional.correctness | major | test: boundary, partition, property |
| REQ-DOCUMENT-23 | Where a finding is acknowledged, the model shall say who signed the acknowledgement, each as `Admin #n`, or why nobody did; its last day, or why it has none; and that its reason stands in an export's names annex (M14.33), never its reason itself. | Q-489; [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md) | in force | security.confidentiality | major | test: partition |
| REQ-DOCUMENT-24 | When the model holds an observed part, the design digest shall not change with it. | Q-358 | in force; not met until M14.3 | security.integrity | major | test: metamorphic |
