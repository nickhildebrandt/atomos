# Specification: the API Standard's checks

The requirements of the checks that hold every API atomos builds to [the
atomos API Standard](../api/standard.md) -- the owner's Q-354, Q-355 and
Q-418, roadmap M0.35 -- each once, with a stable identifier that is never
reused (decision 0259). A test names the requirement it verifies in the
first line of its doc comment, as `Verifies: REQ-API-<n>`. The rules of an
API themselves are the standard's (`API-<n>`); these requirements are of
the programs that read a description and hold it to them: the reader of an
OpenAPI 3.2 document, `atomos-openapi`, and the lint, `atomos-conformance`'s
rule `Q-355 lint`. No API is served yet (M9.17): a false pass lets a
description through that the API's own fuzzing and system tests would
refuse later, so their integrity level is major.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-API-2 | An API's description shall be read as one I-JSON text -- an object that names a member twice refused where the second stands -- into a typed model of OpenAPI 3.2's objects, each with the JSON Pointer it was read at, and every member and value the model has no place for shall be refused at its pointer, all of them at once, naming the rule of the standard it breaks. | Q-355; Q-418 | in force | functional.correctness | major | test: partition, boundary, property; analysis: fuzz target `read_openapi_document` |
| REQ-API-3 | What the standard forbids and a model can exclude -- webhooks and callbacks, `PUT`, a method outside the standard ones, a `discriminator`, an API key, an `http` scheme other than a bound token's or an OAuth 2.0 flow other than the client-credentials grant, `format: duration`, an extension the standard does not name, and a native API's parameter named for offset paging, a selection, a version or a soft delete's records, with a soft delete's `:undelete` -- shall have no place in the model, and shall be refused by the rule that forbids it. | Q-355; Q-418 | in force | security.integrity | major | test: partition, metamorphic |
| REQ-API-4 | Every rule of the standard whose check names `lint` shall be held by a check of the lint, and every rule a check of the lint holds shall be such a rule; either departure shall be a finding of the standard's page. | Q-355; M0.35 | in force | maintainability.analysability | major | test: partition, fault-injection |
| REQ-API-5 | Every OpenAPI document of the workspace shall be held to every rule the lint holds, each finding naming the rule, the JSON Pointer into the document, what was expected and what was found, and what to do; the standard's own example shall keep every rule. | Q-355; M0.35 | in force | functional.correctness | major | test: metamorphic, partition |
| REQ-API-6 | Every problem type an API's description writes shall be a URI below `https://atomos.ts13.de/problems/`, and every CloudEvent type it writes shall begin `de.ts13.atomos.`, both held to the domain `atomos-namespace` spells once. | Q-417; M0.49 | in force | compatibility.interoperability | major | test: partition, metamorphic |
| REQ-API-7 | An API's `info.contact` shall be the project's website, `https://` and the namespace's domain, and the project's one address, as `atomos-namespace` spells them. | Q-420; M0.49 | in force | compatibility.interoperability | major | test: partition, metamorphic |
| REQ-API-8 | A schema's `pattern` shall be read and matched as ECMA-262's `Pattern` in Unicode mode, as JSON Schema 2020-12 asks, by the workspace's one matcher of that dialect, which CycloneDX's checker shares: a construct it does not hold refused by name where the pattern stands, and a match that takes more steps than it is granted no pass. | Q-418; [0119](../decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md) | in force | functional.correctness | major | test: partition, boundary, property, syntax |
