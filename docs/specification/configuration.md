# Specification: the configuration language

This area holds the configuration language: the project file, the machine files and the settings file, how they are read and checked, and what `atomos validate` derives and refuses. Its code is `atomos-config` (the schema, the coherence checks, the choices, the catalogue of findings and the risk analysis, the expectations and the configuration editor `atomos_config::edit`), the YAML reader `atomos-yaml`, the template engines `atomos-jinja` and `atomos-template`, the resolution phase of variables in `atomos-engine`, and `atomos-settings`. Levels run from minor (the naming of words, generated reference pages, messages for developers) through major (the refusals, derivations and findings an operator relies on, which fail visibly and recoverably) to critical. The critical rows are those whose failure would silently corrupt or lose data or weaken a machine: the configuration editor's writes and crash recovery over a person's own files, a variable's value read as structure instead of one value, a template error that shows a secret value, the floor of hardening that no field may loosen, pools encrypted by default, mounts by identity, and the refusal of a published transition that loses data.

Each requirement is written once, with an identifier never given twice
(decision 0259 section 1; CONTRIBUTING §7a rule 1), its source and that
source's newest amendment, its status, its quality key, its integrity level
and the techniques that verify it. A test names the requirement it verifies
in the first line of its doc comment, `Verifies: REQ-CONFIG-<n>`. The page is
read by the repository's rules §7a.1 and §7a.2 (`atomos-conformance`); the
levels of the modules that implement it are the README's.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-CONFIG-708 | When `atomos validate` refuses a configuration, it shall say each independent refusal of the files' reading and of each machine's assembly -- its catalogue label, its field's path, its file, line and column, the line with every value masked and the refused span marked, every place of a contradiction, what was expected and found, and a mend that weakens no guard -- and their count at the end, and shall show no byte of a value of a field that refers to a secret -- under such a field, of no key either, nor of what follows the secret on each of its lines --, of the text after `vault:`, of a key the block does not know, of a block scalar's continuation or of a member it cannot give a field. | D-20261225-0413-6; [0018](../decisions/0018-what-a-template-error-says.md), amended 2026-12-25; CONTRIBUTING §6 "Error messages are a product feature" | in force | security.confidentiality | critical | test: partition, property |
