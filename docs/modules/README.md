# Modules

A module is a prefabricated building block. Someone describing a system picks
modules; they do not program (principle 2).

Every module has a page here. The page is not generated from the code — it is
written for a human who wants to use the module and needs to know what it will
do to their system. CI fails when a module has no page, and when a schema field
appears in the code but nowhere in the page (CONTRIBUTING.md §8).

## What a page contains

| Section | Content |
| --- | --- |
| Summary | What the module does, in two or three sentences |
| Parameters | Every field: type, default, whether required, what it means |
| Prerequisites | Which other modules must run first, and why |
| Declared ports | What it registers with the firewall, and from which network it can be opened |
| Hardening | Which directives it applies and which it deliberately does not |
| Tests | Every assertion it brings, with its level and what that level proves |
| Pitfalls | The things that cost someone an afternoon |
| Example | Minimal, then realistic |
| See also | The neighbouring modules |

## Index

No modules yet. The standard library arrives in phase 7; the catalogue it starts
from is in the [master prompt](../planning/master-prompt.md), section 14.
