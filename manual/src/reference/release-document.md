---
type: reference
area: projects
---

# The release document's model

Every release of a project carries its document, and the document's one source is its model: `atomos.doc/1`, the file `model.json`, which `atomos doc show` writes. Every form of the document is rendered from it alone. This page is generated from the model's types: change the types, not the page.

## What the model is

- **Canonical JSON** by RFC 8785: no white space, the members of each object sorted, every string escaped one way. The same model is the same bytes on every machine.
- **Integers and strings only.** A percentage is written in basis points, a size in bytes and a time as RFC 3339 text in UTC, so the canonical form needs no number with a fraction. Every integer lies within 2^53 - 1 either way, the range every JSON reader holds exactly.
- **No empty field.** A text holds a character that is not white space, a list one item at least. A list that may be empty is either `of` its items or `none` with the reason. A part of the document is `present` with its content, or `not_applicable` with the reason it does not apply.
- **Only what is built.** A part whose source atomos does not build yet is not in the model, and nothing in the model names it.
- **Only the values a field's kind admits.** A count is 0 or more, a claim's level 1 to 4, a zone's security level 0 to 4, a language a tag of BCP 47 and a digest 128 hexadecimal digits in small letters.
- **Pseudonymous.** The model names no administrator, account or acknowledgement's reason. An administrator is `Admin #n`, and a claim that names an account names it as `account-<n>`, its place among the machine's accounts. An acknowledgement says who signed it and until when; its reason stands in an export's names annex. What the model takes as written is what the project writes for it: an emergency contact's telephone number and mail address, which `atomos validate` warns of where a mailbox reads like a person's name; the names of machines, WireGuard peers, networks and links, which an operator chooses; and what a flow of the protection matrix goes toward, its addresses and ports. A name of these that an account has too stays as written: only a claim of a kind that names an account gives it by its place.
- **The protection matrix.** Each machine's flows, per network and flow class, and what each layer is for each, as `atomos protection show` says them of the machine bound as its image is: present by a claim, absent by design, another machine's, known at run time, not built yet or a gap. A layer not built yet is said to be so, with the roadmap row that builds it, and never as present. A cell present by a claim names the claim as the test evidence lists it, so that a reader goes from the cell to the claim and how it is broken. A machine no flow passes says so.
- **The design digest.** The SHA-512 of the canonical JSON of the member `design`. It is how the plan the approvers sign names the design, once that plan is built (M9.16).

## The schema

JSON Schema 2020-12, its identifier `urn:atomos:schema:doc:1`. Here it is indented; its canonical form is what `atomos_doc_model::schema` returns.

```text
{
  "$defs": {
    "acknowledgement": {
      "additionalProperties": false,
      "properties": {
        "reason": {
          "pattern": "\\S",
          "type": "string"
        },
        "signers": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "pattern": "\\S",
                    "type": "string"
                  },
                  "minItems": 1,
                  "type": "array"
                }
              },
              "required": [
                "of"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "none": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "none"
              ],
              "type": "object"
            }
          ]
        },
        "until": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "present": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "present"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "not_applicable": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "not_applicable"
              ],
              "type": "object"
            }
          ]
        }
      },
      "required": [
        "signers",
        "until",
        "reason"
      ],
      "type": "object"
    },
    "answer": {
      "oneOf": [
        {
          "additionalProperties": false,
          "properties": {
            "acknowledged": {
              "$ref": "#/$defs/acknowledgement"
            }
          },
          "required": [
            "acknowledged"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "unacknowledged": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "unacknowledged"
          ],
          "type": "object"
        }
      ]
    },
    "bill": {
      "additionalProperties": false,
      "properties": {
        "components": {
          "maximum": 9007199254740991,
          "minimum": 0,
          "type": "integer"
        },
        "format": {
          "pattern": "\\S",
          "type": "string"
        },
        "machine": {
          "pattern": "\\S",
          "type": "string"
        },
        "sha512": {
          "pattern": "^[0-9a-f]{128}$",
          "type": "string"
        }
      },
      "required": [
        "machine",
        "format",
        "components",
        "sha512"
      ],
      "type": "object"
    },
    "breaker": {
      "oneOf": [
        {
          "additionalProperties": false,
          "properties": {
            "of_its_kind": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "of_its_kind"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "commands": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "commands"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "unbreakable": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "unbreakable"
          ],
          "type": "object"
        }
      ]
    },
    "capability": {
      "additionalProperties": false,
      "properties": {
        "data_confidentiality": {
          "maximum": 4,
          "minimum": 0,
          "type": "integer"
        },
        "identification_and_authentication_control": {
          "maximum": 4,
          "minimum": 0,
          "type": "integer"
        },
        "resource_availability": {
          "maximum": 4,
          "minimum": 0,
          "type": "integer"
        },
        "restricted_data_flow": {
          "maximum": 4,
          "minimum": 0,
          "type": "integer"
        },
        "system_integrity": {
          "maximum": 4,
          "minimum": 0,
          "type": "integer"
        },
        "timely_response_to_events": {
          "maximum": 4,
          "minimum": 0,
          "type": "integer"
        },
        "use_control": {
          "maximum": 4,
          "minimum": 0,
          "type": "integer"
        }
      },
      "required": [
        "identification_and_authentication_control",
        "use_control",
        "system_integrity",
        "data_confidentiality",
        "restricted_data_flow",
        "timely_response_to_events",
        "resource_availability"
      ],
      "type": "object"
    },
    "carried": {
      "additionalProperties": false,
      "properties": {
        "by": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "$ref": "#/$defs/carrier"
                  },
                  "minItems": 1,
                  "type": "array"
                }
              },
              "required": [
                "of"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "none": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "none"
              ],
              "type": "object"
            }
          ]
        },
        "how": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "how",
        "by"
      ],
      "type": "object"
    },
    "carrier": {
      "oneOf": [
        {
          "additionalProperties": false,
          "properties": {
            "decision": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "decision"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "rule": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "rule"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "code": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "code"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "test": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "test"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "claim": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "claim"
          ],
          "type": "object"
        }
      ]
    },
    "cell_kind": {
      "oneOf": [
        {
          "additionalProperties": false,
          "properties": {
            "present": {
              "$ref": "#/$defs/presence"
            }
          },
          "required": [
            "present"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "absent_by_design": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "absent_by_design"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "other_machine": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "other_machine"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "at_run_time": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "at_run_time"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "not_built": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "not_built"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "gap": {
              "$ref": "#/$defs/gap"
            }
          },
          "required": [
            "gap"
          ],
          "type": "object"
        }
      ]
    },
    "claim": {
      "additionalProperties": false,
      "properties": {
        "breaker": {
          "$ref": "#/$defs/breaker"
        },
        "id": {
          "pattern": "\\S",
          "type": "string"
        },
        "level": {
          "maximum": 4,
          "minimum": 1,
          "type": "integer"
        }
      },
      "required": [
        "id",
        "level",
        "breaker"
      ],
      "type": "object"
    },
    "compliance_mappings": {
      "additionalProperties": false,
      "properties": {
        "frameworks": {
          "items": {
            "$ref": "#/$defs/framework_mapping"
          },
          "minItems": 1,
          "type": "array"
        },
        "privacy": {
          "items": {
            "$ref": "#/$defs/privacy_measure"
          },
          "minItems": 1,
          "type": "array"
        },
        "zones": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "$ref": "#/$defs/zone"
                  },
                  "minItems": 1,
                  "type": "array"
                }
              },
              "required": [
                "of"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "none": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "none"
              ],
              "type": "object"
            }
          ]
        }
      },
      "required": [
        "frameworks",
        "zones",
        "privacy"
      ],
      "type": "object"
    },
    "contact": {
      "additionalProperties": false,
      "properties": {
        "duty": {
          "pattern": "\\S",
          "type": "string"
        },
        "reach": {
          "items": {
            "$ref": "#/$defs/reach"
          },
          "minItems": 1,
          "type": "array"
        }
      },
      "required": [
        "duty",
        "reach"
      ],
      "type": "object"
    },
    "control": {
      "additionalProperties": false,
      "properties": {
        "language": {
          "pattern": "^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$",
          "type": "string"
        },
        "organisation": {
          "pattern": "\\S",
          "type": "string"
        },
        "project": {
          "pattern": "\\S",
          "type": "string"
        },
        "title": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "organisation",
        "title",
        "project",
        "language"
      ],
      "type": "object"
    },
    "design": {
      "additionalProperties": false,
      "properties": {
        "control": {
          "$ref": "#/$defs/control"
        },
        "parts": {
          "items": {
            "$ref": "#/$defs/part"
          },
          "minItems": 1,
          "type": "array"
        }
      },
      "required": [
        "control",
        "parts"
      ],
      "type": "object"
    },
    "document": {
      "additionalProperties": false,
      "properties": {
        "design": {
          "$ref": "#/$defs/design"
        },
        "schema": {
          "const": "urn:atomos:schema:doc:1"
        }
      },
      "required": [
        "schema",
        "design"
      ],
      "type": "object"
    },
    "emergency_contacts": {
      "additionalProperties": false,
      "properties": {
        "contacts": {
          "items": {
            "$ref": "#/$defs/contact"
          },
          "minItems": 1,
          "type": "array"
        }
      },
      "required": [
        "contacts"
      ],
      "type": "object"
    },
    "factor": {
      "additionalProperties": false,
      "properties": {
        "about": {
          "pattern": "\\S",
          "type": "string"
        },
        "weight": {
          "maximum": 9007199254740991,
          "minimum": 0,
          "type": "integer"
        },
        "why": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "about",
        "weight",
        "why"
      ],
      "type": "object"
    },
    "finding": {
      "additionalProperties": false,
      "properties": {
        "answer": {
          "$ref": "#/$defs/answer"
        },
        "id": {
          "pattern": "\\S",
          "type": "string"
        },
        "severity": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "present": {
                  "enum": [
                    "low",
                    "medium",
                    "high",
                    "critical"
                  ],
                  "type": "string"
                }
              },
              "required": [
                "present"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "not_applicable": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "not_applicable"
              ],
              "type": "object"
            }
          ]
        },
        "title": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "id",
        "title",
        "severity",
        "answer"
      ],
      "type": "object"
    },
    "flow": {
      "additionalProperties": false,
      "properties": {
        "cells": {
          "items": {
            "$ref": "#/$defs/protection_cell"
          },
          "minItems": 1,
          "type": "array"
        },
        "class": {
          "enum": [
            "client_to_client",
            "client_to_server",
            "server_to_server",
            "routed",
            "unrouted",
            "outbound",
            "inbound",
            "unsolicited",
            "provider_opening",
            "provider_closed",
            "control_plane",
            "discovery",
            "tunnel",
            "site_link"
          ],
          "type": "string"
        },
        "network": {
          "pattern": "\\S",
          "type": "string"
        },
        "toward": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "class",
        "network",
        "toward",
        "cells"
      ],
      "type": "object"
    },
    "framework_mapping": {
      "additionalProperties": false,
      "properties": {
        "framework": {
          "pattern": "\\S",
          "type": "string"
        },
        "reading": {
          "enum": [
            "text",
            "title_only"
          ],
          "type": "string"
        },
        "rows": {
          "items": {
            "$ref": "#/$defs/mapping_row"
          },
          "minItems": 1,
          "type": "array"
        }
      },
      "required": [
        "framework",
        "reading",
        "rows"
      ],
      "type": "object"
    },
    "gap": {
      "additionalProperties": false,
      "properties": {
        "finding": {
          "pattern": "\\S",
          "type": "string"
        },
        "subject": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "present": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "present"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "not_applicable": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "not_applicable"
              ],
              "type": "object"
            }
          ]
        }
      },
      "required": [
        "finding",
        "subject"
      ],
      "type": "object"
    },
    "machine": {
      "additionalProperties": false,
      "properties": {
        "instances": {
          "enum": [
            "one",
            "many",
            "pair"
          ],
          "type": "string"
        },
        "name": {
          "pattern": "\\S",
          "type": "string"
        },
        "site": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "name",
        "site",
        "instances"
      ],
      "type": "object"
    },
    "machine_claims": {
      "additionalProperties": false,
      "properties": {
        "claims": {
          "items": {
            "$ref": "#/$defs/claim"
          },
          "minItems": 1,
          "type": "array"
        },
        "machine": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "machine",
        "claims"
      ],
      "type": "object"
    },
    "machine_protection": {
      "additionalProperties": false,
      "properties": {
        "flows": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "$ref": "#/$defs/flow"
                  },
                  "minItems": 1,
                  "type": "array"
                }
              },
              "required": [
                "of"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "none": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "none"
              ],
              "type": "object"
            }
          ]
        },
        "machine": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "machine",
        "flows"
      ],
      "type": "object"
    },
    "machine_risk": {
      "additionalProperties": false,
      "properties": {
        "factors": {
          "items": {
            "$ref": "#/$defs/factor"
          },
          "minItems": 1,
          "type": "array"
        },
        "findings": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "$ref": "#/$defs/finding"
                  },
                  "minItems": 1,
                  "type": "array"
                }
              },
              "required": [
                "of"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "none": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "none"
              ],
              "type": "object"
            }
          ]
        },
        "level": {
          "enum": [
            "low",
            "medium",
            "high",
            "critical"
          ],
          "type": "string"
        },
        "machine": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "machine",
        "level",
        "factors",
        "findings"
      ],
      "type": "object"
    },
    "mapping_row": {
      "additionalProperties": false,
      "properties": {
        "id": {
          "pattern": "\\S",
          "type": "string"
        },
        "standing": {
          "$ref": "#/$defs/standing"
        },
        "title": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "present": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "present"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "not_applicable": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "not_applicable"
              ],
              "type": "object"
            }
          ]
        },
        "transposed_by": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "pattern": "\\S",
                    "type": "string"
                  },
                  "minItems": 1,
                  "type": "array"
                }
              },
              "required": [
                "of"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "none": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "none"
              ],
              "type": "object"
            }
          ]
        }
      },
      "required": [
        "id",
        "title",
        "transposed_by",
        "standing"
      ],
      "type": "object"
    },
    "part": {
      "oneOf": [
        {
          "additionalProperties": false,
          "properties": {
            "system_context": {
              "oneOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "present": {
                      "$ref": "#/$defs/system_context"
                    }
                  },
                  "required": [
                    "present"
                  ],
                  "type": "object"
                },
                {
                  "additionalProperties": false,
                  "properties": {
                    "not_applicable": {
                      "pattern": "\\S",
                      "type": "string"
                    }
                  },
                  "required": [
                    "not_applicable"
                  ],
                  "type": "object"
                }
              ]
            }
          },
          "required": [
            "system_context"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "protection_matrix": {
              "oneOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "present": {
                      "$ref": "#/$defs/protection_matrix"
                    }
                  },
                  "required": [
                    "present"
                  ],
                  "type": "object"
                },
                {
                  "additionalProperties": false,
                  "properties": {
                    "not_applicable": {
                      "pattern": "\\S",
                      "type": "string"
                    }
                  },
                  "required": [
                    "not_applicable"
                  ],
                  "type": "object"
                }
              ]
            }
          },
          "required": [
            "protection_matrix"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "risk_analysis": {
              "oneOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "present": {
                      "$ref": "#/$defs/risk_analysis"
                    }
                  },
                  "required": [
                    "present"
                  ],
                  "type": "object"
                },
                {
                  "additionalProperties": false,
                  "properties": {
                    "not_applicable": {
                      "pattern": "\\S",
                      "type": "string"
                    }
                  },
                  "required": [
                    "not_applicable"
                  ],
                  "type": "object"
                }
              ]
            }
          },
          "required": [
            "risk_analysis"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "compliance_mappings": {
              "oneOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "present": {
                      "$ref": "#/$defs/compliance_mappings"
                    }
                  },
                  "required": [
                    "present"
                  ],
                  "type": "object"
                },
                {
                  "additionalProperties": false,
                  "properties": {
                    "not_applicable": {
                      "pattern": "\\S",
                      "type": "string"
                    }
                  },
                  "required": [
                    "not_applicable"
                  ],
                  "type": "object"
                }
              ]
            }
          },
          "required": [
            "compliance_mappings"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "software_inventory": {
              "oneOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "present": {
                      "$ref": "#/$defs/software_inventory"
                    }
                  },
                  "required": [
                    "present"
                  ],
                  "type": "object"
                },
                {
                  "additionalProperties": false,
                  "properties": {
                    "not_applicable": {
                      "pattern": "\\S",
                      "type": "string"
                    }
                  },
                  "required": [
                    "not_applicable"
                  ],
                  "type": "object"
                }
              ]
            }
          },
          "required": [
            "software_inventory"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "test_evidence": {
              "oneOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "present": {
                      "$ref": "#/$defs/test_evidence"
                    }
                  },
                  "required": [
                    "present"
                  ],
                  "type": "object"
                },
                {
                  "additionalProperties": false,
                  "properties": {
                    "not_applicable": {
                      "pattern": "\\S",
                      "type": "string"
                    }
                  },
                  "required": [
                    "not_applicable"
                  ],
                  "type": "object"
                }
              ]
            }
          },
          "required": [
            "test_evidence"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "emergency_contacts": {
              "oneOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "present": {
                      "$ref": "#/$defs/emergency_contacts"
                    }
                  },
                  "required": [
                    "present"
                  ],
                  "type": "object"
                },
                {
                  "additionalProperties": false,
                  "properties": {
                    "not_applicable": {
                      "pattern": "\\S",
                      "type": "string"
                    }
                  },
                  "required": [
                    "not_applicable"
                  ],
                  "type": "object"
                }
              ]
            }
          },
          "required": [
            "emergency_contacts"
          ],
          "type": "object"
        }
      ]
    },
    "partly_carried": {
      "additionalProperties": false,
      "properties": {
        "carried": {
          "$ref": "#/$defs/carried"
        },
        "closed_by": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "pattern": "\\S",
                    "type": "string"
                  },
                  "minItems": 1,
                  "type": "array"
                }
              },
              "required": [
                "of"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "none": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "none"
              ],
              "type": "object"
            }
          ]
        },
        "gap": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "carried",
        "gap",
        "closed_by"
      ],
      "type": "object"
    },
    "presence": {
      "additionalProperties": false,
      "properties": {
        "claim": {
          "pattern": "\\S",
          "type": "string"
        },
        "mechanism": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "mechanism",
        "claim"
      ],
      "type": "object"
    },
    "privacy_measure": {
      "additionalProperties": false,
      "properties": {
        "controls": {
          "items": {
            "pattern": "\\S",
            "type": "string"
          },
          "minItems": 1,
          "type": "array"
        },
        "point": {
          "pattern": "\\S",
          "type": "string"
        },
        "title": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "point",
        "title",
        "controls"
      ],
      "type": "object"
    },
    "protection_cell": {
      "additionalProperties": false,
      "properties": {
        "kind": {
          "$ref": "#/$defs/cell_kind"
        },
        "layer": {
          "enum": [
            "admission",
            "isolation",
            "firewall",
            "threat_lists",
            "ingress_program",
            "intrusion_detection",
            "decoys",
            "rate_limits",
            "destination_host"
          ],
          "type": "string"
        }
      },
      "required": [
        "layer",
        "kind"
      ],
      "type": "object"
    },
    "protection_matrix": {
      "additionalProperties": false,
      "properties": {
        "machines": {
          "items": {
            "$ref": "#/$defs/machine_protection"
          },
          "minItems": 1,
          "type": "array"
        }
      },
      "required": [
        "machines"
      ],
      "type": "object"
    },
    "reach": {
      "oneOf": [
        {
          "additionalProperties": false,
          "properties": {
            "phone": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "phone"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "mail": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "mail"
          ],
          "type": "object"
        }
      ]
    },
    "risk_analysis": {
      "additionalProperties": false,
      "properties": {
        "machines": {
          "items": {
            "$ref": "#/$defs/machine_risk"
          },
          "minItems": 1,
          "type": "array"
        },
        "scale": {
          "$ref": "#/$defs/scale"
        }
      },
      "required": [
        "scale",
        "machines"
      ],
      "type": "object"
    },
    "scale": {
      "additionalProperties": false,
      "properties": {
        "machines": {
          "maximum": 9007199254740991,
          "minimum": 0,
          "type": "integer"
        },
        "people": {
          "maximum": 9007199254740991,
          "minimum": 0,
          "type": "integer"
        },
        "tier": {
          "enum": [
            "micro",
            "small",
            "medium",
            "large"
          ],
          "type": "string"
        }
      },
      "required": [
        "people",
        "machines",
        "tier"
      ],
      "type": "object"
    },
    "shortfall": {
      "additionalProperties": false,
      "properties": {
        "held_by": {
          "items": {
            "pattern": "\\S",
            "type": "string"
          },
          "minItems": 1,
          "type": "array"
        },
        "level": {
          "maximum": 4,
          "minimum": 0,
          "type": "integer"
        },
        "requirement": {
          "enum": [
            "identification_and_authentication_control",
            "use_control",
            "system_integrity",
            "data_confidentiality",
            "restricted_data_flow",
            "timely_response_to_events",
            "resource_availability"
          ],
          "type": "string"
        }
      },
      "required": [
        "requirement",
        "level",
        "held_by"
      ],
      "type": "object"
    },
    "site": {
      "additionalProperties": false,
      "properties": {
        "name": {
          "pattern": "\\S",
          "type": "string"
        },
        "people": {
          "maximum": 9007199254740991,
          "minimum": 0,
          "type": "integer"
        },
        "timezone": {
          "pattern": "\\S",
          "type": "string"
        }
      },
      "required": [
        "name",
        "timezone",
        "people"
      ],
      "type": "object"
    },
    "software_inventory": {
      "additionalProperties": false,
      "properties": {
        "bills": {
          "items": {
            "$ref": "#/$defs/bill"
          },
          "minItems": 1,
          "type": "array"
        }
      },
      "required": [
        "bills"
      ],
      "type": "object"
    },
    "standing": {
      "oneOf": [
        {
          "additionalProperties": false,
          "properties": {
            "implemented": {
              "$ref": "#/$defs/carried"
            }
          },
          "required": [
            "implemented"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "partial": {
              "$ref": "#/$defs/partly_carried"
            }
          },
          "required": [
            "partial"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "organisational": {
              "oneOf": [
                {
                  "additionalProperties": false,
                  "properties": {
                    "present": {
                      "$ref": "#/$defs/carried"
                    }
                  },
                  "required": [
                    "present"
                  ],
                  "type": "object"
                },
                {
                  "additionalProperties": false,
                  "properties": {
                    "not_applicable": {
                      "pattern": "\\S",
                      "type": "string"
                    }
                  },
                  "required": [
                    "not_applicable"
                  ],
                  "type": "object"
                }
              ]
            }
          },
          "required": [
            "organisational"
          ],
          "type": "object"
        },
        {
          "additionalProperties": false,
          "properties": {
            "not_applicable": {
              "pattern": "\\S",
              "type": "string"
            }
          },
          "required": [
            "not_applicable"
          ],
          "type": "object"
        }
      ]
    },
    "system_context": {
      "additionalProperties": false,
      "properties": {
        "machines": {
          "items": {
            "$ref": "#/$defs/machine"
          },
          "minItems": 1,
          "type": "array"
        },
        "sites": {
          "items": {
            "$ref": "#/$defs/site"
          },
          "minItems": 1,
          "type": "array"
        }
      },
      "required": [
        "sites",
        "machines"
      ],
      "type": "object"
    },
    "test_evidence": {
      "additionalProperties": false,
      "properties": {
        "machines": {
          "items": {
            "$ref": "#/$defs/machine_claims"
          },
          "minItems": 1,
          "type": "array"
        }
      },
      "required": [
        "machines"
      ],
      "type": "object"
    },
    "zone": {
      "additionalProperties": false,
      "properties": {
        "capability": {
          "$ref": "#/$defs/capability"
        },
        "network": {
          "pattern": "\\S",
          "type": "string"
        },
        "short_of": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "$ref": "#/$defs/shortfall"
                  },
                  "minItems": 1,
                  "type": "array"
                }
              },
              "required": [
                "of"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "none": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "none"
              ],
              "type": "object"
            }
          ]
        },
        "target": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "present": {
                  "maximum": 4,
                  "minimum": 1,
                  "type": "integer"
                }
              },
              "required": [
                "present"
              ],
              "type": "object"
            },
            {
              "additionalProperties": false,
              "properties": {
                "not_applicable": {
                  "pattern": "\\S",
                  "type": "string"
                }
              },
              "required": [
                "not_applicable"
              ],
              "type": "object"
            }
          ]
        }
      },
      "required": [
        "network",
        "capability",
        "target",
        "short_of"
      ],
      "type": "object"
    }
  },
  "$id": "urn:atomos:schema:doc:1",
  "$ref": "#/$defs/document",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "atomos.doc/1"
}
```
