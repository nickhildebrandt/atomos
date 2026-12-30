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
- **Only the values a field's kind admits.** A count is 0 or more, a claim's level 1 to 4, a language a tag of BCP 47 and a digest 128 hexadecimal digits in small letters.
- **Pseudonymous.** The model names no administrator, account or acknowledgement's reason. An administrator is `Admin #n`, and a claim that names an account names it as `account-<n>`, its place among the machine's accounts. An acknowledgement says who signed it and until when; its reason stands in an export's names annex. What the model takes as written is what the project writes for it: an emergency contact's telephone number and mail address, which `atomos validate` warns of where a mailbox reads like a person's name, and the names of machines and WireGuard peers, which an operator chooses.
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
        },
        "services": {
          "oneOf": [
            {
              "additionalProperties": false,
              "properties": {
                "of": {
                  "items": {
                    "$ref": "#/$defs/service_exposure"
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
        "machine",
        "level",
        "factors",
        "findings",
        "services"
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
    "service_exposure": {
      "additionalProperties": false,
      "properties": {
        "ceiling": {
          "maximum": 9007199254740991,
          "minimum": 0,
          "type": "integer"
        },
        "service": {
          "pattern": "\\S",
          "type": "string"
        },
        "ungranted": {
          "maximum": 9007199254740991,
          "minimum": 0,
          "type": "integer"
        }
      },
      "required": [
        "service",
        "ceiling",
        "ungranted"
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
    }
  },
  "$id": "urn:atomos:schema:doc:1",
  "$ref": "#/$defs/document",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "atomos.doc/1"
}
```
