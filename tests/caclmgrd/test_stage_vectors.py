"""
caclmgrd ACL_TABLE stage (ingress/egress) test vector

Each vector runs get_acl_rules_and_translate_to_iptables_commands() against a
Config DB snapshot. Besides the "return" subset check, a vector may declare:

  expect_input_drop   ('iptables','-A','INPUT','-j','DROP') must be present
  no_input_drop       no implicit DROP on INPUT (v4/v6) may be present
  forbid_substrings   no generated command may contain these strings
"""
CACLMGRD_STAGE_TEST_VECTOR = [
    (
        "EGRESS table -> rules on OUTPUT without interface match, no implicit DROP",
        {
            "config_db": {
                "ACL_RULE": {
                    "EGRESS_ONLY|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.1/32"
                    },
                },
                "ACL_TABLE": {
                    "EGRESS_ONLY": {
                        "policy_desc": "EGRESS_ONLY",
                        "services": [
                            "SSH"
                        ],
                        "stage": "egress",
                        "type": "CTRLPLANE"
                    }
                },
                "DEVICE_METADATA": {
                    "localhost": {
                    }
                },
                "FEATURE": {},
            },
            "return": [
                ['iptables', '-A', 'OUTPUT', '-p', 'tcp', '-s', '10.0.0.1/32', '--dport', '22', '-j', 'ACCEPT'],
            ],
            "no_input_drop": True,
        }
    ),
    (
        "EGRESS table with uppercase stage -> normalized, rules on OUTPUT",
        {
            "config_db": {
                "ACL_RULE": {
                    "EGRESS_ONLY|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.2/32"
                    },
                },
                "ACL_TABLE": {
                    "EGRESS_ONLY": {
                        "policy_desc": "EGRESS_ONLY",
                        "services": [
                            "SSH"
                        ],
                        "stage": "EGRESS",
                        "type": "CTRLPLANE"
                    }
                },
                "DEVICE_METADATA": {
                    "localhost": {
                    }
                },
                "FEATURE": {},
            },
            "return": [
                ['iptables', '-A', 'OUTPUT', '-p', 'tcp', '-s', '10.0.0.2/32', '--dport', '22', '-j', 'ACCEPT'],
            ],
            "no_input_drop": True,
        }
    ),
    (
        "EGRESS rule with IN_PORTS -> warning, installed without interface match",
        {
            "config_db": {
                "ACL_RULE": {
                    "EGRESS_ONLY|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.3/32",
                        "IN_PORTS": "eth3"
                    },
                },
                "ACL_TABLE": {
                    "EGRESS_ONLY": {
                        "policy_desc": "EGRESS_ONLY",
                        "services": [
                            "SSH"
                        ],
                        "stage": "egress",
                        "type": "CTRLPLANE"
                    }
                },
                "DEVICE_METADATA": {
                    "localhost": {
                    }
                },
                "FEATURE": {},
            },
            "return": [
                ['iptables', '-A', 'OUTPUT', '-p', 'tcp', '-s', '10.0.0.3/32', '--dport', '22', '-j', 'ACCEPT'],
            ],
            "no_input_drop": True,
            "forbid_substrings": ["eth3"],
        }
    ),
    (
        "INGRESS comma IN_PORTS -> one -i rule per interface + implicit DROP",
        {
            "config_db": {
                "ACL_RULE": {
                    "INGRESS_ONLY|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.4/32",
                        "IN_PORTS": "eth0,mgmt"
                    },
                },
                "ACL_TABLE": {
                    "INGRESS_ONLY": {
                        "policy_desc": "INGRESS_ONLY",
                        "services": [
                            "SSH"
                        ],
                        "stage": "ingress",
                        "type": "CTRLPLANE"
                    }
                },
                "DEVICE_METADATA": {
                    "localhost": {
                    }
                },
                "FEATURE": {},
            },
            "return": [
                ['iptables', '-A', 'INPUT', '-p', 'tcp', '-s', '10.0.0.4/32', '-i', 'eth0', '--dport', '22', '-j', 'ACCEPT'],
                ['iptables', '-A', 'INPUT', '-p', 'tcp', '-s', '10.0.0.4/32', '-i', 'mgmt', '--dport', '22', '-j', 'ACCEPT'],
            ],
            "expect_input_drop": True,
        }
    ),
    (
        "INGRESS IN_PORTS with no valid entries -> rule skipped with warning, no implicit DROP",
        {
            "config_db": {
                "ACL_RULE": {
                    "INGRESS_ONLY|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.5/32",
                        "IN_PORTS": ", ,"
                    },
                },
                "ACL_TABLE": {
                    "INGRESS_ONLY": {
                        "policy_desc": "INGRESS_ONLY",
                        "services": [
                            "SSH"
                        ],
                        "stage": "ingress",
                        "type": "CTRLPLANE"
                    }
                },
                "DEVICE_METADATA": {
                    "localhost": {
                    }
                },
                "FEATURE": {},
            },
            "return": [],
            "no_input_drop": True,
            "forbid_substrings": ["10.0.0.5/32"],
        }
    ),
    (
        "Missing stage -> treated as INGRESS (backward compatible)",
        {
            "config_db": {
                "ACL_RULE": {
                    "LEGACY|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.6/32"
                    },
                },
                "ACL_TABLE": {
                    "LEGACY": {
                        "policy_desc": "LEGACY",
                        "services": [
                            "SSH"
                        ],
                        "type": "CTRLPLANE"
                    }
                },
                "DEVICE_METADATA": {
                    "localhost": {
                    }
                },
                "FEATURE": {},
            },
            "return": [
                ['iptables', '-A', 'INPUT', '-p', 'tcp', '-s', '10.0.0.6/32', '--dport', '22', '-j', 'ACCEPT'],
            ],
            "expect_input_drop": True,
        }
    ),
    (
        "Unrecognized stage -> table skipped, no rules, no implicit DROP",
        {
            "config_db": {
                "ACL_RULE": {
                    "BOGUS|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.7/32"
                    },
                },
                "ACL_TABLE": {
                    "BOGUS": {
                        "policy_desc": "BOGUS",
                        "services": [
                            "SSH"
                        ],
                        "stage": "bogus",
                        "type": "CTRLPLANE"
                    }
                },
                "DEVICE_METADATA": {
                    "localhost": {
                    }
                },
                "FEATURE": {},
            },
            "return": [],
            "no_input_drop": True,
            "forbid_substrings": ["10.0.0.7/32"],
        }
    ),
    (
        "Mixed INGRESS + EGRESS tables -> INPUT rule + OUTPUT rule, only INPUT implicit DROP",
        {
            "config_db": {
                "ACL_RULE": {
                    "INGRESS_OK|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.8/32"
                    },
                    "EGRESS_OK|RULE_1": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9999",
                        "SRC_IP": "10.0.0.9/32"
                    },
                },
                "ACL_TABLE": {
                    "INGRESS_OK": {
                        "policy_desc": "INGRESS_OK",
                        "services": [
                            "SSH"
                        ],
                        "stage": "ingress",
                        "type": "CTRLPLANE"
                    },
                    "EGRESS_OK": {
                        "policy_desc": "EGRESS_OK",
                        "services": [
                            "SSH"
                        ],
                        "stage": "egress",
                        "type": "CTRLPLANE"
                    }
                },
                "DEVICE_METADATA": {
                    "localhost": {
                    }
                },
                "FEATURE": {},
            },
            "return": [
                ['iptables', '-A', 'INPUT', '-p', 'tcp', '-s', '10.0.0.8/32', '--dport', '22', '-j', 'ACCEPT'],
                ['iptables', '-A', 'OUTPUT', '-p', 'tcp', '-s', '10.0.0.9/32', '--dport', '22', '-j', 'ACCEPT'],
            ],
            "expect_input_drop": True,
        }
    ),
]
