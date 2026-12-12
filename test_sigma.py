import pytest

from sigma import Rule, SigmaError, load_yaml, value_matches

ENCODED_PS = r"""
title: Encoded PowerShell command line
id: 7f6b2b9e-0000-4000-8000-000000000001
level: high
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_enc:
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  filter_admin:
    User: 'NT AUTHORITY\SYSTEM'
  condition: all of selection_* and not filter_admin
"""


def event(**fields):
    return {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -nop -enc SQBFAFgA", "User": "CORP\\jdoe", **fields}


def test_yaml_subset():
    data = load_yaml(ENCODED_PS)
    assert data["level"] == "high" and data["tags"] == ["attack.execution", "attack.t1059.001"]
    assert data["detection"]["selection_img"]["Image|endswith"] == ["\\powershell.exe", "\\pwsh.exe"]
    assert load_yaml("a: [1, 2]\nb: 'it''s'\nc: ~\nd: |\n  line1\n  line2\n") == {
        "a": [1, 2], "b": "it's", "c": None, "d": "line1\nline2"}


def test_list_of_maps_in_yaml():
    data = load_yaml("detection:\n  sel:\n    - EventID: 4625\n      LogonType: 10\n    - EventID: 4771\n")
    assert data["detection"]["sel"] == [{"EventID": 4625, "LogonType": 10}, {"EventID": 4771}]


def test_rule_matches_and_filters():
    rule = Rule.from_yaml(ENCODED_PS)
    assert rule.matches(event())
    assert not rule.matches(event(User="nt authority\\system"))       # filter, case-insensitive
    assert not rule.matches(event(CommandLine="powershell.exe -File x.ps1"))
    assert rule.matches(event(Image="C:\\Program Files\\PowerShell\\7\\PWSH.EXE"))


def test_logsource_filtering():
    rule = Rule.from_yaml(ENCODED_PS)
    assert rule.matches(event(), {"product": "windows", "category": "process_creation"})
    assert not rule.matches(event(), {"product": "linux"})
