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


def test_modifiers():
    assert value_matches("C:\\Temp\\a.exe", "c:\\temp\\\\*", [])   # \\* = backslash then wildcard
    assert value_matches("2*3", "2\\*3", []) and not value_matches("2x3", "2\\*3", [])  # \* = literal star
    assert value_matches("10.1.2.3", "10.0.0.0/8", ["cidr"])
    assert value_matches("abc123", r"^abc\d+$", ["re"])
    assert value_matches("cmd /c " + "aGVsbG8=", "hello", ["base64", "contains"])
    assert not value_matches(None, "x", ["contains"]) and value_matches("", None, [])


def test_all_modifier_and_or_condition():
    rule = Rule.from_yaml("""
title: Recon burst
detection:
  sel:
    CommandLine|contains|all:
      - whoami
      - /priv
  other:
    Image|endswith: '\\net.exe'
  condition: sel or other
""")
    assert rule.matches({"CommandLine": "whoami /priv", "Image": "x"})
    assert not rule.matches({"CommandLine": "whoami", "Image": "x"})
    assert rule.matches({"CommandLine": "", "Image": "C:\\Windows\\System32\\net.exe"})


def test_keywords_and_parentheses():
    rule = Rule.from_yaml("""
title: Keywords
detection:
  keywords:
    - 'mimikatz'
    - 'sekurlsa'
  benign:
    Host: lab-01
  condition: keywords and not (benign)
""")
    assert rule.matches({"Message": "Invoke-Mimikatz loaded", "Host": "srv-02"})
    assert not rule.matches({"Message": "mimikatz", "Host": "lab-01"})


def test_condition_errors():
    with pytest.raises(SigmaError):
        Rule({"detection": {"sel": {"a": 1}, "condition": "sel and missing"}})
    with pytest.raises(SigmaError):
        Rule({"detection": {"sel": {"a": 1}, "condition": "(sel"}})
    with pytest.raises(SigmaError):
        Rule({"detection": {"sel": {"a": 1}, "condition": "1 of nothing_*"}})
