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
