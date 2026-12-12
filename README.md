# sigma-lite

Runs [Sigma](https://sigmahq.io) detection rules directly against JSON log
events, with no SIEM required. Useful for testing rules before deploying
them, or for hunting through a pile of exported logs.

## Usage

```
python sigma.py rules/ events.jsonl
python sigma.py rules/proc_creation_encoded_powershell.yml events.jsonl --json
```

## Supported rule features

- **Search identifiers** as maps (fields ANDed), lists of maps (ORed) or
  keyword lists
- **Value lists** (ORed), `null` for "field is empty", and `*` / `?`
  wildcards
- **Modifiers**: `contains`, `startswith`, `endswith`, `re`, `all`,
  `cidr`, `base64`
- **Conditions**: `and`, `or`, `not`, parentheses, `1 of selection_*`,
  `all of them`, and lists of conditions
- **`logsource`** filtering by product / category / service

Matching is case-insensitive, as the Sigma spec says.

## Example rule

```yaml
title: Encoded PowerShell command line
level: high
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
```

## YAML support

Rules are read by a small built-in YAML subset loader (mappings, lists,
quoted and plain scalars, block text), so the tool has no dependencies.
It covers the syntax Sigma rules use; it is not a general YAML parser.

## Tests

```
python -m pytest
```
