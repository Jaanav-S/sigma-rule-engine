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
