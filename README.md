# sigma-lite

Runs [Sigma](https://sigmahq.io) detection rules directly against JSON log
events, with no SIEM required. Useful for testing rules before deploying
them, or for hunting through a pile of exported logs.

## Usage

```
python sigma.py rules/ events.jsonl
python sigma.py rules/proc_creation_encoded_powershell.yml events.jsonl --json
```
