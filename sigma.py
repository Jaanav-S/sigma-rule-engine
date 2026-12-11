"""Evaluate Sigma detection rules against JSON events."""

import argparse
import base64
import fnmatch
import ipaddress
import json
import re
import sys
from pathlib import Path


class SigmaError(ValueError):
    pass


def parse_scalar(text):
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        inner = text[1:-1]
        return inner.replace("''", "'") if text[0] == "'" else inner.encode().decode("unicode_escape")
    if text.startswith("[") and text.endswith("]"):
        return [parse_scalar(x) for x in text[1:-1].split(",") if x.strip()]
    lowered = text.lower()
    if lowered in ("null", "~", ""):
        return None
    if lowered in ("true", "false"):
        return lowered == "true"
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def strip_comment(line):
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def load_yaml(text):
    """Parse the YAML subset used by Sigma rules."""
    lines = []
    for raw in text.splitlines():
        if raw.strip() in ("---", "...") or not raw.strip() or raw.lstrip().startswith("#"):
            continue
        lines.append((len(raw) - len(raw.lstrip(" ")), strip_comment(raw).strip()))
    value, pos = parse_block(lines, 0, lines[0][0] if lines else 0)
    return value


def split_key(content):
    m = re.match(r"^((?:'[^']*'|\"[^\"]*\"|[^:'\"])+?):(?:\s+(.*))?$", content)
    if not m:
        return None
    return parse_scalar(m.group(1)) if m.group(1)[0] in "'\"" else m.group(1).strip(), m.group(2)


def parse_block(lines, pos, indent):
    if lines[pos][1].startswith("- ") or lines[pos][1] == "-":
        return parse_list(lines, pos, indent)
    return parse_map(lines, pos, indent)


def parse_value(lines, pos, rest, indent):
    """Value after 'key:'; may be inline, a block scalar, or a nested block."""
    if rest in ("|", ">", "|-", ">-"):
        parts = []
        while pos < len(lines) and lines[pos][0] > indent:
            parts.append(lines[pos][1])
            pos += 1
        return ("\n" if rest.startswith("|") else " ").join(parts), pos
    if rest is not None and rest != "":
        return parse_scalar(rest), pos
    if pos < len(lines) and lines[pos][0] > indent:
        return parse_block(lines, pos, lines[pos][0])
    if pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("- "):
        return parse_list(lines, pos, indent)  # list at same indent as its key
    return None, pos


def parse_map(lines, pos, indent):
    result = {}
    while pos < len(lines) and lines[pos][0] == indent and not lines[pos][1].startswith("- "):
        kv = split_key(lines[pos][1])
        if kv is None:
            raise SigmaError(f"expected 'key: value', got {lines[pos][1]!r}")
        key, rest = kv
        result[key], pos = parse_value(lines, pos + 1, rest, indent)
    return result, pos


def parse_list(lines, pos, indent):
    result = []
    while pos < len(lines) and lines[pos][0] == indent and (lines[pos][1].startswith("- ") or lines[pos][1] == "-"):
        content = lines[pos][1][2:].strip()
        kv = split_key(content) if content and content[0] not in "'\"[" else None
        if kv:
            # "- key: value" starts a mapping whose other keys are indented under the dash
            inner = [(indent + 2, content)]
            j = pos + 1
            while j < len(lines) and lines[j][0] > indent:
                inner.append(lines[j])
                j += 1
            item, _ = parse_map(inner, 0, indent + 2)
            result.append(item)
            pos = j
        else:
            result.append(parse_scalar(content))
            pos += 1
    return result, pos


def wildcard_regex(value):
    out = ""
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out += re.escape(value[i + 1])
            i += 2
            continue
        out += ".*" if ch == "*" else "." if ch == "?" else re.escape(ch)
        i += 1
    return out


def value_matches(actual, expected, modifiers):
    if expected is None:
        return actual in (None, "")
    if actual is None:
        return False
    if isinstance(expected, (int, bool)) and not modifiers:
        return str(actual).lower() == str(expected).lower()
    text, pattern = str(actual), str(expected)
    if "base64" in modifiers:
        pattern = base64.b64encode(pattern.encode()).decode()
    if "re" in modifiers:
        return re.search(pattern, text) is not None
    if "cidr" in modifiers:
        try:
            return ipaddress.ip_address(text) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    body = wildcard_regex(pattern)
    if "contains" in modifiers:
        body = f".*{body}.*"
    elif "startswith" in modifiers:
        body = f"{body}.*"
    elif "endswith" in modifiers:
        body = f".*{body}"
    return re.fullmatch(body, text, re.I | re.S) is not None


def field_matches(event, spec, values):
    name, *modifiers = spec.split("|")
    actual = event.get(name)
    values = values if isinstance(values, list) else [values]
    test = all if "all" in modifiers else any
    return test(value_matches(actual, v, modifiers) for v in values)


def search_matches(event, search):
    if isinstance(search, dict):
        return all(field_matches(event, k, v) for k, v in search.items())
    if isinstance(search, list):
        if all(isinstance(item, dict) for item in search):
            return any(search_matches(event, item) for item in search)
        blob = " ".join(str(v) for v in event.values())
        return any(value_matches(blob, k, ["contains"]) for k in search)
    raise SigmaError(f"unsupported search definition: {search!r}")


TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def tokenize(condition):
    tokens, pos = [], 0
    while pos < len(condition.strip()):
        m = TOKEN.match(condition, pos)
        if not m:
            raise SigmaError(f"bad condition near {condition[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class Condition:
    """Recursive-descent parser: or < and < not < quantifiers/identifiers/parens."""

    def __init__(self, text, names):
        self.tokens = tokenize(text)
        self.names = names
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else None

    def take(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self):
        node = self.or_expr()
        if self.pos != len(self.tokens):
            raise SigmaError(f"unexpected token {self.tokens[self.pos]!r}")
        return node

    def or_expr(self):
        node = self.and_expr()
        while self.peek() == "or":
            self.take()
            node = ("or", node, self.and_expr())
        return node

    def and_expr(self):
        node = self.not_expr()
        while self.peek() == "and":
            self.take()
            node = ("and", node, self.not_expr())
        return node

    def not_expr(self):
        if self.peek() == "not":
            self.take()
            return ("not", self.not_expr())
        return self.atom()

    def atom(self):
        tok = self.peek()
        if tok == "(":
            self.take()
            node = self.or_expr()
            if self.peek() != ")":
                raise SigmaError("missing )")
            self.take()
            return node
        if tok in ("1", "any", "all") and self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1].lower() == "of":
            quant = "any" if self.take().lower() in ("1", "any") else "all"
            self.take()
            target = self.take()
            matched = self.names if target.lower() == "them" else [n for n in self.names if fnmatch.fnmatchcase(n, target)]
            if not matched:
                raise SigmaError(f"'{target}' matches no search identifiers")
            return (quant, matched)
        name = self.take()
        if name not in self.names:
            raise SigmaError(f"unknown search identifier {name!r}")
        return ("ref", name)


def evaluate(node, results):
    op = node[0]
    if op == "ref":
        return results[node[1]]
    if op == "not":
        return not evaluate(node[1], results)
    if op == "and":
        return evaluate(node[1], results) and evaluate(node[2], results)
    if op == "or":
        return evaluate(node[1], results) or evaluate(node[2], results)
    if op == "any":
        return any(results[n] for n in node[1])
    return all(results[n] for n in node[1])


class Rule:
    def __init__(self, data):
        self.title = data.get("title", "untitled")
        self.level = data.get("level", "medium")
        self.logsource = data.get("logsource") or {}
        detection = dict(data.get("detection") or {})
        condition = detection.pop("condition", None)
        detection.pop("timeframe", None)
        if not condition or not detection:
            raise SigmaError(f"rule {self.title!r} needs detection searches and a condition")
        self.searches = detection
        conditions = condition if isinstance(condition, list) else [condition]
        self.conditions = [Condition(c, list(detection)).parse() for c in conditions]

    @classmethod
    def from_yaml(cls, text):
        return cls(load_yaml(text))

    def applies_to(self, logsource):
        if not logsource:
            return True
        return all(str(logsource.get(k, v)).lower() == str(v).lower() for k, v in self.logsource.items())

    def matches(self, event, logsource=None):
        if not self.applies_to(logsource):
            return False
        results = {name: search_matches(event, s) for name, s in self.searches.items()}
        return any(evaluate(c, results) for c in self.conditions)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run Sigma rules against JSON-lines events")
    parser.add_argument("rules", help="rule file or directory of .yml files")
    parser.add_argument("events", help="JSON-lines file")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    path = Path(args.rules)
    files = sorted(path.glob("**/*.yml")) if path.is_dir() else [path]
    rules = [Rule.from_yaml(f.read_text(encoding="utf-8")) for f in files]
    hits = 0
    with open(args.events, encoding="utf-8") as fh:
        for number, line in enumerate(fh, 1):
            if not line.strip():
                continue
            event = json.loads(line)
            for rule in rules:
                if rule.matches(event):
                    hits += 1
                    if args.json:
                        print(json.dumps({"line": number, "rule": rule.title, "level": rule.level, "event": event}))
                    else:
                        print(f"line {number}: [{rule.level}] {rule.title}")
    if not args.json:
        print(f"{hits} match(es) from {len(rules)} rule(s)")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
