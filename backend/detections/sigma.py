"""Sigma rule import (supported subset) -> SENTINEL detection rules.

Sigma (https://github.com/SigmaHQ/sigma) is the open format for detection rules. This converter supports the most
valuable part: process-creation rules for Windows (Sysmon event 1 / Security 4688) and Linux (auditd), which is what
SENTINEL's endpoint collectors send. Anything else is refused with a reason - a rule is converted completely or not
at all, never approximated.

Supported: logsource product windows|linux + category process_creation; selections as maps (fields AND-ed, value
lists OR-ed) or lists of maps (OR); field modifiers contains, startswith, endswith, all, re, windash, exists; Sigma
wildcards * and ?; null (field absent); conditions with and / or / not / parentheses / "1 of x*" / "all of x*" /
"1 of them" / "all of them". Matching is case-insensitive (Sigma default; |re is also applied case-insensitively).
Not supported (refused): keyword lists, aggregations (| count), other log sources, fields SENTINEL does not collect,
modifiers base64/base64offset/cased/cidr/gt/lt/expand/fieldref, values longer than the engine's pattern limit.

YAML is read with yaml.safe_load only (no code execution). Imported rules keep their Sigma id, author, licence (DRL 1.1)
and source path in DetectionRule.origin.
"""
from __future__ import annotations

import re

FIELDS = {  # Sigma process_creation field -> SENTINEL field
    "CommandLine": "fields.process.command_line.expanded",
    "Image": "fields.process.executable",
    "ParentImage": "fields.process.parent.executable",
    "ParentCommandLine": "fields.process.parent.command_line",
    "OriginalFileName": "fields.process.original_name",
    "User": "fields.user.name",
    "CurrentDirectory": "fields.process.working_directory",
    "IntegrityLevel": "fields.process.integrity",
    "Company": "fields.process.signed_company",
    "Description": "fields.process.description",
    "Product": "fields.process.product",
    "ParentUser": "fields.process.parent.user",
    "LogonId": "fields.process.session",
}
LEVELS = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
MAX_PATTERN = 200
MAX_VALUES = 16
_WINDASH = "[-/\u2013\u2014\u2015]"
PROCESS = {"field": "payload.category", "op": "eq", "value": "process"}
WINDOWS = {"field": "fields.winlog.channel", "op": "exists", "value": True}  # only Windows collectors set it


class Unsupported(ValueError):
    """The Sigma rule uses something SENTINEL cannot express faithfully."""


def _body(value, windash=False):
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise Unsupported(f"value {value!r} is not text or a number")
    text, out, i = str(value), [], 0
    while i < len(text):  # Sigma wildcards: * and ?, with \* \? \\ as escapes
        ch = text[i]
        if ch == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(re.escape(text[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else (_WINDASH if windash and ch == "-" else re.escape(ch)))
        i += 1
    return "".join(out)


def _clause(field, modifiers, values):
    """One Sigma field condition -> a SENTINEL condition item."""
    if field not in FIELDS:
        raise Unsupported(f"field {field} is not collected")
    target = FIELDS[field]
    unknown = set(modifiers) - {"contains", "startswith", "endswith", "all", "re", "windash", "exists", "i"}
    if unknown:
        raise Unsupported(f"modifier {'|'.join(sorted(unknown))}")
    values = values if isinstance(values, list) else [values]
    if "exists" in modifiers:
        if values not in ([True], [False]):
            raise Unsupported("exists needs true or false")
        clause = {"field": target, "op": "exists", "value": True}
        return clause if values[0] else {"not": clause}
    if values == [None]:
        return {"not": {"field": target, "op": "exists", "value": True}}
    if any(v is None for v in values):
        raise Unsupported("null mixed with other values")
    patterns = []
    for value in values:
        if "re" in modifiers:
            pattern = str(value)
            try:
                re.compile(pattern)
            except re.error as exc:
                raise Unsupported(f"invalid regular expression ({exc})") from exc
        else:
            body = _body(value, windash="windash" in modifiers)
            if "contains" in modifiers:
                pattern = body
            elif "startswith" in modifiers:
                pattern = "^" + body
            elif "endswith" in modifiers:
                pattern = body + "$"
            else:
                pattern = "^" + body + "$"
        if not pattern or len(pattern) > MAX_PATTERN:
            raise Unsupported(f"value longer than {MAX_PATTERN} characters after conversion")
        patterns.append(pattern)
    if "all" in modifiers:
        return _group("all", [{"field": target, "op": "matches", "value": [p]} for p in patterns])
    chunks = [patterns[i:i + MAX_VALUES] for i in range(0, len(patterns), MAX_VALUES)]
    return _group("any", [{"field": target, "op": "matches", "value": chunk} for chunk in chunks])


def _group(kind, items):
    items = [item for item in items if item is not None]
    if len(items) == 1:
        return items[0]
    if len(items) > 32:  # stay within the engine's group size by nesting
        return {kind: [_group(kind, items[i:i + 32]) for i in range(0, len(items), 32)]}
    return {kind: items}


def _selection(definition):
    if isinstance(definition, dict):
        if not definition:
            raise Unsupported("empty selection")
        items = []
        for key, values in definition.items():
            field, *modifiers = str(key).split("|")
            items.append(_clause(field, modifiers, values))
        return _group("all", items)
    if isinstance(definition, list) and definition and all(isinstance(d, dict) for d in definition):
        return _group("any", [_selection(d) for d in definition])
    raise Unsupported("keyword (full-text) selections are not supported")


_TOKEN = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|1 of|all of|any of|[A-Za-z0-9_*]+)", re.I)


def _tokens(text):
    position, out = 0, []
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = _TOKEN.match(text, position)
        if not match:
            raise Unsupported(f"condition syntax near {text[position:position + 20]!r}")
        out.append(match.group(1).lower() if match.group(1).lower() in ("and", "or", "not", "1 of", "all of", "any of")
                   else match.group(1))
        position = match.end()
    return out


def _condition(text, selections):
    if "|" in text:
        raise Unsupported("aggregation conditions (| count ...) are not supported")
    tokens, position = _tokens(text), 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def names(pattern):
        if pattern == "them":
            found = [n for n in selections if not n.startswith("_")]
        else:
            regex = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
            found = [n for n in selections if regex.match(n)]
        if not found:
            raise Unsupported(f"no selection matches {pattern}")
        return found

    def primary():
        token = take() if peek() is not None else None
        if token is None:
            raise Unsupported("condition ends too early")
        if token == "(":
            node = expression()
            if take() != ")":
                raise Unsupported("unbalanced parentheses")
            return node
        if token == "not":
            return {"not": primary()}
        if token in ("1 of", "any of", "all of"):
            group = [selections[n] for n in names(take())]
            return _group("all" if token == "all of" else "any", group)
        if token not in selections:
            raise Unsupported(f"unknown selection {token}")
        return selections[token]

    def conjunction():
        items = [primary()]
        while peek() == "and":
            take()
            items.append(primary())
        return _group("all", items)

    def expression():
        items = [conjunction()]
        while peek() == "or":
            take()
            items.append(conjunction())
        return _group("any", items)

    node = expression()
    if position != len(tokens):
        raise Unsupported(f"unexpected {tokens[position]!r} in condition")
    return node


def convert(document, source_path=""):
    """Sigma rule (parsed YAML) -> dict for a SENTINEL DetectionRule. Raises Unsupported with the reason."""
    if not isinstance(document, dict):
        raise Unsupported("not a Sigma rule document")
    logsource = document.get("logsource") or {}
    product, category = logsource.get("product"), logsource.get("category")
    if category != "process_creation" or product not in ("windows", "linux") or logsource.get("service"):
        raise Unsupported(f"log source {product}/{category} is not supported")
    sigma_id = str(document.get("id") or "")
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", sigma_id):
        raise Unsupported("missing or invalid Sigma id")
    level = LEVELS.get(str(document.get("level") or "").lower())
    if level is None:
        raise Unsupported(f"unknown level {document.get('level')!r}")
    detection = document.get("detection") or {}
    condition = detection.get("condition")
    if isinstance(condition, list):
        condition = " or ".join(f"({c})" for c in condition)
    if not isinstance(condition, str) or not condition.strip():
        raise Unsupported("missing condition")
    selections = {name: _selection(value) for name, value in detection.items() if name not in ("condition", "timeframe")}
    if "timeframe" in detection:
        raise Unsupported("timeframe (correlation) rules are not supported")
    logic = _condition(condition, selections)
    platform = WINDOWS if product == "windows" else {"not": WINDOWS}
    mitre = sorted({tag.split(".", 1)[1].upper() for tag in document.get("tags") or []
                    if isinstance(tag, str) and re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", tag.lower())})
    title = str(document.get("title") or sigma_id)[:200]
    description = " ".join(str(document.get("description") or title).split())[:480]
    false_positives = [str(f) for f in document.get("falsepositives") or [] if f]
    rationale = (f"Imported Sigma rule ({document.get('status') or 'unknown'} status). Known false positives: "
                 f"{'; '.join(false_positives) if false_positives else 'none listed'}.")[:480]
    author = " ".join(str(document.get("author") or "unknown").split())[:120]
    return {
        "rule_id": "drl_sigma_" + sigma_id.replace("-", "").lower()[:24],
        "version": 1, "alert_severity": level, "title": title, "description": description, "rationale": rationale,
        "condition": {"all": [PROCESS, platform, logic]},
        "mitre": mitre,
        "origin": (f"Sigma {sigma_id} by {author} (Detection Rule License 1.1)"
                   f"{' - https://github.com/SigmaHQ/sigma/blob/master/' + source_path if source_path else ''}")[:400],
    }
