"""A restricted, verifiable subset of Sigma detection rules.

Why a subset: the project is standard-library only (no YAML parser), and a rule that comes from an untrusted threat
report must never be able to do more than match fields. So we define a small language, generate rules from
allow-lists, and refuse everything else. This is NOT a full Sigma engine and is not a replacement for sigma-cli.

The language
  rule      title, id, status, description, tags, logsource, detection, level (fixed key order)
  detection one or more named selections plus a `condition`
  selection field[|modifier[|all]]: value | [values]   (all keys must match; a list is OR, or AND with |all)
  modifier  contains | startswith | endswith | (none = equals); case-insensitive
  condition names combined with and / or / not and parentheses (depth <= 4)
Fields come from a fixed allow-list. Values are short strings or ports from a restricted character set: no
wildcards, no regex, no templates, nothing that could be interpreted by a downstream converter as code.

Three independent pieces, so a bug in one is caught by another:
  build/emit  (to_yaml)  produces the text
  parse       (from_yaml) reads only what the emitter can write, anything else is refused
  check       validates a rule from scratch, sharing no code with the generators
"""
from __future__ import annotations

import hashlib
import re

TOP_FIELDS = {"event", "host", "user"}
DETAIL_FIELDS = {"Image", "CommandLine", "path", "TargetObject", "process", "query", "dest", "port", "target",
                 "account", "ip"}
FIELDS = TOP_FIELDS | DETAIL_FIELDS
MODIFIERS = {"contains", "startswith", "endswith"}
LEVELS = {"low", "medium", "high", "critical"}
STATUSES = {"experimental", "test"}
MAX_TEXT = 6000
MAX_SELECTIONS, MAX_KEYS, MAX_VALUES, MAX_COND, MAX_DEPTH = 6, 8, 20, 120, 4
MIN_VALUE, MAX_VALUE = 3, 200

_VALUE_OK = re.compile(r"^[A-Za-z0-9 _.:/\\=,+()\[\]@~%-]+$")
_TEXT_OK = re.compile(r"^[A-Za-z0-9 _.,:()/-]+$")
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
_ID = re.compile(r"^bh-[0-9a-f]{12}$")
_TAG = re.compile(r"^(attack\.t\d{4}(\.\d{3})?|bh\.ioc)$")
_TOKEN = re.compile(r"\s*(\(|\)|[a-z][a-z0-9_]*)")


class RuleError(ValueError):
    """A rule or rule text outside the supported subset."""


# ---- evaluation ------------------------------------------------------------------------------
def _field(ev: dict, name: str):
    if name in TOP_FIELDS:
        return ev.get(name)
    d = ev.get("details")
    return d.get(name) if isinstance(d, dict) else None


def _match_one(actual, mod: str | None, want) -> bool:
    if actual is None:
        return False
    a, w = str(actual).lower(), str(want).lower()
    if mod == "contains":
        return w in a
    if mod == "startswith":
        return a.startswith(w)
    if mod == "endswith":
        return a.endswith(w)
    return a == w


def _selection_hits(sel: dict, ev: dict) -> bool:
    for key, want in sel.items():
        parts = key.split("|")
        name, mods = parts[0], parts[1:]
        mod = mods[0] if mods and mods[0] in MODIFIERS else None
        need_all = "all" in mods
        actual = _field(ev, name)
        vals = want if isinstance(want, list) else [want]
        hits = [_match_one(actual, mod, v) for v in vals]
        if not (all(hits) if need_all else any(hits)):
            return False
    return True


def _parse_condition(text: str):
    """Tiny recursive-descent parser: or < and < not < ( ). Returns a nested tuple AST."""
    toks, pos = [], 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            if text[pos:].strip() == "":
                break
            raise RuleError("condition has an unsupported character")
        toks.append(m.group(1))
        pos = m.end()
    i = 0

    def peek():
        return toks[i] if i < len(toks) else None

    def take():
        nonlocal i
        i += 1
        return toks[i - 1]

    def expr(depth):
        if depth > MAX_DEPTH:
            raise RuleError("condition nested too deeply")
        left = term(depth)
        while peek() == "or":
            take()
            left = ("or", left, term(depth))
        return left

    def term(depth):
        left = factor(depth)
        while peek() == "and":
            take()
            left = ("and", left, factor(depth))
        return left

    def factor(depth):
        t = peek()
        if t == "not":
            take()
            return ("not", factor(depth))
        if t == "(":
            take()
            inner = expr(depth + 1)
            if peek() != ")":
                raise RuleError("unbalanced parentheses")
            take()
            return inner
        if t is None or t in ("and", "or", ")"):
            raise RuleError("condition is incomplete")
        take()
        return ("name", t)

    ast = expr(0)
    if i != len(toks):
        raise RuleError("condition has trailing tokens")
    return ast


def _eval(ast, results: dict) -> bool:
    kind = ast[0]
    if kind == "name":
        return results[ast[1]]
    if kind == "not":
        return not _eval(ast[1], results)
    a, b = _eval(ast[1], results), _eval(ast[2], results)
    return (a and b) if kind == "and" else (a or b)


def _names(ast):
    if ast[0] == "name":
        yield ast[1], True
    elif ast[0] == "not":
        for n, pos in _names(ast[1]):
            yield n, not pos
    else:
        yield from _names(ast[1])
        yield from _names(ast[2])


def matches(rule: dict, ev: dict) -> bool:
    """True if the rule fires on one event. Raises RuleError for a rule outside the subset (never guesses)."""
    problems = check(rule)
    if problems:
        raise RuleError(problems[0])
    det = rule["detection"]
    results = {n: _selection_hits(s, ev) for n, s in det.items() if n != "condition"}
    return _eval(_parse_condition(det["condition"]), results)


# ---- validation (independent of the builders) -------------------------------------------------
def _check_value(field: str, v) -> str | None:
    if field == "port":
        if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 65535:
            return "port must be an integer 1-65535"
        return None
    if not isinstance(v, str):
        return f"{field}: value must be text"
    if not MIN_VALUE <= len(v) <= MAX_VALUE:
        return f"{field}: value length must be {MIN_VALUE}-{MAX_VALUE}"
    if not _VALUE_OK.match(v):
        return f"{field}: value has characters outside the allowed set (no wildcards, quotes, regex or templates)"
    if not v.strip(" ./\\:_-"):
        return f"{field}: value carries no information"
    return None


def check(rule) -> list[str]:
    """Problems with a rule dict; an empty list means it is inside the supported subset."""
    out: list[str] = []
    if not isinstance(rule, dict):
        return ["rule must be a mapping"]
    allowed = ["title", "id", "status", "description", "tags", "logsource", "detection", "level"]
    if list(rule) != allowed:
        return [f"rule keys must be exactly {allowed} in that order"]
    for k, rx in (("title", _TEXT_OK), ("description", _TEXT_OK)):
        v = rule[k]
        if not isinstance(v, str) or not 3 <= len(v) <= (80 if k == "title" else 200) or not rx.match(v):
            out.append(f"{k} must be 3-{80 if k == 'title' else 200} plain characters")
    if not isinstance(rule["id"], str) or not _ID.match(rule["id"]):
        out.append("id must look like bh-<12 hex>")
    if rule["status"] not in STATUSES:
        out.append("status must be experimental or test")
    if rule["level"] not in LEVELS:
        out.append("level must be low, medium, high or critical")
    tags = rule["tags"]
    if not isinstance(tags, list) or not 1 <= len(tags) <= 6 or not all(isinstance(t, str) and _TAG.match(t) for t in tags):
        out.append("tags must be 1-6 attack.tNNNN[.NNN] or bh.ioc")
    if rule["logsource"] != {"product": "blueharness"}:
        out.append("logsource must be exactly product: blueharness")
    det = rule["detection"]
    if not isinstance(det, dict) or not det or list(det)[-1] != "condition":
        return out + ["detection must hold selections followed by condition"]
    sels = {k: v for k, v in det.items() if k != "condition"}
    if not 1 <= len(sels) <= MAX_SELECTIONS:
        out.append(f"detection needs 1-{MAX_SELECTIONS} selections")
    for name, sel in sels.items():
        if not _NAME.match(name) or name in ("and", "or", "not", "condition"):
            out.append(f"bad selection name {name!r}")
            continue
        if not isinstance(sel, dict) or not 1 <= len(sel) <= MAX_KEYS:
            out.append(f"selection {name} needs 1-{MAX_KEYS} fields")
            continue
        for key, want in sel.items():
            parts = str(key).split("|")
            field, mods = parts[0], parts[1:]
            if field not in FIELDS:
                out.append(f"field {field!r} is not allowed")
                continue
            if mods and (mods[0] not in MODIFIERS or mods[1:] not in ([], ["all"])):
                out.append(f"modifier {'|'.join(mods)!r} is not allowed")
                continue
            if field == "port" and mods:
                out.append("port takes no modifier")
                continue
            vals = want if isinstance(want, list) else [want]
            if not 1 <= len(vals) <= MAX_VALUES:
                out.append(f"{field}: 1-{MAX_VALUES} values")
                continue
            if "all" in mods and not isinstance(want, list):
                out.append(f"{field}: |all needs a list")
            for v in vals:
                msg = _check_value(field, v)
                if msg:
                    out.append(msg)
                    break
    cond = det["condition"]
    if not isinstance(cond, str) or not cond.strip() or len(cond) > MAX_COND:
        out.append("condition must be short text")
    else:
        try:
            ast = _parse_condition(cond)
            used = list(_names(ast))
            if {n for n, _ in used} != set(sels):
                out.append("condition must use every selection and only defined ones")
            if not any(pos for _, pos in used):
                out.append("condition needs at least one positive (non-negated) selection")
        except RuleError as exc:
            out.append(str(exc))
    return out


# ---- text form --------------------------------------------------------------------------------
def _q(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _scalar(v) -> str:
    return str(v) if isinstance(v, int) and not isinstance(v, bool) else _q(str(v))


def to_yaml(rule: dict) -> str:
    """Canonical text. Raises RuleError if the rule is not inside the subset."""
    problems = check(rule)
    if problems:
        raise RuleError(problems[0])
    L = [f"title: {_q(rule['title'])}", f"id: {_q(rule['id'])}", f"status: {_q(rule['status'])}",
         f"description: {_q(rule['description'])}", "tags:"]
    L += [f"  - {_q(t)}" for t in rule["tags"]]
    L += ["logsource:", "  product: 'blueharness'", "detection:"]
    for name, sel in rule["detection"].items():
        if name == "condition":
            continue
        L.append(f"  {name}:")
        for key, want in sel.items():
            if isinstance(want, list):
                L.append(f"    {key}:")
                L += [f"      - {_scalar(v)}" for v in want]
            else:
                L.append(f"    {key}: {_scalar(want)}")
    L += [f"  condition: {_q(rule['detection']['condition'])}", f"level: {_q(rule['level'])}"]
    return "\n".join(L) + "\n"


_SCALAR = re.compile(r"^(?:'((?:[^']|'')*)'|(-?\d+))$")


def _unscalar(text: str):
    m = _SCALAR.match(text)
    if not m:
        raise RuleError("unsupported value syntax")
    return m.group(2) and int(m.group(2)) if m.group(2) is not None else m.group(1).replace("''", "'")


def from_yaml(text: str) -> dict:
    """Parse text written by `to_yaml`. Anything else (comments, anchors, flow style, tabs, odd indents) is refused,
    and the result must round-trip to exactly the same text."""
    if not isinstance(text, str) or len(text) > MAX_TEXT or not text.endswith("\n") or text.endswith("\n\n"):
        raise RuleError("rule text is empty, too large or not newline-terminated")
    if any(ord(c) > 126 or (ord(c) < 32 and c != "\n") for c in text):
        raise RuleError("rule text must be plain ASCII")
    lines = text[:-1].split("\n")
    pos = 0

    def parse_block(indent: int):
        nonlocal pos
        if pos >= len(lines):
            raise RuleError("unexpected end of rule")
        if lines[pos].startswith(" " * indent + "- "):
            items = []
            while pos < len(lines) and lines[pos].startswith(" " * indent + "- "):
                items.append(_unscalar(lines[pos][indent + 2:]))
                pos += 1
            return items
        out = {}
        while pos < len(lines):
            line = lines[pos]
            cur = len(line) - len(line.lstrip(" "))
            if cur < indent:
                break
            if cur != indent:
                raise RuleError("bad indentation")
            body = line[indent:]
            if ": " in body:
                key, val = body.split(": ", 1)
                pos += 1
                out_val = _unscalar(val)
            elif body.endswith(":"):
                key = body[:-1]
                pos += 1
                out_val = parse_block(indent + 2)
            else:
                raise RuleError("line is not a key: value pair")
            if not key or key in out:
                raise RuleError("empty or duplicate key")
            out[key] = out_val
        return out

    rule = parse_block(0)
    if pos != len(lines):
        raise RuleError("trailing content")
    problems = check(rule)
    if problems:
        raise RuleError(problems[0])
    if to_yaml(rule) != text:
        raise RuleError("text is not in canonical form")
    return rule


def check_text(text) -> list[str]:
    try:
        from_yaml(text)
        return []
    except RuleError as exc:
        return [str(exc)]


# ---- builders (used by the intel agent and tests) ---------------------------------------------
def rule_id(*parts) -> str:
    return "bh-" + hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:12]


def build(title: str, description: str, tags: list, selections: dict, condition: str, level: str = "medium",
          ident: str | None = None) -> dict:
    """Assemble a rule dict. The result is validated by `check`; invalid input raises RuleError."""
    det = dict(selections)
    det["condition"] = condition
    rule = {"title": title, "id": ident or rule_id(title, repr(sorted(selections.items(), key=str)), condition),
            "status": "experimental", "description": description, "tags": list(tags),
            "logsource": {"product": "blueharness"}, "detection": det, "level": level}
    problems = check(rule)
    if problems:
        raise RuleError(problems[0])
    return rule
