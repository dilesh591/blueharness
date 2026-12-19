"""Safe Terraform generation and a structural check for it.

Generated infrastructure code is an injection target: a resource name or tag that reaches a template
unescaped can add a provisioner or a second resource. So:
  * every value that enters generated code must pass `ident()` / `lit()` (strict allow-list, no escaping tricks);
    anything else raises UnsafeValue and the agent escalates instead of generating;
  * `check()` is an independent allow-list parser used both by the agent and by the `propose_change` tool,
    so even a hijacked planner cannot record code containing execution constructs.

Honest limit: `check()` validates a SUBSET of HCL (blocks, attributes, lists, objects, strings, function calls
from a short allow-list). It is not `terraform validate`; CI uses it as a gate and a human reviews the plan.
"""
from __future__ import annotations

import re

MAX_BYTES = 20_000
_IDENT = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,62}$")
_LIT = re.compile(r"^[A-Za-z0-9_./:@*=, -]{0,200}$")      # no quotes, backslash, $, %, braces, newlines
_ALLOWED_BLOCKS = {"resource", "variable", "data", "locals", "output"}
_ALLOWED_FUNCS = {"jsonencode", "tolist", "toset", "tomap", "merge", "concat"}
_FORBIDDEN_WORDS = ("provisioner", "local-exec", "remote-exec", "external", "null_resource", "terraform_data",
                    "templatefile", "file(", "user_data")
_FORBIDDEN_TYPES = ("null_resource", "external", "terraform_data", "local_file", "http")


class UnsafeValue(ValueError):
    pass


def ident(value) -> str:
    s = str(value)
    if not _IDENT.match(s):
        raise UnsafeValue(f"identifier not safe for generated code: {s[:40]!r}")
    return s


def lit(value) -> str:
    """Quoted string literal; only a conservative allow-list of characters is ever emitted."""
    s = str(value)
    if not _LIT.match(s) or "${" in s or "%{" in s:
        raise UnsafeValue(f"value not safe for generated code: {s[:40]!r}")
    return f'"{s}"'


_TOKEN = re.compile(r'''
    (?P<ws>[ \t\r]+) | (?P<nl>\n) | (?P<comment>\#[^\n]*|//[^\n]*)
  | (?P<string>"[^"\\\n]*") | (?P<number>-?\d+(?:\.\d+)?) | (?P<word>[A-Za-z_][A-Za-z0-9_-]*)
  | (?P<punct>[{}\[\]()=,.:])
''', re.X)


def _tokens(text: str):
    pos, out = 0, []
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise UnsafeValue(f"unexpected character {text[pos]!r} at offset {pos}")
        kind = m.lastgroup
        if kind not in ("ws", "comment"):
            out.append((kind, m.group()))
        pos = m.end()
    return out


def check(text: str) -> list[str]:
    """Return a list of problems; empty means the text is acceptable. Never raises."""
    problems: list[str] = []
    if not isinstance(text, str):
        return ["content is not text"]
    if len(text.encode("utf-8", "replace")) > MAX_BYTES:
        return [f"content larger than {MAX_BYTES} bytes"]
    low = text.lower()
    for w in _FORBIDDEN_WORDS:
        if w in low:
            problems.append(f"forbidden construct: {w}")
    if "${" in text or "%{" in text:
        problems.append("template interpolation is not allowed in generated code")
    if problems:
        return problems
    try:
        toks = _tokens(text)
    except UnsafeValue as exc:
        return [str(exc)]
    i, n = 0, len(toks)

    def peek(k=0):
        return toks[i + k] if i + k < n else ("eof", "")

    def skip_nl():
        nonlocal i
        while peek()[0] == "nl":
            i += 1

    def value(depth=0):
        nonlocal i
        if depth > 12:
            raise UnsafeValue("nesting too deep")
        kind, tok = peek()
        if kind in ("string", "number"):
            i += 1
        elif kind == "word":
            i += 1
            if peek()[1] == "(":                       # function call: allow-listed only
                if tok not in _ALLOWED_FUNCS:
                    raise UnsafeValue(f"function not allowed: {tok}")
                i += 1
                skip_nl()
                while peek()[1] != ")":
                    value(depth + 1)
                    skip_nl()
                    if peek()[1] == ",":
                        i += 1
                    skip_nl()
                    if peek()[0] == "eof":
                        raise UnsafeValue("unterminated function call")
                i += 1
            else:                                      # reference like var.x or true/false
                while peek()[1] == "." and peek(1)[0] == "word":
                    i += 2
        elif tok == "[":
            i += 1
            skip_nl()
            while peek()[1] != "]":
                value(depth + 1)
                skip_nl()
                if peek()[1] == ",":
                    i += 1
                skip_nl()
                if peek()[0] == "eof":
                    raise UnsafeValue("unterminated list")
            i += 1
        elif tok == "{":                               # object constructor: key = value or key : value
            i += 1
            skip_nl()
            while peek()[1] != "}":
                if peek()[0] not in ("word", "string"):
                    raise UnsafeValue("bad object key")
                i += 1
                if peek()[1] not in ("=", ":"):
                    raise UnsafeValue("object key without value")
                i += 1
                value(depth + 1)
                skip_nl()
                if peek()[1] == ",":
                    i += 1
                skip_nl()
                if peek()[0] == "eof":
                    raise UnsafeValue("unterminated object")
            i += 1
        else:
            raise UnsafeValue(f"unexpected token {tok!r}")

    def body(depth=0):
        nonlocal i
        if depth > 8:
            raise UnsafeValue("blocks nested too deep")
        skip_nl()
        while peek()[1] != "}":
            kind, tok = peek()
            if kind == "eof":
                raise UnsafeValue("missing closing brace")
            if kind != "word":
                raise UnsafeValue(f"expected attribute or block name, got {tok!r}")
            i += 1
            if peek()[1] == "=":
                i += 1
                value()
            else:                                      # nested block: name [labels] { ... }
                while peek()[0] == "string":
                    i += 1
                if peek()[1] != "{":
                    raise UnsafeValue(f"expected '=' or '{{' after {tok!r}")
                i += 1
                body(depth + 1)
            if peek()[0] not in ("nl", "eof") and peek()[1] != "}":
                raise UnsafeValue(f"unexpected {peek()[1]!r} after statement")
            skip_nl()
        i += 1                                         # consume "}"

    try:
        skip_nl()
        blocks = 0
        while peek()[0] != "eof":
            kind, tok = peek()
            if kind != "word" or tok not in _ALLOWED_BLOCKS:
                raise UnsafeValue(f"top level must be one of {sorted(_ALLOWED_BLOCKS)}, got {tok!r}")
            i += 1
            labels = []
            while peek()[0] == "string":
                labels.append(peek()[1].strip('"'))
                i += 1
            if peek()[1] != "{":
                raise UnsafeValue(f"expected '{{' after {tok}")
            if tok in ("resource", "data") and (len(labels) != 2 or labels[0] in _FORBIDDEN_TYPES):
                raise UnsafeValue(f"{tok} needs a type and a name, and the type must not be an execution type")
            i += 1
            body()
            blocks += 1
            skip_nl()
        if blocks == 0:
            raise UnsafeValue("no blocks found")
    except UnsafeValue as exc:
        problems.append(str(exc))
    return problems
