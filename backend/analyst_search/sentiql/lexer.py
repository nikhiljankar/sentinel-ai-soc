"""Bounded tokenizer for SentiQL v0.1."""

import json
import re
from dataclasses import dataclass

MAX_QUERY_BYTES = 4096
MAX_TOKENS = 256

_SCAN = re.compile(
    r'(?P<space>\s+)|(?P<string>"(?:[^"\\\x00-\x1f]|\\[^\r\n])*")'
    r'|(?P<duration>[0-9]+[smhd](?![A-Za-z0-9_.]))'
    r'|(?P<number>-?[0-9]+(?:\.[0-9]+)?)'
    r'|(?P<word>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)'
    r'|(?P<op>==|!=|>=|<=|>|<|=)|(?P<symbol>[|(),])'
)
_KEYWORDS = {"where", "project", "sort", "by", "take", "ago", "asc", "desc", "count", "summarize"}


@dataclass(frozen=True)
class Token:
    kind: str
    value: str | bool
    line: int
    column: int


class QueryError(ValueError):
    def __init__(self, message, token):
        super().__init__(f"{message} (line {token.line}, column {token.column})")


def lex(source):
    if len(source.encode("utf-8", errors="surrogatepass")) > MAX_QUERY_BYTES:
        raise QueryError("Query exceeds 4096 bytes", Token("eof", "", 1, 1))
    tokens = []
    offset, line, column = 0, 1, 1
    while offset < len(source):
        match = _SCAN.match(source, offset)
        if not match:
            message = "Malformed string literal" if source[offset] == '"' else "Unexpected character"
            raise QueryError(message, Token("invalid", "", line, column))
        kind, value = match.lastgroup, match.group()
        if kind == "string":
            try:
                value = json.loads(value)
                if len(value) > 320:
                    raise ValueError
                value.encode("utf-8")
            except (ValueError, UnicodeError) as exc:
                raise QueryError("Invalid or oversized string literal", Token(kind, "", line, column)) from exc
        elif kind in ("number", "duration") and len(value) > 16:
            raise QueryError("Numeric literal is too long", Token(kind, "", line, column))
        elif kind == "word":
            lowered = value.lower()
            if lowered in ("true", "false"):
                kind, value = "boolean", lowered == "true"
            elif lowered in _KEYWORDS:
                kind = lowered
        elif kind == "symbol":
            kind = value
        if kind != "space":
            token = Token(kind, value, line, column)
            if len(tokens) >= MAX_TOKENS:
                raise QueryError("Query exceeds the token limit", token)
            tokens.append(token)
        text = match.group()
        breaks = text.count("\n")
        line += breaks
        column = len(text.rsplit("\n", 1)[-1]) + 1 if breaks else column + len(text)
        offset = match.end()
    return (*tokens, Token("eof", "", line, column))
