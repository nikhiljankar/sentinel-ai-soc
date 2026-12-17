"""Parse bounded pipeline syntax into a typed abstract syntax tree."""

from dataclasses import dataclass

from backend.analyst_search.sentiql.lexer import QueryError, Token, lex

MAX_OPERATIONS = 13


@dataclass(frozen=True)
class RelativeTime:
    operator: Token
    duration: Token


@dataclass(frozen=True)
class Where:
    field: Token
    comparison: Token
    value: Token | RelativeTime


@dataclass(frozen=True)
class Project:
    fields: tuple[Token, ...]


@dataclass(frozen=True)
class Sort:
    field: Token
    direction: str


@dataclass(frozen=True)
class Take:
    count: Token


@dataclass(frozen=True)
class Bin:
    field: Token
    interval: Token
    timezone: Token | None
    calendar: bool


@dataclass(frozen=True)
class Aggregate:
    alias: Token
    groups: tuple[Token | Bin, ...]


@dataclass(frozen=True)
class Pipeline:
    dataset: Token
    operations: tuple[Where | Project | Sort | Take | Aggregate, ...]


class Parser:
    def __init__(self, tokens):
        self.tokens = iter(tokens)
        self.current = next(self.tokens)

    def consume(self, kind, expectation):
        token = self.current
        if token.kind != kind:
            raise QueryError(f"Expected {expectation}", token)
        self.current = next(self.tokens)
        return token

    def identifier(self, expectation):
        kind = "count" if self.current.kind == "count" else "word"
        return self.consume(kind, expectation)

    def where(self):
        field = self.identifier("a filter field")
        comparison = self.consume("op", "a comparison")
        kind = self.current.kind
        if kind == "ago":
            operator = self.consume("ago", "ago")
            self.consume("(", "(")
            duration = self.consume("duration", "a duration such as 24h")
            self.consume(")", ")")
            value = RelativeTime(operator, duration)
        elif kind in ("string", "number", "boolean"):
            value = self.consume(kind, "a literal")
        else:
            raise QueryError("Expected a literal or ago(duration)", self.current)
        return Where(field, comparison, value)

    def project(self):
        fields = [self.consume("word", "a projection field")]
        while self.current.kind == ",":
            self.consume(",", ",")
            fields.append(self.consume("word", "a projection field"))
        return Project(tuple(fields))

    def sort(self):
        self.consume("by", "by")
        field = self.identifier("a sort field")
        direction = "desc"
        if self.current.kind in ("asc", "desc"):
            direction = self.consume(self.current.kind, "a sort direction").kind
        return Sort(field, direction)

    def group(self):
        name = self.consume("word", "a grouping field or time bin")
        function = name.value.lower()
        if function not in ("bin", "calendar_bin") or self.current.kind != "(":
            return name
        calendar = function == "calendar_bin"
        self.consume("(", "(")
        field = self.consume("word", "a timestamp field")
        self.consume(",", ",")
        interval = self.consume("word" if calendar else "duration", "a calendar unit" if calendar else "a duration")
        timezone = None
        if self.current.kind == ",":
            self.consume(",", ",")
            timezone = self.consume("string", "an IANA timezone string")
        self.consume(")", ")")
        return Bin(field, interval, timezone, calendar)

    def summarize(self):
        token = self.identifier("count() or an aggregation alias")
        if self.current.kind == "op" and self.current.value == "=":
            alias = token
            self.consume("op", "=")
            self.consume("count", "count()")
        elif token.kind == "count":
            alias = Token("word", "Count", token.line, token.column)
        else:
            raise QueryError("Expected an alias followed by = count()", self.current)
        self.consume("(", "(")
        self.consume(")", ")")
        groups = []
        if self.current.kind == "by":
            self.consume("by", "by")
            groups.append(self.group())
            while self.current.kind == ",":
                self.consume(",", ",")
                groups.append(self.group())
        return Aggregate(alias, tuple(groups))

    def parse(self):
        dataset = self.consume("word", "a dataset")
        operations = []
        handlers = {"where": self.where, "sort": self.sort, "project": self.project,
                    "take": lambda: Take(self.consume("number", "an integer limit")),
                    "count": lambda: Aggregate(Token("word", "Count", command.line, command.column), ()),
                    "summarize": self.summarize}
        while self.current.kind != "eof":
            self.consume("|", "|")
            command = self.current
            if len(operations) >= MAX_OPERATIONS:
                raise QueryError("Query exceeds the pipeline limit", command)
            handler = handlers.get(command.kind)
            if handler is None:
                raise QueryError("Unsupported pipeline operation", command)
            self.consume(command.kind, "a pipeline operation")
            operations.append(handler())
        return Pipeline(dataset, tuple(operations))


def parse(source):
    return Parser(lex(source)).parse()
