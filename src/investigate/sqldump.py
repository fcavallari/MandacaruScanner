"""Rows of a MySQL dump (``wp db export``, ``mysqldump``, phpMyAdmin's SQL export), read without a
database.

The scanner has no access to a target's database. A site owner or host can export it, and these
tools read the export: ``iter_rows(path)`` yields ``(table, columns, values)`` for every row of every
``INSERT`` statement, with column names from the statement's own column list or from the table's
``CREATE TABLE``. Values are ``str`` (MySQL string escapes undone), ``int`` / ``float``, ``bytes``
for hex and ``_binary`` literals, or None.

Read-only and streaming: one statement is held at a time (``mysqldump`` writes each extended
``INSERT`` on one line; a statement over several lines is gathered until its closing ``;`` outside a
string). The dump is hostile data; every regex here is linear.
"""
import re
from typing import Any, Dict, Iterator, List, Optional, Sequence, TextIO, Tuple, Union

Row = Tuple[str, List[str], List[Any]]

_CREATE_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?`?([^`\s(]{1,200})`?\s*\(", re.IGNORECASE)
_COLUMN_RE = re.compile(r"^\s*`([^`]{1,200})`\s", re.MULTILINE)
_INSERT_RE = re.compile(
    r"(?:INSERT|REPLACE)\s+(?:LOW_PRIORITY\s+|DELAYED\s+|HIGH_PRIORITY\s+)?(?:IGNORE\s+)?INTO\s+"
    r"`?([^`\s(]{1,200})`?\s*(?:\(([^)]{0,20000})\))?\s*VALUES\s*", re.IGNORECASE)
_STRING_BODY_RE = re.compile(r"[^'\\]*(?:(?:\\.|'')[^'\\]*)*", re.DOTALL)
_NUMBER_RE = re.compile(r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")
_HEX_RE = re.compile(r"0x([0-9A-Fa-f]*)|[xX]'([0-9A-Fa-f]*)'")
_INTRO_RE = re.compile(r"_[A-Za-z0-9]{1,30}\s*(?=')")  # _binary '...', _utf8mb4'...'
_WS_RE = re.compile(r"\s*")
_ESCAPES = {"0": "\0", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a"}
_ESCAPE_RE = re.compile(r"\\(.)|''", re.DOTALL)
_QUOTE_TOKEN_RE = re.compile(r"\\.|'", re.DOTALL)


class DumpError(ValueError):
    pass


def unescape(body: str) -> str:
    """A MySQL string literal's body with its escapes undone (``\\n``, ``\\'``, ``''`` ...)."""
    if "\\" not in body and "''" not in body:
        return body
    return _ESCAPE_RE.sub(lambda m: "'" if m.group(1) is None else _ESCAPES.get(m.group(1), m.group(1)), body)


def _quote_state(line: str, in_string: bool) -> bool:
    """Whether a string literal is still open at the end of ``line``."""
    for token in _QUOTE_TOKEN_RE.finditer(line):
        if token.group(0) == "'":
            in_string = not in_string
        # a backslash escape only means something inside a string; outside one it is skipped too
    return in_string


def iter_statements(handle: TextIO) -> Iterator[str]:
    """Complete SQL statements from an open text file (comments outside statements dropped)."""
    parts: List[str] = []
    in_string = False
    for line in handle:
        if not parts and not in_string:
            bare = line.lstrip()
            if not bare or bare.startswith("--") or bare.startswith("#"):
                continue
        parts.append(line)
        in_string = _quote_state(line, in_string)
        if not in_string and line.rstrip().endswith(";"):
            yield "".join(parts)
            parts = []
    if parts:
        yield "".join(parts)


def parse_create(statement: str) -> Optional[Tuple[str, List[str]]]:
    match = _CREATE_RE.match(statement.lstrip())
    if match is None:
        return None
    body = statement[match.end():]
    return match.group(1), [c for c in _COLUMN_RE.findall(body)]


def _value(statement: str, pos: int) -> Tuple[Any, int]:
    intro = _INTRO_RE.match(statement, pos)
    binary = False
    if intro is not None:
        binary = intro.group(0).lower().startswith("_binary")
        pos = intro.end()
    char = statement[pos:pos + 1]
    if char == "'":
        body = _STRING_BODY_RE.match(statement, pos + 1)
        end = body.end()
        if statement[end:end + 1] != "'":
            raise DumpError("unterminated string at {}".format(pos))
        text = unescape(body.group(0))
        return (text.encode("utf-8", "surrogatepass") if binary else text), end + 1
    upper = statement[pos:pos + 4].upper()
    if upper == "NULL":
        return None, pos + 4
    hexed = _HEX_RE.match(statement, pos)
    if hexed is not None:
        digits = hexed.group(1) if hexed.group(1) is not None else hexed.group(2)
        try:
            return bytes.fromhex(digits if len(digits) % 2 == 0 else "0" + digits), hexed.end()
        except ValueError:
            raise DumpError("bad hex literal at {}".format(pos))
    number = _NUMBER_RE.match(statement, pos)
    if number is not None:
        token = number.group(0)
        try:
            value = int(token)  # type: Union[int, float]
        except ValueError:
            value = float(token)
        return value, number.end()
    if upper.startswith("TRUE"):
        return 1, pos + 4
    if statement[pos:pos + 5].upper() == "FALSE":
        return 0, pos + 5
    raise DumpError("unexpected value at {}: {!r}".format(pos, statement[pos:pos + 20]))


def _skip_ws(statement: str, pos: int) -> int:
    return _WS_RE.match(statement, pos).end()


def parse_insert(statement: str) -> Optional[Tuple[str, Optional[List[str]], Iterator[List[Any]]]]:
    """``(table, columns or None, rows)`` for an INSERT / REPLACE statement, else None."""
    match = _INSERT_RE.match(statement.lstrip())
    if match is None:
        return None
    offset = len(statement) - len(statement.lstrip())
    columns = [c.strip().strip("`") for c in match.group(2).split(",")] if match.group(2) else None

    def rows() -> Iterator[List[Any]]:
        pos = offset + match.end()
        while True:
            pos = _skip_ws(statement, pos)
            if statement[pos:pos + 1] != "(":
                return
            pos += 1
            values: List[Any] = []
            while True:
                pos = _skip_ws(statement, pos)
                if statement[pos:pos + 1] == ")":
                    pos += 1
                    break
                value, pos = _value(statement, pos)
                values.append(value)
                pos = _skip_ws(statement, pos)
                if statement[pos:pos + 1] == ",":
                    pos += 1
                elif statement[pos:pos + 1] != ")":
                    raise DumpError("expected , or ) at {}".format(pos))
            yield values
            pos = _skip_ws(statement, pos)
            if statement[pos:pos + 1] != ",":
                return
            pos += 1

    return match.group(1), columns, rows()


def iter_rows(path: str, tables: Optional[Sequence[str]] = None) -> Iterator[Row]:
    """Every row of the dump at ``path``: ``(table, columns, values)``. ``tables`` limits it to those
    tables (exact names). Statements that are neither CREATE TABLE nor INSERT are skipped."""
    known: Dict[str, List[str]] = {}
    wanted = set(tables) if tables else None
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
        for statement in iter_statements(handle):
            head = statement.lstrip()[:30].upper()
            if head.startswith("CREATE"):
                created = parse_create(statement)
                if created is not None:
                    known[created[0]] = created[1]
                continue
            if not (head.startswith("INSERT") or head.startswith("REPLACE")):
                continue
            parsed = parse_insert(statement)
            if parsed is None:
                continue
            table, columns, rows = parsed
            if wanted is not None and table not in wanted:
                continue
            for values in rows:
                names = columns or known.get(table) or []
                if len(names) != len(values):
                    names = list(names[:len(values)]) + ["c{}".format(i) for i in range(len(names), len(values))]
                yield table, names, values
