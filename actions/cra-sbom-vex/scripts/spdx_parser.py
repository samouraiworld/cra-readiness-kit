"""Zero-dependency recursive-descent SPDX 2.2/3.0 license expression parser & policy evaluator.

Operator precedence (highest to lowest):
  1. '+' (or-later suffix on simple license ID)
  2. 'WITH' (license exception binding)
  3. 'AND' (conjunction)
  4. 'OR'  (disjunction)
Parentheses override precedence.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

MAX_TOKENS = 512
MAX_DEPTH = 64

_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<LPAREN>\()
      | (?P<RPAREN>\))
      | (?P<WORD>[A-Za-z0-9._+:-]+)
    )
    """,
    re.VERBOSE,
)

# SPDX Annex D grammar: idstring = 1*(ALPHA / DIGIT / "-" / ".")
_IDSTRING_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")
_LICENSE_REF_RE = re.compile(r"^(?:DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$")
_EXCEPTION_REF_RE = re.compile(
    r"^(?:DocumentRef-[A-Za-z0-9.-]+:)?(?:AdditionRef|LicenseRef)-[A-Za-z0-9.-]+$"
)


class SpdxParseError(ValueError):
    """Raised on malformed SPDX license expression syntax."""


@dataclass(frozen=True)
class LicenseAtom:
    """Atomic SPDX policy unit: license ID (optional '+') with optional WITH exception."""

    license_id: str
    or_later: bool = False
    exception_id: str | None = None

    def canonical(self) -> str:
        base = f"{self.license_id}+" if self.or_later else self.license_id
        if self.exception_id is not None:
            return f"{base} WITH {self.exception_id}"
        return base


@dataclass(frozen=True)
class BinaryOp:
    """SPDX binary operator node (AND / OR)."""

    op: str
    left: SpdxNode
    right: SpdxNode


SpdxNode = LicenseAtom | BinaryOp


class SpdxCatalog:
    """Vendored SPDX license and exception catalog for case-insensitive canonical normalization."""

    def __init__(
        self,
        *,
        licenses: set[str],
        exceptions: set[str],
        version: str,
        deprecated_licenses: set[str] | None = None,
        deprecated_exceptions: set[str] | None = None,
    ) -> None:
        self.version = version
        self._licenses_by_lower = {item.lower(): item for item in licenses}
        self._exceptions_by_lower = {item.lower(): item for item in exceptions}
        self._deprecated_licenses = {item.lower() for item in (deprecated_licenses or set())}
        self._deprecated_exceptions = {item.lower() for item in (deprecated_exceptions or set())}

    @classmethod
    def load_default(cls) -> SpdxCatalog:
        data_path = Path(__file__).resolve().parent.parent / "data" / "spdx-licenses.json"
        raw = json.loads(data_path.read_text(encoding="utf-8"))
        return cls(
            licenses=set(raw["licenses"]),
            exceptions=set(raw["exceptions"]),
            version=str(raw["spdx_list_version"]),
            deprecated_licenses=set(raw.get("deprecated_licenses", [])),
            deprecated_exceptions=set(raw.get("deprecated_exceptions", [])),
        )

    def normalize_license(self, raw_id: str) -> tuple[str, bool]:
        """Return (canonical_id, is_known_spdx_or_ref)."""
        if _LICENSE_REF_RE.match(raw_id):
            return raw_id, True
        found = self._licenses_by_lower.get(raw_id.lower())
        if found is not None:
            return found, True
        return raw_id, False

    def normalize_exception(self, raw_id: str) -> tuple[str, bool]:
        if _EXCEPTION_REF_RE.match(raw_id):
            return raw_id, True
        found = self._exceptions_by_lower.get(raw_id.lower())
        if found is not None:
            return found, True
        return raw_id, False

    def is_deprecated_license(self, lic_id: str) -> bool:
        return lic_id.lower() in self._deprecated_licenses


def _tokenize(expr: str) -> list[tuple[str, str]]:
    pos = 0
    tokens: list[tuple[str, str]] = []
    n = len(expr)
    while pos < n:
        match = _TOKEN_RE.match(expr, pos)
        if match is None:
            if expr[pos:].strip() == "":
                break
            raise SpdxParseError(f"Unexpected token at offset {pos}: {expr[pos : pos + 20]!r}")
        pos = match.end()
        if len(tokens) >= MAX_TOKENS:
            raise SpdxParseError(f"SPDX expression exceeds maximum token limit ({MAX_TOKENS}).")
        if match.group("LPAREN"):
            tokens.append(("LPAREN", "("))
        elif match.group("RPAREN"):
            tokens.append(("RPAREN", ")"))
        else:
            word = match.group("WORD")
            upper = word.upper()
            if upper in {"AND", "OR", "WITH"}:
                tokens.append((upper, upper))
            else:
                tokens.append(("ID", word))
    return tokens


def _validate_license_token(raw_id: str) -> tuple[str, bool]:
    """Validate license-position token grammar and split optional single trailing '+'."""
    if raw_id.upper() in {"NONE", "NOASSERTION"}:
        raise SpdxParseError(f"{raw_id.upper()} is only valid as a standalone SPDX expression.")

    if ":" in raw_id:
        if not _LICENSE_REF_RE.match(raw_id):
            raise SpdxParseError(f"Malformed SPDX document/license reference: {raw_id!r}.")
        return raw_id, False

    if raw_id.startswith("LicenseRef-"):
        if not _LICENSE_REF_RE.match(raw_id):
            raise SpdxParseError(f"Malformed SPDX LicenseRef identifier: {raw_id!r}.")
        return raw_id, False

    if raw_id.startswith(("DocumentRef-", "AdditionRef-")):
        raise SpdxParseError(f"Invalid reference in license position: {raw_id!r}.")

    or_later = False
    base = raw_id
    if base.endswith("+"):
        or_later = True
        base = base[:-1]
    if "+" in base or not _IDSTRING_RE.match(base):
        raise SpdxParseError(f"Malformed SPDX license identifier: {raw_id!r}.")
    return base, or_later


def _validate_exception_token(raw_exc: str) -> str:
    """Validate exception-position token grammar."""
    if raw_exc.upper() in {"NONE", "NOASSERTION"}:
        raise SpdxParseError(f"{raw_exc.upper()} is not a valid SPDX exception identifier.")
    if "+" in raw_exc:
        raise SpdxParseError(f"'+' is not permitted on SPDX exception identifier: {raw_exc!r}.")
    if ":" in raw_exc or raw_exc.startswith(("AdditionRef-", "LicenseRef-", "DocumentRef-")):
        if not _EXCEPTION_REF_RE.match(raw_exc):
            raise SpdxParseError(f"Malformed SPDX exception reference: {raw_exc!r}.")
        return raw_exc
    if not _IDSTRING_RE.match(raw_exc):
        raise SpdxParseError(f"Malformed SPDX exception identifier: {raw_exc!r}.")
    return raw_exc


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]], catalog: SpdxCatalog) -> None:
        self._tokens = tokens
        self._pos = 0
        self._catalog = catalog
        self._depth = 0

    def _peek(self) -> tuple[str, str] | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _consume(self, expected: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise SpdxParseError("Unexpected end of SPDX expression.")
        if expected is not None and tok[0] != expected:
            raise SpdxParseError(f"Expected {expected}, got {tok[0]} ({tok[1]!r}).")
        self._pos += 1
        return tok

    def parse(self) -> SpdxNode:
        if not self._tokens:
            raise SpdxParseError("Empty SPDX expression.")
        # SPDX allows NONE / NOASSERTION strictly as standalone expressions.
        if len(self._tokens) == 1 and self._tokens[0][0] == "ID":
            upper = self._tokens[0][1].upper()
            if upper in {"NONE", "NOASSERTION"}:
                self._pos = 1
                return LicenseAtom(license_id=upper)
        node = self._parse_or()
        if self._peek() is not None:
            raise SpdxParseError(f"Unexpected trailing token: {self._peek()!r}")
        return node

    def _parse_or(self) -> SpdxNode:
        node = self._parse_and()
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume("OR")
            right = self._parse_and()
            node = BinaryOp("OR", node, right)
        return node

    def _parse_and(self) -> SpdxNode:
        node = self._parse_primary()
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume("AND")
            right = self._parse_primary()
            node = BinaryOp("AND", node, right)
        return node

    def _parse_primary(self) -> SpdxNode:
        tok = self._peek()
        if tok is None:
            raise SpdxParseError("Unexpected end of SPDX expression.")
        if tok[0] == "LPAREN":
            self._depth += 1
            if self._depth > MAX_DEPTH:
                raise SpdxParseError(
                    f"SPDX expression exceeds maximum nesting depth ({MAX_DEPTH})."
                )
            self._consume("LPAREN")
            inner = self._parse_or()
            self._consume("RPAREN")
            self._depth -= 1
            return inner
        if tok[0] != "ID":
            raise SpdxParseError(f"Expected license identifier, got {tok[1]!r}.")
        _, raw_id = self._consume("ID")
        base_id, or_later = _validate_license_token(raw_id)
        canonical_id, _ = self._catalog.normalize_license(base_id)

        exception_id: str | None = None
        if (next_tok := self._peek()) is not None and next_tok[0] == "WITH":
            self._consume("WITH")
            _, raw_exc = self._consume("ID")
            valid_exc = _validate_exception_token(raw_exc)
            canonical_exc, _ = self._catalog.normalize_exception(valid_exc)
            exception_id = canonical_exc

        return LicenseAtom(license_id=canonical_id, or_later=or_later, exception_id=exception_id)


def parse_spdx_expression(expr: str, catalog: SpdxCatalog | None = None) -> SpdxNode:
    """Parse an SPDX expression into an AST respecting exact operator precedence."""
    cat = catalog or SpdxCatalog.load_default()
    try:
        return _Parser(_tokenize(expr), cat).parse()
    except RecursionError as exc:
        raise SpdxParseError("SPDX expression exceeds parser recursion limit.") from exc


def parse_atomic_spdx_unit(unit: str, catalog: SpdxCatalog) -> LicenseAtom:
    """Parse and validate a single atomic SPDX unit (no AND/OR) against the SPDX catalog."""
    node = parse_spdx_expression(unit, catalog)
    if not isinstance(node, LicenseAtom):
        raise SpdxParseError(f"Policy spdx_unit must be a single atomic unit, got {unit!r}.")
    if node.license_id in {"NONE", "NOASSERTION"}:
        raise SpdxParseError(f"{node.license_id} cannot be used as a policy spdx_unit.")
    _, lic_known = catalog.normalize_license(node.license_id)
    if not lic_known:
        raise SpdxParseError(f"Unknown SPDX license in policy spdx_unit: {node.license_id!r}.")
    if node.exception_id is not None:
        _, exc_known = catalog.normalize_exception(node.exception_id)
        if not exc_known:
            raise SpdxParseError(
                f"Unknown SPDX exception in policy spdx_unit: {node.exception_id!r}."
            )
    return node


@dataclass(frozen=True)
class PolicyEvalResult:
    """Evaluation result for an SPDX expression against allow/deny/exception rules."""

    allowed: bool
    warnings: tuple[str, ...]
    denied_units: tuple[str, ...]
    unknown_units: tuple[str, ...]


def evaluate_spdx_policy(
    node: SpdxNode,
    *,
    allowed_spdx: set[str],
    denied_spdx: set[str],
    catalog: SpdxCatalog,
    exempted_units: set[str] | None = None,
) -> PolicyEvalResult:
    """Evaluate parsed SPDX AST. Deny overrides allow for any single unit."""
    allow_lower = {s.lower() for s in allowed_spdx}
    deny_lower = {s.lower() for s in denied_spdx}
    exempt_lower = {s.lower() for s in (exempted_units or set())}

    def _eval(cur: SpdxNode) -> PolicyEvalResult:
        if isinstance(cur, LicenseAtom):
            unit = cur.canonical()
            unit_l = unit.lower()
            if cur.license_id in {"NONE", "NOASSERTION"}:
                return PolicyEvalResult(False, (), (), (unit,))
            if unit_l in exempt_lower:
                return PolicyEvalResult(True, (), (), ())
            # Explicit deny on exact unit or base license overrides allowlist
            if unit_l in deny_lower or (
                cur.exception_id is None and cur.license_id.lower() in deny_lower
            ):
                return PolicyEvalResult(False, (), (unit,), ())

            _, lic_known = catalog.normalize_license(cur.license_id)
            exc_known = True
            if cur.exception_id is not None:
                _, exc_known = catalog.normalize_exception(cur.exception_id)
            if not lic_known or not exc_known:
                return PolicyEvalResult(False, (), (), (unit,))

            if unit_l in allow_lower:
                return PolicyEvalResult(True, (), (), ())
            return PolicyEvalResult(False, (), (unit,), ())

        left_res = _eval(cur.left)
        right_res = _eval(cur.right)
        if cur.op == "AND":
            return PolicyEvalResult(
                allowed=left_res.allowed and right_res.allowed,
                warnings=left_res.warnings + right_res.warnings,
                denied_units=left_res.denied_units + right_res.denied_units,
                unknown_units=left_res.unknown_units + right_res.unknown_units,
            )
        # OR semantics: passes if at least one branch satisfies policy
        if left_res.allowed or right_res.allowed:
            extra_warnings: list[str] = list(left_res.warnings) + list(right_res.warnings)
            if left_res.allowed and right_res.unknown_units:
                unk_r = ", ".join(right_res.unknown_units)
                extra_warnings.append(f"Unused OR branch has unknown license: {unk_r}")
            if right_res.allowed and left_res.unknown_units:
                unk_l = ", ".join(left_res.unknown_units)
                extra_warnings.append(f"Unused OR branch has unknown license: {unk_l}")
            return PolicyEvalResult(True, tuple(extra_warnings), (), ())
        return PolicyEvalResult(
            allowed=False,
            warnings=left_res.warnings + right_res.warnings,
            denied_units=left_res.denied_units + right_res.denied_units,
            unknown_units=left_res.unknown_units + right_res.unknown_units,
        )

    return _eval(node)
