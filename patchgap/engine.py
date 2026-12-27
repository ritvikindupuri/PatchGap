"""A small Sigma evaluation engine.

Supports field matches with equals, contains, startswith, endswith, re and all modifiers,
value lists (OR), list-of-maps selections (OR), and boolean conditions with and/or/not,
parentheses and "1 of x*" / "all of x*" / "them".
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any, Callable

Pred = Callable[[dict[str, Any]], bool]
SUPPORTED = {"contains", "startswith", "endswith", "re", "all", "cased"}


class RuleError(ValueError):
    pass


def _value_pred(value: Any, mods: list[str]) -> Callable[[Any], bool]:
    if value is None:
        return lambda v: v in (None, "")
    if isinstance(value, (int, float)) and not mods:
        return lambda v: v is not None and str(v) == str(value)
    s = str(value)
    if "re" in mods:
        try:
            rx = re.compile(s)
        except re.error as e:
            raise RuleError(f"Invalid regex {s!r}: {e}") from e
        return lambda v: v is not None and rx.search(str(v)) is not None
    cased = "cased" in mods
    needle = s if cased else s.lower()

    def norm(v: Any) -> str:
        t = str(v)
        return t if cased else t.lower()

    if "contains" in mods:
        return lambda v: v is not None and needle in norm(v)
    if "startswith" in mods:
        return lambda v: v is not None and norm(v).startswith(needle)
    if "endswith" in mods:
        return lambda v: v is not None and norm(v).endswith(needle)
    if "*" in needle or "?" in needle:
        return lambda v: v is not None and fnmatch.fnmatchcase(norm(v), needle)
    return lambda v: v is not None and norm(v) == needle


def _field_pred(key: str, values: Any) -> Pred:
    field, *mods = key.split("|")
    bad = [m for m in mods if m not in SUPPORTED]
    if bad:
        raise RuleError(f"Unsupported modifier {bad[0]}")
    vals = values if isinstance(values, list) else [values]
    if not vals:
        raise RuleError(f"Empty value list for {field}")
    preds = [_value_pred(v, [m for m in mods if m != "all"]) for v in vals]
    combine = all if "all" in mods else any
    return lambda e: combine(p(e.get(field)) for p in preds)


def _selection(sel: Any) -> Pred:
    if isinstance(sel, dict):
        if not sel:
            raise RuleError("Empty selection")
        preds = [_field_pred(k, v) for k, v in sel.items()]
        return lambda e: all(p(e) for p in preds)
    if isinstance(sel, list) and sel and all(isinstance(x, dict) for x in sel):
        preds = [_selection(x) for x in sel]
        return lambda e: any(p(e) for p in preds)
    raise RuleError("Selections must be field maps")


TOKEN = re.compile(r"\(|\)|[^\s()]+")


class CompiledRule:
    def __init__(self, sigma: dict[str, Any]) -> None:
        det = sigma.get("detection")
        if not isinstance(det, dict) or "condition" not in det:
            raise RuleError("Rule has no detection condition")
        self.category = (sigma.get("logsource") or {}).get("category", "")
        self.selections = {k: _selection(v) for k, v in det.items() if k != "condition"}
        cond = det["condition"]
        if not isinstance(cond, str):
            raise RuleError("Only a single condition string is supported")
        self._toks = TOKEN.findall(cond)
        self._i = 0
        self._root = self._or()
        if self._i != len(self._toks):
            raise RuleError(f"Unexpected token in condition: {self._toks[self._i]}")

    def _peek(self) -> str | None:
        return self._toks[self._i] if self._i < len(self._toks) else None

    def _next(self) -> str:
        t = self._peek()
        if t is None:
            raise RuleError("Unexpected end of condition")
        self._i += 1
        return t

    def _or(self) -> Pred:
        parts = [self._and()]
        while self._peek() == "or":
            self._next()
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else (lambda e: any(p(e) for p in parts))

    def _and(self) -> Pred:
        parts = [self._not()]
        while self._peek() == "and":
            self._next()
            parts.append(self._not())
        return parts[0] if len(parts) == 1 else (lambda e: all(p(e) for p in parts))

    def _not(self) -> Pred:
        if self._peek() == "not":
            self._next()
            p = self._not()
            return lambda e: not p(e)
        return self._atom()

    def _atom(self) -> Pred:
        t = self._next()
        if t == "(":
            p = self._or()
            if self._next() != ")":
                raise RuleError("Unbalanced parentheses")
            return p
        if t in ("1", "all") and self._peek() == "of":
            self._next()
            pat = self._next()
            names = list(self.selections) if pat == "them" else [n for n in self.selections if fnmatch.fnmatchcase(n, pat)]
            if not names:
                raise RuleError(f"No selections match {pat}")
            preds = [self.selections[n] for n in names]
            combine = any if t == "1" else all
            return lambda e: combine(p(e) for p in preds)
        if t not in self.selections:
            raise RuleError(f"Unknown selection {t}")
        return self.selections[t]

    def matches(self, event: dict[str, Any]) -> bool:
        cat = event.get("category")
        if cat and self.category and cat != self.category:
            return False
        return self._root(event)
