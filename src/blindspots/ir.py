"""A small intermediate representation (IR) for Sigma detection logic, and its evaluator.

pySigma parses a rule into condition trees whose leaves are field/value
comparisons. They are compiled once into tuples that are fast to evaluate and
easy to rewrite:

    ("and", [n, ...])  ("or", [n, ...])  ("not", n)  ("true",)  ("false",)
    ("str", field, mode, literal, cased)   mode: eq | prefix | suffix | contains
    ("glob", field, regex)                 any other wildcard pattern (anchored)
    ("re", field, regex)                   |re value, unanchored search
    ("cidr", field, network)               |cidr value
    ("num", field, number)                 integer comparison
    ("cmp", field, op, number)             |lt |lte |gt |gte
    ("null", field)                        field absent or empty
    ("exists", field, bool)                |exists
    ("fieldref", field, other)             |fieldref: equal to another field
    ("kw", node)                           keyword: node tried on every string field

Matching follows the Sigma specification as the common backends implement it:
strings compare case-insensitively unless cased, a field the event lacks never
matches a value, and |re searches anywhere in the value.
"""

from __future__ import annotations

import ipaddress
import operator
from functools import lru_cache

TAG_FIELD = "_tags"              # event field holding a set of precomputed predicate names (unused here)
_CMP = {"lt": operator.lt, "lte": operator.le, "gt": operator.gt, "gte": operator.ge}


@lru_cache(maxsize=200_000)
def _ip(v: str):
    try:
        return ipaddress.ip_address(v.strip().split("%")[0])
    except ValueError:
        return None


def _int(v):
    try:
        return int(str(v).strip(), 0)
    except ValueError:
        return None


def pred_fields(node) -> set[str]:
    """Event fields a node reads ("*" for keyword searches over every field)."""
    k = node[0]
    if k in ("and", "or"):
        out: set[str] = set()
        for c in node[1]:
            out |= pred_fields(c)
        return out
    if k == "not":
        return pred_fields(node[1])
    if k in ("true", "false"):
        return set()
    if k == "kw":
        return {"*"}
    if k == "tag":
        return {TAG_FIELD}
    if k == "fieldref":
        return {node[1], node[2]}
    return {node[1]}


def leaves(node):
    """Yield every leaf (non-boolean) node."""
    k = node[0]
    if k in ("and", "or"):
        for c in node[1]:
            yield from leaves(c)
    elif k == "not":
        yield from leaves(node[1])
    elif k not in ("true", "false"):
        yield node


def match_value(node, v, lower: str | None) -> bool:
    """Evaluate a leaf against one field value (``v`` original, ``lower`` its lower-case form)."""
    k = node[0]
    if k == "null":
        return v is None or v == ""
    if k == "exists":
        return (v is not None) == node[2]
    if v is None:
        return False
    if k == "str":
        mode, lit, cased = node[2], node[3], node[4]
        s = v if cased else lower
        if mode == "eq":
            return s == lit
        if mode == "contains":
            return lit in s
        if mode == "prefix":
            return s.startswith(lit)
        return s.endswith(lit)
    if k in ("glob", "re"):
        return (node[2].match(v) if k == "glob" else node[2].search(v)) is not None
    if k == "cidr":
        ip = _ip(v)
        return ip is not None and ip.version == node[2].version and ip in node[2]
    if k == "num":
        n = _int(v)
        return n == node[2] if n is not None else v.strip() == str(node[2])
    if k == "cmp":
        n = _int(v)
        return n is not None and _CMP[node[2]](n, node[3])
    raise TypeError(f"not a value leaf: {k}")


def evaluate(node, ev: dict, low: dict) -> bool:
    """Evaluate a node on an event (``ev`` field -> str, ``low`` field -> lower-case str)."""
    k = node[0]
    if k == "and":
        for c in node[1]:
            if not evaluate(c, ev, low):
                return False
        return True
    if k == "or":
        for c in node[1]:
            if evaluate(c, ev, low):
                return True
        return False
    if k == "not":
        return not evaluate(node[1], ev, low)
    if k == "true":
        return True
    if k == "false":
        return False
    if k == "tag":
        return node[1] in ev.get(TAG_FIELD, ())
    if k == "kw":
        inner = node[1]
        for f, v in ev.items():
            if f != TAG_FIELD and isinstance(v, str) and match_value(inner, v, low[f]):
                return True
        return False
    if k == "fieldref":
        a, b = ev.get(node[1]), ev.get(node[2])
        return a is not None and b is not None and low[node[1]] == low[node[2]]
    f = node[1]
    v = ev.get(f)
    return match_value(node, v, low.get(f) if v is not None else None)


def lower_view(ev: dict) -> dict:
    return {f: v.lower() for f, v in ev.items() if isinstance(v, str)}


def required_ints(node, field: str) -> set[int] | None:
    """Integer values ``field`` must take for ``node`` to hold (None: not constrained). Used for indexing."""
    k = node[0]
    if k == "num" and node[1] == field:
        return {node[2]}
    if k == "str" and node[1] == field and node[2] == "eq" and node[3].isdigit():
        return {int(node[3])}
    if k == "and":
        out = None
        for c in node[1]:
            r = required_ints(c, field)
            if r is not None:
                out = r if out is None else out & r
        return out
    if k == "or":
        acc: set[int] = set()
        for c in node[1]:
            r = required_ints(c, field)
            if r is None:
                return None
            acc |= r
        return acc
    return None
