#!/usr/bin/env python3
"""clean_engine.py - Deterministic 12-stage scientific literature data cleaning & standardization engine.

100% Python 3.8+ standard library (zero third-party hard dependencies).
Compatible with macOS (Apple Silicon / Intel), Windows, and Linux.

Usage:
  python3 scripts/clean_engine.py --work <work_dir> [--out <out_dir>]
      [--extra-records <raw_candidates.json>] [--override <rule_override.json>]
      [--review <review_decisions.json>] [--target-system discipline|si]
      [--locale auto|us|eu] [--no-xlsx]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

for _st in (sys.stdout, sys.stderr):
    if hasattr(_st, "reconfigure"):
        try:
            _st.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

import argparse
import csv
import datetime
import difflib
import html as html_mod
import json
import math
import os
import re
import statistics
import unicodedata
import zipfile
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from xml.sax.saxutils import escape as xml_escape

HERE = Path(__file__).resolve().parent
SKILL_ROOT = HERE.parent
RESOURCES_DIR = SKILL_ROOT / "resources"
VERSION = "1.0.0"

ZERO_DIM: Tuple[int, ...] = (0, 0, 0, 0, 0, 0, 0)

CLEANED_ALL_COLUMNS: List[str] = [
    "row_id", "source_id", "source_locator", "record_layer",
    "entity_raw", "entity_std", "metric_raw", "metric_std",
    "value_kind", "raw_value", "raw_unit", "value_std",
    "range_low_std", "range_high_std", "uncertainty_std", "uncertainty_type",
    "qualifier_op", "unit_std", "missing_class", "conditions_json",
    "denominator_basis", "stat_type", "baseline", "dup_status",
    "duplicate_of", "rule_ids", "include_in_stats", "stats_exclusion_reason",
    "review_ids", "quote",
]

CHANGE_LOG_COLUMNS: List[str] = [
    "change_id", "row_id", "field", "change_kind", "before", "after",
    "rule_id", "sub_code", "formula", "factor_or_note", "source_locator",
]

REVIEW_QUEUE_COLUMNS: List[str] = [
    "review_id", "tier", "severity", "code", "rule_id",
    "row_ids", "source_locators", "observed", "issue",
    "arithmetic_evidence", "suggested_action",
]

DUPLICATES_COLUMNS: List[str] = [
    "group_id", "verdict", "group_key", "row_ids",
    "values_seen", "rel_diff_pct", "reason",
]

BIBLIO_COLUMNS: List[str] = [
    "row_id", "source_id", "source_locator", "title_raw", "title_std",
    "authors_std", "journal_std", "pub_year", "online_first_date",
    "doi_std", "doi_syntax_valid", "pmid_std", "arxiv_std",
    "dup_status", "duplicate_of", "merged_row_ids", "rule_ids", "review_ids",
]

SUPERSCRIPT_MAP = str.maketrans({
    "⁰": "0", "¹": "1", "²": "2", "³": "3", "⁴": "4",
    "⁵": "5", "⁶": "6", "⁷": "7", "⁸": "8", "⁹": "9",
    "⁻": "-", "⁺": "+", "−": "-",
})

SUBSCRIPT_MAP = str.maketrans({
    "₀": "0", "₁": "1", "₂": "2", "₃": "3", "₄": "4",
    "₅": "5", "₆": "6", "₇": "7", "₈": "8", "₉": "9",
    "₊": "+", "₋": "-",
})

LATEX_DIACRITIC_PAIRS: List[Tuple[str, str]] = [
    (r'\{\\"o\}', "ö"), (r'\\"\{o\}', "ö"), (r'\\"o', "ö"),
    (r'\{\\"O\}', "Ö"), (r'\\"\{O\}', "Ö"), (r'\\"O', "Ö"),
    (r'\{\\"u\}', "ü"), (r'\\"\{u\}', "ü"), (r'\\"u', "ü"),
    (r'\{\\"U\}', "Ü"), (r'\\"\{U\}', "Ü"), (r'\\"U', "Ü"),
    (r'\{\\"a\}', "ä"), (r'\\"\{a\}', "ä"), (r'\\"a', "ä"),
    (r'\{\\"A\}', "Ä"), (r'\\"\{A\}', "Ä"), (r'\\"A', "Ä"),
    (r"\{\\'e\}", "é"), (r"\\'\{e\}", "é"), (r"\\'e", "é"),
    (r"\{\\'a\}", "á"), (r"\\'\{a\}", "á"), (r"\\'a", "á"),
    (r"\{\\'o\}", "ó"), (r"\\'\{o\}", "ó"), (r"\\'o", "ó"),
    (r"\{\\'i\}", "í"), (r"\\'\{i\}", "í"), (r"\\'i", "í"),
    (r"\{\\'u\}", "ú"), (r"\\'\{u\}", "ú"), (r"\\'u", "ú"),
    (r"\{\\~n\}", "ñ"), (r"\\~\{n\}", "ñ"), (r"\\~n", "ñ"),
    (r"\{\\c\{c\}\}", "ç"), (r"\\c\{c\}", "ç"),
    (r"\\alpha\b", "α"), (r"\\beta\b", "β"), (r"\\gamma\b", "γ"),
    (r"\\delta\b", "δ"), (r"\\Delta\b", "Δ"), (r"\\mu\b", "μ"),
    (r"\\Omega\b", "Ω"), (r"\\pm\b", "±"), (r"\\times\b", "×"),
]

DOI_VALID_RE = re.compile(r"^10\.\d{4,9}/[^\s]+$")
ARXIV_CLEAN_RE = re.compile(r"(?:arxiv[:\s]*)?(\d{4}\.\d{4,5}(?:v\d+)?|[a-z\-]+/\d{7})", re.I)


# ---------------------------------------------------------------------------
# Basic Helpers
# ---------------------------------------------------------------------------

def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as f:
        return json.load(f)


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def write_csv_utf8_sig(path: Path, fieldnames: Sequence[str], rows: Sequence[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(fieldnames), extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: ("" if row.get(k) is None else str(row.get(k))) for k in fieldnames})


def norm_key(s: str) -> str:
    return re.sub(r"[\s_\-]+", "", str(s or "").strip().lower())


def norm_quote(text: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", str(text or ""))).strip().lower()


def digits_of(text: str) -> str:
    return "".join(ch for ch in str(text or "") if "0" <= ch <= "9")


def load_resources() -> Dict[str, Any]:
    return {
        "rules": load_json(RESOURCES_DIR / "rules_catalog.json"),
        "units": load_json(RESOURCES_DIR / "units.json"),
        "fields": load_json(RESOURCES_DIR / "field_aliases.json"),
        "missing_syn": load_json(RESOURCES_DIR / "missing_and_synonyms.json"),
    }


def dec_to_plain_str(d: Decimal) -> str:
    """Format Decimal cleanly: plain fixed-point for ordinary magnitudes, scientific notation for extreme scales (<1e-6 or >1e12)."""
    if d == 0:
        return format(d, "f")
    adj = d.adjusted()
    if adj < -6 or adj > 12:
        return format(d, "e")
    return format(d, "f")


def count_sig_figs(num_str: str) -> int:
    s = str(num_str or "").strip()
    if not s:
        return 3
    s = re.sub(r"^[+-]", "", s)
    mantissa = re.split(r"[eE]", s)[0]
    if "." in mantissa:
        stripped = mantissa.replace(".", "").lstrip("0")
        return max(1, len(stripped))
    stripped = mantissa.lstrip("0").rstrip("0")
    return max(1, len(stripped))


def round_to_sig_figs(d: Decimal, sig: int) -> Decimal:
    if d == 0:
        return Decimal("0")
    sig = max(1, sig)
    exp = d.adjusted() - (sig - 1)
    q = Decimal(1).scaleb(exp)
    return d.quantize(q, rounding=ROUND_HALF_UP)


def is_power_of_ten(d: Decimal) -> Optional[int]:
    if d <= 0:
        return None
    norm = d.normalize()
    tup = norm.as_tuple()
    if tup.digits == (1,):
        return int(tup.exponent)
    return None


def scale_decimal_preserve_sigfigs(val_str: str, factor: Decimal) -> Tuple[str, str]:
    """Scale Decimal accurately preserving sig figs and trailing zeros for powers of 10."""
    raw_d = Decimal(val_str)
    exact = raw_d * factor
    exact_str = dec_to_plain_str(exact.normalize() if exact == 0 else exact)

    p10 = is_power_of_ten(factor)
    if p10 is not None:
        # Shift decimal exponent directly; preserve explicit trailing zeros when input has a decimal point
        # (e.g. 1.90% -> 0.0190), but strip non-significant placeholder zeros for integer inputs
        # (e.g. 74000 kPa -> 74 MPa, not 74.000 MPa).
        tup = raw_d.as_tuple()
        new_exp = tup.exponent + p10
        shifted = Decimal((tup.sign, tup.digits, new_exp))
        has_explicit_decimal = "." in re.split(r"[eE]", str(val_str or ""))[0]
        if not has_explicit_decimal:
            shifted = shifted.normalize()
        if shifted.as_tuple().exponent > 0:
            return dec_to_plain_str(shifted.quantize(Decimal(1))), exact_str
        return dec_to_plain_str(shifted), exact_str

    # For non-power-of-10 conversions (e.g. eV->J, psi->Pa, h->s), retain at least 3 sig figs
    # so 1-2 sig-fig values/uncertainties do not suffer >5% conversion rounding distortion.
    sig = max(3, count_sig_figs(val_str))
    rounded = round_to_sig_figs(exact, sig)
    if rounded == rounded.to_integral_value() and rounded.as_tuple().exponent > 0:
        rounded = rounded.quantize(Decimal(1))
    return dec_to_plain_str(rounded), exact_str


def decimal_places_of(val_str: str) -> int:
    s = str(val_str or "").strip()
    mant = re.split(r"[eE]", s)[0]
    if "." in mant:
        return len(mant.split(".", 1)[1])
    return 0


# ---------------------------------------------------------------------------
# 7D Case-Sensitive Unit Algebra Engine
# ---------------------------------------------------------------------------

class ParsedUnit:
    def __init__(
        self,
        raw: str,
        canonical: str,
        dim: Tuple[int, ...],
        to_si: Decimal,
        is_affine: bool = False,
        affine_scale: Decimal = Decimal("1"),
        affine_offset: Decimal = Decimal("0"),
        tag: str = "",
        non_decimal: bool = False,
        valid: bool = True,
    ) -> None:
        self.raw = raw
        self.canonical = canonical
        self.dim = dim
        self.to_si = to_si
        self.is_affine = is_affine
        self.affine_scale = affine_scale
        self.affine_offset = affine_offset
        self.tag = tag
        self.non_decimal = non_decimal
        self.valid = valid


class UnitAlgebra:
    """Case-sensitive 7D SI + affine + tagged-dimensionless + compound unit parser."""

    def __init__(self, units_cfg: Dict[str, Any]) -> None:
        self.cfg = units_cfg
        self.prefixes: Dict[str, Decimal] = {
            k: Decimal(str(v)) for k, v in units_cfg.get("si_prefixes", {}).items()
        }
        self.base_units: Dict[str, Dict[str, Any]] = units_cfg.get("base_units", {})
        self.affine_units: Dict[str, Dict[str, Any]] = units_cfg.get("affine_units", {})
        self.tagged_units: Dict[str, Dict[str, Any]] = units_cfg.get("tagged_dimensionless", {})
        self.unconvertible_pairs: List[Dict[str, Any]] = units_cfg.get("unconvertible_pairs", [])
        self.discipline_preferred: Dict[str, str] = units_cfg.get("discipline_preferred_units", {})
        self.keep_percent_metrics: Set[str] = {m.lower() for m in units_cfg.get("keep_percent_metrics", [])}

        # Build alias lookup respecting case sensitivity
        self.exact_base_alias: Dict[str, str] = {}
        for uname, info in self.base_units.items():
            self.exact_base_alias[uname] = uname
            for al in info.get("aliases", []):
                # Do NOT let "A" override Ampere if "A" is already a base unit
                if al == "A" and "A" in self.base_units and uname != "A":
                    continue
                self.exact_base_alias[al] = uname

        self.affine_alias: Dict[str, str] = {}
        for uname, info in self.affine_units.items():
            self.affine_alias[uname] = uname
            for al in info.get("aliases", []):
                self.affine_alias[al] = uname

        self.tagged_alias: Dict[str, str] = {}
        for uname, info in self.tagged_units.items():
            self.tagged_alias[uname] = uname
            for al in info.get("aliases", []):
                self.tagged_alias[al] = uname

    def _clean_symbol(self, s: str) -> str:
        s = str(s or "").strip()
        s = s.replace("℃", "°C").replace("℉", "°F").replace("Å", "Å").replace("Ω", "Ω")
        s = s.replace("µ", "μ")
        return s

    def _parse_atom(self, sym: str) -> Optional[Tuple[Tuple[int, ...], Decimal, bool, str]]:
        """Parse single unit atom -> (dim, to_si, non_decimal, canonical_sym)."""
        s = self._clean_symbol(sym)
        if not s:
            return None
        # Numeric factor (e.g. 100 in g/100mL)
        if re.match(r"^\d+(?:\.\d+)?$", s):
            return ZERO_DIM, Decimal(s), False, s
        # Exact match on base units / aliases FIRST (so "min" stays minute, "A" stays Ampere, "m" stays meter, "M" stays mol/L)
        if s in self.exact_base_alias:
            canon = self.exact_base_alias[s]
            info = self.base_units[canon]
            return tuple(int(x) for x in info["dim"]), Decimal(str(info["to_si"])), bool(info.get("non_decimal", False)), canon
        # Affine atom inside compound (e.g. W/(m·°C) -> temperature interval Δ°C = 1 K)
        if s in self.affine_alias:
            canon = self.affine_alias[s]
            info = self.affine_units[canon]
            return tuple(int(x) for x in info["dim"]), Decimal(str(info["scale"])), False, canon
        # Prefix + prefixable base unit (strictly case-sensitive!)
        for pref in sorted(self.prefixes.keys(), key=len, reverse=True):
            if s.startswith(pref) and len(s) > len(pref):
                rest = s[len(pref):]
                if rest in self.exact_base_alias:
                    canon_base = self.exact_base_alias[rest]
                    info = self.base_units[canon_base]
                    if info.get("prefixable", False):
                        pf = self.prefixes[pref]
                        canon_pref = "μ" if pref in ("u", "µ") else pref
                        return (
                            tuple(int(x) for x in info["dim"]),
                            pf * Decimal(str(info["to_si"])),
                            bool(info.get("non_decimal", False)),
                            f"{canon_pref}{canon_base}",
                        )
        # Allow unit like "100mL" -> split numeric prefix + unit
        m_num = re.match(r"^(\d+(?:\.\d+)?)\s*([A-Za-zμµΩÅ°%]+)$", s)
        if m_num:
            sub = self._parse_atom(m_num.group(2))
            if sub is not None:
                dim, fac, nd, can = sub
                return dim, Decimal(m_num.group(1)) * fac, nd, f"{m_num.group(1)}{can}"
        return None

    def parse(self, raw_unit: str) -> ParsedUnit:
        u0 = str(raw_unit or "").strip()
        if not u0:
            return ParsedUnit("", "", ZERO_DIM, Decimal("1"), valid=False)
        u = self._clean_symbol(u0)

        # Standalone tagged dimensionless (%, wt%, at%, vol%, ‰, ppm, ppb)
        if u in self.tagged_alias:
            canon = self.tagged_alias[u]
            info = self.tagged_units[canon]
            return ParsedUnit(
                raw=u0,
                canonical=canon,
                dim=ZERO_DIM,
                to_si=Decimal(str(info["scale_to_fraction"])),
                tag=info["tag"],
                valid=True,
            )

        # Standalone affine temperature (°C, °F)
        if u in self.affine_alias:
            canon = self.affine_alias[u]
            info = self.affine_units[canon]
            return ParsedUnit(
                raw=u0,
                canonical=canon,
                dim=tuple(int(x) for x in info["dim"]),
                to_si=Decimal(str(info["scale"])),
                is_affine=True,
                affine_scale=Decimal(str(info["scale"])),
                affine_offset=Decimal(str(info["offset"])),
                valid=True,
            )

        # Normalize unicode superscripts & power markers for compound parsing
        expr = u.translate(SUPERSCRIPT_MAP)
        expr = expr.replace("·", "*").replace("•", "*").replace("⋅", "*").replace("×", "*")
        # Support "mAh g-1", "W m-1 K-1", "mA cm-2" -> turn whitespace between tokens into "*"
        expr = re.sub(r"\s*([/*()])\s*", r"\1", expr)
        expr = re.sub(r"\s+", "*", expr)

        # Recursive descent parser for compound unit expression
        tokens = re.findall(r"\d+(?:\.\d+)?[A-Za-zμΩÅ°]+|[A-Za-zμΩÅ°]+|\d+(?:\.\d+)?|[/*()^+-]", expr)
        if not tokens or "".join(tokens) != expr:
            return ParsedUnit(u0, u, ZERO_DIM, Decimal("1"), valid=False)

        pos = [0]

        def peek() -> Optional[str]:
            return tokens[pos[0]] if pos[0] < len(tokens) else None

        def consume() -> str:
            t = tokens[pos[0]]
            pos[0] += 1
            return t

        def parse_exponent() -> Optional[float]:
            t = peek()
            if t == "^":
                consume()
            elif t in ("+", "-") or (t is not None and re.match(r"^\d+$", t)):
                pass
            else:
                return 1.0
            sign = 1.0
            if peek() in ("+", "-"):
                sign = -1.0 if consume() == "-" else 1.0
            if peek() == "(":
                consume()
                if peek() in ("+", "-"):
                    sign *= -1.0 if consume() == "-" else 1.0
                num_t = consume()
                if not re.match(r"^\d+(?:\.\d+)?$", num_t):
                    return None
                val = float(num_t)
                if peek() == "/":
                    consume()
                    den_t = consume()
                    if not re.match(r"^\d+(?:\.\d+)?$", den_t) or float(den_t) == 0:
                        return None
                    val = val / float(den_t)
                if peek() != ")":
                    return None
                consume()
                return sign * val
            num_t = peek()
            if num_t is None or not re.match(r"^\d+(?:\.\d+)?$", num_t):
                return None
            consume()
            val = float(num_t)
            if peek() == "/" and pos[0] + 1 < len(tokens) and re.match(r"^\d+$", tokens[pos[0] + 1]):
                # Fractional exponent like m^1/2
                consume()
                den_t = consume()
                val = val / float(den_t)
            return sign * val

        def combine(
            a: Tuple[Tuple[float, ...], Decimal, bool],
            b: Tuple[Tuple[float, ...], Decimal, bool],
            power: float = 1.0,
        ) -> Optional[Tuple[Tuple[float, ...], Decimal, bool]]:
            dim_a, fac_a, nd_a = a
            dim_b, fac_b, nd_b = b
            new_dim = tuple(dim_a[i] + dim_b[i] * power for i in range(7))
            try:
                if power == int(power):
                    p_int = int(power)
                    if p_int >= 0:
                        fac_pow = fac_b ** p_int
                    else:
                        fac_pow = Decimal("1") / (fac_b ** (-p_int))
                else:
                    fac_pow = Decimal(str(float(fac_b) ** power))
            except Exception:
                return None
            return new_dim, fac_a * fac_pow, (nd_a or nd_b)

        def parse_factor() -> Optional[Tuple[Tuple[float, ...], Decimal, bool]]:
            t = peek()
            if t is None:
                return None
            if t == "(":
                consume()
                inner = parse_expr()
                if inner is None or peek() != ")":
                    return None
                consume()
                exp = parse_exponent()
                if exp is None:
                    return None
                return combine(((0.0,) * 7, Decimal("1"), False), inner, exp)
            tok = consume()
            atom = self._parse_atom(tok)
            if atom is None:
                return None
            dim_i, fac_d, nd, _ = atom
            exp = parse_exponent()
            if exp is None:
                return None
            return combine(((0.0,) * 7, Decimal("1"), False), (tuple(float(x) for x in dim_i), fac_d, nd), exp)

        def parse_expr() -> Optional[Tuple[Tuple[float, ...], Decimal, bool]]:
            left = parse_factor()
            if left is None:
                return None
            while peek() in ("*", "/"):
                op = consume()
                right = parse_factor()
                if right is None:
                    return None
                left = combine(left, right, 1.0 if op == "*" else -1.0)
                if left is None:
                    return None
            return left

        res = parse_expr()
        if res is None or pos[0] != len(tokens):
            return ParsedUnit(u0, u, ZERO_DIM, Decimal("1"), valid=False)

        dim_f, fac_d, nd = res
        # Keep integer dims when exact integers (or scaled by 2 if half-integer like m^1/2)
        dim_norm = tuple(int(round(x)) if abs(x - round(x)) < 1e-9 else round(x, 4) for x in dim_f)
        return ParsedUnit(
            raw=u0,
            canonical=u,
            dim=dim_norm,  # type: ignore[arg-type]
            to_si=fac_d,
            non_decimal=nd,
            valid=True,
        )

    def canonical_symbol(self, raw_unit: str) -> str:
        u = str(raw_unit or "").strip()
        if not u:
            return ""
        up = self.parse(u)
        if not up.valid:
            return u
        atom = self._parse_atom(self._clean_symbol(u))
        if atom is not None:
            return atom[3]
        return up.canonical

    def check_unconvertible_pair(self, from_u: str, to_u: str) -> Optional[str]:
        f_clean = self._clean_symbol(from_u)
        t_clean = self._clean_symbol(to_u)
        f_parsed = self.parse(f_clean)
        t_parsed = self.parse(t_clean)
        f_keys = {f_clean, f_parsed.canonical, f_parsed.tag} - {""}
        t_keys = {t_clean, t_parsed.canonical, t_parsed.tag} - {""}
        for pair in self.unconvertible_pairs:
            a_set = set(pair.get("from_tags", []))
            b_set = set(pair.get("to_tags", []))
            if (f_keys & a_set and t_keys & b_set) or (f_keys & b_set and t_keys & a_set):
                return str(pair.get("missing_constant", "unknown physical constant"))
        return None

    def si_unit_name_for_dim(self, dim: Tuple[int, ...]) -> str:
        # Common named SI base/derived labels
        named = {
            (1, 0, 0, 0, 0, 0, 0): "m",
            (0, 1, 0, 0, 0, 0, 0): "kg",
            (0, 0, 1, 0, 0, 0, 0): "s",
            (0, 0, 0, 1, 0, 0, 0): "A",
            (0, 0, 0, 0, 1, 0, 0): "K",
            (0, 0, 0, 0, 0, 1, 0): "mol",
            (-1, 1, -2, 0, 0, 0, 0): "Pa",
            (2, 1, -2, 0, 0, 0, 0): "J",
            (2, 1, -3, 0, 0, 0, 0): "W",
            (3, 0, 0, 0, 0, 0, 0): "m^3",
            (-3, 1, 0, 0, 0, 0, 0): "kg/m^3",
            (-3, 0, 0, 0, 0, 1, 0): "mol/m^3",
            (-2, 1, 0, 0, 0, 0, 0): "kg/m^2",
        }
        if dim in named:
            return named[dim]
        syms = ["m", "kg", "s", "A", "K", "mol", "cd"]
        num_parts, den_parts = [], []
        for s, e in zip(syms, dim):
            if e > 0:
                num_parts.append(s if e == 1 else f"{s}^{e}")
            elif e < 0:
                den_parts.append(s if e == -1 else f"{s}^{-e}")
        num = "·".join(num_parts) if num_parts else "1"
        if not den_parts:
            return num
        den = "·".join(den_parts)
        return f"{num}/({den})" if len(den_parts) > 1 else f"{num}/{den}"


# Global convenience helper matching PRD contract
_DEFAULT_ALGEBRA: Optional[UnitAlgebra] = None


def parse_unit_expr(unit_str: str) -> ParsedUnit:
    global _DEFAULT_ALGEBRA
    if _DEFAULT_ALGEBRA is None:
        _DEFAULT_ALGEBRA = UnitAlgebra(load_json(RESOURCES_DIR / "units.json"))
    return _DEFAULT_ALGEBRA.parse(unit_str)


# ---------------------------------------------------------------------------
# Pure Python Stdlib Multi-Sheet XLSX Writer
# ---------------------------------------------------------------------------

def _col_index_to_letter(idx: int) -> str:
    out = ""
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out = chr(ord("A") + rem) + out
    return out


def _clean_xml_text(val: Any) -> str:
    s = "" if val is None else str(val)
    # Strip illegal XML 1.0 control chars
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    return xml_escape(s, {'"': "&quot;", "'": "&apos;"})


def write_multisheet_xlsx(path: Path, sheets: List[Tuple[str, List[str], List[Dict[str, Any]]]]) -> None:
    """Write a valid OOXML multi-sheet .xlsx workbook using pure Python stdlib zipfile."""
    path.parent.mkdir(parents=True, exist_ok=True)
    used_names: Set[str] = set()
    clean_sheets: List[Tuple[str, List[str], List[Dict[str, Any]]]] = []
    for raw_name, cols, rows in sheets:
        name = re.sub(r"[:\\/?*\[\]]+", "_", raw_name).strip()[:31] or "Sheet"
        base = name
        k = 2
        while name in used_names:
            suffix = f"_{k}"
            name = base[: 31 - len(suffix)] + suffix
            k += 1
        used_names.add(name)
        clean_sheets.append((name, cols, rows))

    ct_overrides = [
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    ]
    wb_sheets = []
    wb_rels = [
        '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    ]

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for idx, (sname, cols, rows) in enumerate(clean_sheets, start=1):
            ct_overrides.append(
                f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
                f'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            )
            wb_sheets.append(f'<sheet name="{_clean_xml_text(sname)}" sheetId="{idx}" r:id="rId{idx}"/>')
            wb_rels.append(
                f'<Relationship Id="rId{idx}" '
                f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                f'Target="worksheets/sheet{idx}.xml"/>'
            )

            xml_rows: List[str] = []
            # Header row (row 1, bold style s="1")
            hdr_cells = []
            for c_idx, col in enumerate(cols):
                ref = f"{_col_index_to_letter(c_idx)}1"
                hdr_cells.append(f'<c r="{ref}" t="inlineStr" s="1"><is><t>{_clean_xml_text(col)}</t></is></c>')
            xml_rows.append(f'<row r="1">{"".join(hdr_cells)}</row>')

            # Data rows (preserve exact string literals via inlineStr so trailing zeros never drop)
            for r_idx, row in enumerate(rows, start=2):
                cells = []
                for c_idx, col in enumerate(cols):
                    val = row.get(col, "")
                    if val is None or val == "":
                        continue
                    ref = f"{_col_index_to_letter(c_idx)}{r_idx}"
                    cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{_clean_xml_text(val)}</t></is></c>')
                xml_rows.append(f'<row r="{r_idx}">{"".join(cells)}</row>')

            sheet_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f'<sheetData>{"".join(xml_rows)}</sheetData>'
                '</worksheet>'
            )
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", sheet_xml)

        content_types = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            + "".join(ct_overrides)
            + "</Types>"
        )
        root_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>"
        )
        workbook_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            f'<sheets>{"".join(wb_sheets)}</sheets>'
            "</workbook>"
        )
        workbook_rels_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(wb_rels)
            + "</Relationships>"
        )
        styles_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
            '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
            '<fills count="2"><fill><patternFill patternType="none"/></fill>'
            '<fill><patternFill patternType="gray125"/></fill></fills>'
            '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
            '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            '<cellXfs count="2">'
            '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
            '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
            "</cellXfs></styleSheet>"
        )
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels_xml)
        zf.writestr("xl/styles.xml", styles_xml)


# ---------------------------------------------------------------------------
# Reference Corpus Loader for R12 Verbatim Quote Verification
# ---------------------------------------------------------------------------

def _extract_office_zip_text(path: Path) -> str:
    parts: List[str] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".xml") and (name.startswith("word/") or name.startswith("xl/")):
                    raw = zf.read(name).decode("utf-8", errors="replace")
                    parts.append(re.sub(r"<[^>]+>", " ", raw))
    except Exception:
        pass
    return " ".join(parts)


def load_reference_corpus(work_dir: Path) -> List[str]:
    corpus: List[str] = []
    snap_dir = work_dir / "snapshots"
    if snap_dir.is_dir():
        for p in sorted(snap_dir.iterdir()):
            if not p.is_file():
                continue
            suf = p.suffix.lower()
            if suf in (".docx", ".xlsx"):
                txt = _extract_office_zip_text(p)
                if txt:
                    corpus.append(norm_quote(txt))
            elif suf != ".pdf":
                for enc in ("utf-8-sig", "utf-8", "gb18030", "cp1252"):
                    try:
                        corpus.append(norm_quote(p.read_text(encoding=enc)))
                        break
                    except Exception:
                        continue
    papers_dir = work_dir / "papers"
    if papers_dir.is_dir():
        for doc_md in sorted(papers_dir.rglob("doc.md")):
            try:
                corpus.append(norm_quote(doc_md.read_text(encoding="utf-8", errors="replace")))
            except Exception:
                pass
        for tcard in sorted(papers_dir.rglob("triage_card_input.md")):
            try:
                corpus.append(norm_quote(tcard.read_text(encoding="utf-8", errors="replace")))
            except Exception:
                pass
    return corpus


# ---------------------------------------------------------------------------
# R02 Encoding Repair & R06 Compound Numeric Parser
# ---------------------------------------------------------------------------

def repair_encoding_text(text: str, mojibake_map: Dict[str, str], is_biblio: bool = False) -> Tuple[str, List[str], bool]:
    """Return (repaired, notes, has_unrecoverable_fffd)."""
    orig = str(text or "")
    s = orig.lstrip("\ufeff")
    notes: List[str] = []
    for bad, good in mojibake_map.items():
        if bad in s:
            s = s.replace(bad, good)
            notes.append(f"{bad}->{good}")
    unesc = html_mod.unescape(s)
    if unesc != s:
        s = unesc
        notes.append("html_unescape")
    if is_biblio or "\\" in s:
        s2 = s
        for pat, rep in LATEX_DIACRITIC_PAIRS:
            s2 = re.sub(pat, rep, s2)
        if s2 != s:
            s = s2
            notes.append("latex_decode")
    # Clean whitespace collapse
    s_ws = re.sub(r"[\t\r\n]+", " ", s).strip()
    if s_ws != s:
        s = s_ws
        notes.append("whitespace_norm")
    # Safety check: never alter ASCII digits during encoding repair
    if digits_of(orig) != digits_of(s):
        return orig, ["digit_altering_repair_blocked"], ("\ufffd" in orig)
    return s, notes, ("\ufffd" in s)


def normalize_numeric_token(tok: str, locale: str) -> Tuple[Optional[str], Optional[str], List[str]]:
    """Parse a single numeric token respecting locale.
    Returns (decimal_str_or_None, error_code_or_None, format_notes).
    """
    raw = str(tok or "").strip()
    notes: List[str] = []
    if not raw:
        return None, "unparseable_value", notes

    s = raw.translate(SUPERSCRIPT_MAP)
    s = s.replace("\u00a0", " ").replace("\u2009", " ").replace("\u202f", " ").strip()

    # Handle scientific notation like 4.7×10^-5, 4.7 x 10-5, 4.7*10^3
    m_sci = re.match(
        r"^([+-]?[\d., ]+)\s*(?:[×xX*])\s*10\s*\^?\s*\(?([+-]?\d+)\)?$",
        s,
    )
    sci_exp: Optional[int] = None
    if m_sci:
        s = m_sci.group(1).strip()
        sci_exp = int(m_sci.group(2))
        notes.append("sci_notation")

    # Digit grouping spaces (e.g. "74 000" or "12 345.6")
    if re.match(r"^[+-]?\d{1,3}(?: \d{3})+(?:[.,]\d+)?$", s):
        s = s.replace(" ", "")
        notes.append("space_grouping_removed")
    elif " " in s:
        return None, "unparseable_value", notes

    # Check commas & dots
    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            # EU: 1.234,5
            s = s.replace(".", "").replace(",", ".")
            notes.append("eu_thousands_decimal")
        else:
            # US: 1,234.5
            s = s.replace(",", "")
            notes.append("us_thousands_removed")
    elif "," in s:
        parts = s.split(",")
        if len(parts) > 2:
            # e.g. 1,234,567 -> thousands separator
            if all(len(p) == 3 for p in parts[1:]):
                s = s.replace(",", "")
                notes.append("us_thousands_removed")
            else:
                return None, "unparseable_value", notes
        else:
            left, right = parts[0], parts[1]
            if locale == "eu":
                s = f"{left}.{right}"
                notes.append("eu_decimal_comma")
            elif locale == "us":
                if len(right) == 3:
                    s = f"{left}{right}"
                    notes.append("us_thousands_removed")
                else:
                    return None, "ambiguous_locale_number", notes
            else:
                # locale == "auto"
                if len(right) == 3 and re.match(r"^[+-]?\d{1,3}$", left):
                    # Ambiguous lone 3,250 -> NEVER guess!
                    return None, "ambiguous_locale_number", notes
                else:
                    s = f"{left}.{right}"
                    notes.append("eu_decimal_comma_auto")

    # Parse final Decimal
    try:
        d = Decimal(s)
    except InvalidOperation:
        return None, "unparseable_value", notes

    if not d.is_finite():
        return None, "unparseable_value", notes

    if sci_exp is not None:
        tup = d.as_tuple()
        shifted = Decimal((tup.sign, tup.digits, tup.exponent + sci_exp))
        if shifted.as_tuple().exponent > 0:
            return dec_to_plain_str(shifted.quantize(Decimal(1))), None, notes
        return dec_to_plain_str(shifted), None, notes

    # Preserve exact trailing zeros in original mantissa (e.g. "12.50" stays "12.50")
    if re.match(r"^[+-]?\d+(?:\.\d+)?$", s):
        return s.lstrip("+"), None, notes
    return dec_to_plain_str(d), None, notes


def parse_compound_measurement(
    work_val: str,
    locale: str,
    missing_map: Dict[str, str],
    sentinels: Set[str],
) -> Dict[str, Any]:
    """Parse work_val into one of 7 kinds:
    missing, point, uncertainty, range, censored, unparseable, text.
    """
    s = str(work_val or "").strip()
    low = s.lower()

    # R04 Missing & sentinel check first
    if low in missing_map:
        mcls = missing_map[low]
        return {"value_kind": "missing", "missing_class": mcls, "format_notes": []}
    if low in sentinels:
        return {"value_kind": "missing", "missing_class": "pending_clarification", "sentinel": True, "format_notes": []}

    # 0A. Reference baseline: e.g. "1.00 (reference)", "1 (ref)", "1.0 (ref.)", "1.00 (基线)"
    m_ref = re.match(r"^([+-]?\d+(?:[.,]\d+)?)\s*[\(（]\s*(?:ref\.?|reference|基线|参考|参照)\s*[\)）]$", s, re.I)
    if m_ref:
        v_str, _, fn1 = normalize_numeric_token(m_ref.group(1), locale)
        if v_str is not None:
            return {
                "value_kind": "point",
                "value_std": v_str,
                "baseline_hint": "reference",
                "format_notes": fn1 + ["reference_baseline"],
            }

    # 0B. Clinical count/denominator + percentage: e.g. "84/512 (16.4%)", "67/512 (13.1%)"
    m_frac_pct = re.match(r"^(\d[\d,]*)\s*/\s*(\d[\d,]*)\s*[\(（]\s*([+-]?\d+(?:[.,]\d+)?)\s*%?\s*[\)）]$", s)
    if m_frac_pct:
        n_num_s = m_frac_pct.group(1).replace(",", "")
        n_den_s = m_frac_pct.group(2).replace(",", "")
        pct_str, _, fn1 = normalize_numeric_token(m_frac_pct.group(3), locale)
        if pct_str is not None and n_num_s.isdigit() and n_den_s.isdigit() and int(n_den_s) > 0:
            res_fp: Dict[str, Any] = {
                "value_kind": "point",
                "value_std": pct_str,
                "inline_unit_hint": "%",
                "denominator_hint": f"n/N={n_num_s}/{n_den_s}",
                "format_notes": fn1 + ["count_pct_split"],
            }
            exp_pct = (Decimal(n_num_s) / Decimal(n_den_s)) * Decimal("100")
            if abs(exp_pct - Decimal(pct_str)) > Decimal("0.6"):
                res_fp["proportion_mismatch"] = f"{n_num_s}/{n_den_s}={float(exp_pct):.2f}% vs {pct_str}%"
            return res_fp

    # 0C. Clinical count + parenthetical percentage: e.g. "84 (16.4%)"
    m_cnt_pct = re.match(r"^(\d[\d,]*)\s*[\(（]\s*([+-]?\d+(?:[.,]\d+)?)\s*%\s*[\)）]$", s)
    if m_cnt_pct:
        n_num_s = m_cnt_pct.group(1).replace(",", "")
        pct_str, _, fn1 = normalize_numeric_token(m_cnt_pct.group(2), locale)
        if pct_str is not None and n_num_s.isdigit():
            return {
                "value_kind": "point",
                "value_std": pct_str,
                "inline_unit_hint": "%",
                "denominator_hint": f"count={n_num_s}",
                "format_notes": fn1 + ["count_pct_split"],
            }

    # 0D. Point estimate + parenthetical/bracketed interval:
    #     e.g. "0.74 (0.61–0.89)", "36.2 (28.4–44.1)", "1.42 (1.12, 1.80)", "0.74 [0.61–0.89]", "0.74 (95% CI: 0.61–0.89)"
    m_pci = re.match(
        r"^([+-]?\d[\d., ]*?)\s*(?:[\(（\[]\s*(?:(?:95%\s*)?CI[:\s]*|IQR[:\s]*)?([+-]?\d[\d., ]*?)\s*(?:–|—|~|,|to|-)\s*([+-]?\d[\d., ]*?)\s*[\)）\]])$",
        s, re.I,
    )
    if m_pci:
        v_str, _, fn1 = normalize_numeric_token(m_pci.group(1).strip(), locale)
        lo_str, _, fn2 = normalize_numeric_token(m_pci.group(2).strip(), locale)
        hi_str, _, fn3 = normalize_numeric_token(m_pci.group(3).strip(), locale)
        if v_str is not None and lo_str is not None and hi_str is not None:
            res_ci: Dict[str, Any] = {
                "value_kind": "uncertainty",
                "value_std": v_str,
                "range_low_std": lo_str,
                "range_high_std": hi_str,
                "uncertainty_type": "ci_or_iqr",
                "format_notes": fn1 + fn2 + fn3 + ["point_interval_split"],
            }
            if Decimal(lo_str) > Decimal(hi_str):
                res_ci["interval_anomaly"] = f"下界 {lo_str} > 上界 {hi_str}"
            return res_ci

    # 0E. Regression coefficient with significance stars and/or parenthetical SE/t-stat:
    #     e.g. "0.072*** (3.584)", "-0.002** (-3.441)", "0.069***（3.647）", "0.072***"
    m_reg = re.match(
        r"^([+-]?\d[\d., ]*?)(\*{1,3})(?:\s*[\(（]\s*([+-]?\d[\d., ]*?)\s*[\)）])?$",
        s,
    )
    if m_reg:
        v_str, _, fn1 = normalize_numeric_token(m_reg.group(1).strip(), locale)
        stars = m_reg.group(2)
        p_raw = m_reg.group(3)
        if v_str is not None:
            if p_raw:
                p_str, _, fn2 = normalize_numeric_token(p_raw.strip(), locale)
                if p_str is not None:
                    return {
                        "value_kind": "uncertainty",
                        "value_std": v_str,
                        "uncertainty_std": p_str,
                        "uncertainty_type": "paren_stat",
                        "stars_hint": stars,
                        "format_notes": fn1 + fn2 + ["reg_star_paren_split"],
                    }
            return {
                "value_kind": "point",
                "value_std": v_str,
                "stars_hint": stars,
                "format_notes": fn1 + ["reg_star_split"],
            }

    # 0F. Spaced point + parenthetical decimal/signed stat (distinct from compact 5.23(4) last-digit unc):
    #     e.g. "0.069 (3.647)", "-0.006 (-0.149)"
    m_pstat = re.match(r"^([+-]?\d+(?:[.,]\d+)?)\s+[\(（]\s*([+-]?\d+[.,]\d+|[+-]\d+)\s*[\)）]$", s)
    if m_pstat:
        v_str, _, fn1 = normalize_numeric_token(m_pstat.group(1), locale)
        p_str, _, fn2 = normalize_numeric_token(m_pstat.group(2), locale)
        if v_str is not None and p_str is not None:
            return {
                "value_kind": "uncertainty",
                "value_std": v_str,
                "uncertainty_std": p_str,
                "uncertainty_type": "paren_stat",
                "format_notes": fn1 + fn2 + ["paren_stat_split"],
            }

    # 1. Censored inequality (<, <=, ≤, >, >=, ≥, ~, ≈)
    m_cens = re.match(r"^(<=|>=|≤|≥|<|>|~|≈)\s*(.+)$", s)
    if m_cens:
        op_raw = m_cens.group(1)
        op_map = {"≤": "<=", "≥": ">=", "≈": "~"}
        op = op_map.get(op_raw, op_raw)
        num_str, err, fnotes = normalize_numeric_token(m_cens.group(2).strip(), locale)
        if num_str is not None:
            res: Dict[str, Any] = {
                "value_kind": "censored",
                "qualifier_op": op,
                "format_notes": fnotes + ["censored_bound"],
            }
            if op in ("<", "<="):
                res["range_high_std"] = num_str
            elif op in (">", ">="):
                res["range_low_std"] = num_str
            else:
                res["range_low_std"] = num_str
                res["range_high_std"] = num_str
            return res

    # 2. Uncertainty a ± b or a +/- b
    m_pm = re.match(r"^(.+?)\s*(?:±|\+/-)\s*(.+)$", s)
    if m_pm:
        v_str, v_err, fn1 = normalize_numeric_token(m_pm.group(1).strip(), locale)
        u_str, u_err, fn2 = normalize_numeric_token(m_pm.group(2).strip(), locale)
        if v_str is not None and u_str is not None:
            return {
                "value_kind": "uncertainty",
                "value_std": v_str,
                "uncertainty_std": u_str.lstrip("+-"),
                "uncertainty_type": "pm",
                "format_notes": fn1 + fn2 + ["pm_split"],
            }
        return {"value_kind": "unparseable", "error_code": v_err or u_err or "unparseable_value", "format_notes": []}

    # 3. Parenthetical last-digit uncertainty: e.g. 5.23(4) -> 5.23 ± 0.04
    m_paren = re.match(r"^([+-]?\d+(?:[.,]\d+)?)\((\d+)\)$", s)
    if m_paren:
        v_str, v_err, fn1 = normalize_numeric_token(m_paren.group(1), locale)
        if v_str is not None:
            dp = decimal_places_of(v_str)
            u_digits = Decimal(m_paren.group(2))
            unc_d = u_digits.scaleb(-dp)
            return {
                "value_kind": "uncertainty",
                "value_std": v_str,
                "uncertainty_std": dec_to_plain_str(unc_d),
                "uncertainty_type": "paren_last_digit",
                "format_notes": fn1 + ["paren_uncertainty_split"],
            }

    # 4. Range: 180–220, 1.2~1.8, 180 to 220, [10, 20], 10 - 20 (avoid matching negative scientific exp like 4.7e-5)
    m_br = re.match(r"^\[(.+?),\s*(.+?)\]$", s)
    if m_br:
        lo, e1, fn1 = normalize_numeric_token(m_br.group(1), locale)
        hi, e2, fn2 = normalize_numeric_token(m_br.group(2), locale)
        if lo is not None and hi is not None:
            return {"value_kind": "range", "range_low_std": lo, "range_high_std": hi, "format_notes": fn1 + fn2 + ["range_split"]}

    m_rng = re.match(r"^(.+?)\s*(?:–|—|~|to)\s*(.+)$", s, re.I)
    if not m_rng:
        # Hyphen range only when NOT scientific notation and left ends with digit
        if not re.search(r"[eE][+-]?\d|10\s*\^?\s*-", s):
            m_rng = re.match(r"^([+-]?\d[\d., ]*)\s*-\s*([+-]?\d[\d., ]*)$", s)
    if m_rng:
        lo, e1, fn1 = normalize_numeric_token(m_rng.group(1).strip(), locale)
        hi, e2, fn2 = normalize_numeric_token(m_rng.group(2).strip(), locale)
        if lo is not None and hi is not None:
            return {"value_kind": "range", "range_low_std": lo, "range_high_std": hi, "format_notes": fn1 + fn2 + ["range_split"]}

    # 5. Point numeric
    v_str, err, fnotes = normalize_numeric_token(s, locale)
    if v_str is not None:
        return {"value_kind": "point", "value_std": v_str, "format_notes": fnotes}

    # If contains digits -> unparseable (don't silently hide corrupt numeric string as harmless text)
    if re.search(r"\d", s):
        return {"value_kind": "unparseable", "error_code": err or "unparseable_value", "format_notes": []}

    return {"value_kind": "text", "value_std": s, "format_notes": []}


# ---------------------------------------------------------------------------
# Main Engine Class
# ---------------------------------------------------------------------------

class CleaningEngine:
    def __init__(
        self,
        work_dir: Path,
        out_dir: Path,
        override: Dict[str, Any],
        review_cfg: Dict[str, Any],
        target_system: str = "discipline",
        locale: str = "auto",
        export_xlsx: bool = True,
    ) -> None:
        self.work_dir = work_dir
        self.out_dir = out_dir
        self.res = load_resources()
        self.algebra = UnitAlgebra(self.res["units"])
        self.override = override or {}
        self.review_cfg = review_cfg or {}
        self.target_system = target_system
        self.export_xlsx = export_xlsx

        # Resolve effective locale
        ov_loc = str(self.override.get("decimal_locale") or self.override.get("locale") or "").strip().lower()
        if ov_loc in ("eu", "us", "auto"):
            self.locale = ov_loc
        elif self.override.get("decimal_comma") is True or self.override.get("eu_decimal") is True:
            self.locale = "eu"
        else:
            self.locale = locale

        self.locale_by_source: Dict[str, str] = {
            str(k): str(v).lower() for k, v in (self.override.get("locale_by_source") or {}).items()
        }

        # Build lookup tables
        self.missing_map: Dict[str, str] = {}
        for cls, toks in self.res["missing_syn"].get("missing_tokens", {}).items():
            for t in toks:
                self.missing_map[t.lower()] = cls
        for extra_tok in (self.override.get("missing_tokens") or []):
            self.missing_map[str(extra_tok).strip().lower()] = "not_reported"

        self.sentinels: Set[str] = {str(x).lower() for x in self.res["missing_syn"].get("sentinel_placeholders", [])}
        self.mojibake_map: Dict[str, str] = dict(self.res["missing_syn"].get("mojibake_replacements", {}))

        self.material_synonyms: Dict[str, str] = {
            k.lower(): v for k, v in self.res["missing_syn"].get("material_synonyms", {}).items()
        }
        for k, v in (self.override.get("synonyms") or {}).items():
            self.material_synonyms[str(k).strip().lower()] = str(v).strip()
        for k, v in (self.override.get("material_synonyms") or {}).items():
            self.material_synonyms[str(k).strip().lower()] = str(v).strip()

        self.condition_synonyms: Dict[str, str] = {
            k.lower(): v for k, v in self.res["missing_syn"].get("condition_synonyms", {}).items()
        }
        for k, v in (self.override.get("context_synonyms") or {}).items():
            self.condition_synonyms[str(k).strip().lower()] = str(v).strip()

        self.metric_alias_map: Dict[str, str] = {}
        self.metric_catalog: Dict[str, Dict[str, Any]] = dict(self.res["fields"].get("metric_k_catalog", {}))
        for mkey, minfo in self.metric_catalog.items():
            self.metric_alias_map[mkey.lower()] = mkey
            for al in minfo.get("aliases", []):
                self.metric_alias_map[str(al).strip().lower()] = mkey
        for k, v in (self.override.get("property_synonyms") or {}).items():
            self.metric_alias_map[str(k).strip().lower()] = str(v).strip()

        self.col_alias_map: Dict[str, str] = {}
        for canon, aliases in self.res["fields"].get("column_aliases", {}).items():
            self.col_alias_map[norm_key(canon)] = canon
            for al in aliases:
                self.col_alias_map[norm_key(al)] = canon
        for k, v in (self.override.get("field_map") or {}).items():
            if isinstance(v, str):
                self.col_alias_map[norm_key(k)] = v

        self.cond_col_hints: Set[str] = {norm_key(x) for x in self.res["fields"].get("condition_column_hints", [])}
        self.non_merge_res: List[re.Pattern] = [
            re.compile(p, re.I) for p in self.res["missing_syn"].get("non_mergeable_form_patterns", [])
        ]

        self.bounds: Dict[str, List[float]] = dict(self.res["fields"].get("physical_bounds", {}))
        for k, v in (self.override.get("bounds") or {}).items():
            if isinstance(v, list) and len(v) == 2:
                self.bounds[str(k)] = [float(v[0]), float(v[1])]

        self.change_log: List[Dict[str, str]] = []
        self.review_queue: List[Dict[str, str]] = []
        self.duplicates_log: List[Dict[str, str]] = []
        self.skipped_conversions: List[Dict[str, str]] = []
        self.synonym_table: List[Dict[str, str]] = []
        self.mapped_columns: Dict[str, str] = {}
        self.unmapped_columns: List[str] = []
        self.applied_reviews: List[Dict[str, Any]] = []
        self.rejected_reviews: List[Dict[str, Any]] = []
        self.review_by_row: Dict[str, List[str]] = defaultdict(list)
        self.blocking_rows: Set[str] = set()
        self.rules_applied: Counter = Counter()

    def _add_change(
        self,
        row_id: str,
        field: str,
        change_kind: str,
        before: str,
        after: str,
        rule_id: str,
        sub_code: str = "",
        formula: str = "",
        factor_or_note: str = "",
        source_locator: str = "",
    ) -> None:
        cid = f"CHG-{len(self.change_log) + 1:04d}"
        self.change_log.append({
            "change_id": cid,
            "row_id": row_id,
            "field": field,
            "change_kind": change_kind,
            "before": before,
            "after": after,
            "rule_id": rule_id,
            "sub_code": sub_code,
            "formula": formula,
            "factor_or_note": factor_or_note,
            "source_locator": source_locator,
        })
        self.rules_applied[rule_id] += 1

    def _add_review(
        self,
        tier: str,
        severity: str,
        code: str,
        rule_id: str,
        row_ids: Sequence[str],
        source_locators: Sequence[str],
        observed: str,
        issue: str,
        suggested_action: str,
        arithmetic_evidence: str = "",
    ) -> str:
        rid = f"REV-{len(self.review_queue) + 1:04d}"
        rlist = [str(x) for x in row_ids if str(x)]
        llist = [str(x) for x in source_locators if str(x)]
        self.review_queue.append({
            "review_id": rid,
            "tier": tier,
            "severity": severity,
            "code": code,
            "rule_id": rule_id,
            "row_ids": "; ".join(rlist),
            "source_locators": "; ".join(llist),
            "observed": observed,
            "issue": issue,
            "arithmetic_evidence": arithmetic_evidence,
            "suggested_action": suggested_action,
        })
        for r in rlist:
            self.review_by_row[r].append(rid)
            if tier == "A_blocking":
                self.blocking_rows.add(r)
        return rid

    def _extract_header_unit(self, col_name: str) -> Tuple[str, str]:
        m = re.match(r"^(.+?)\s*[\(\[（【]([^()\[\]（）【】]{1,24})[\)\]）】]\s*$", col_name.strip())
        if m:
            u = m.group(2).strip()
            if self.algebra.parse(u).valid:
                return m.group(1).strip(), u
        return col_name.strip(), ""

    def _verify_reviews(self) -> Dict[str, List[Dict[str, Any]]]:
        """R12: Verify verbatim quotes for review decisions before applying."""
        raw_decs = (
            self.review_cfg.get("decisions")
            or self.review_cfg.get("review_decisions")
            or ([] if not isinstance(self.review_cfg, list) else self.review_cfg)
        )
        if not raw_decs:
            return {}
        corpus = load_reference_corpus(self.work_dir)
        by_row: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

        for idx, dec in enumerate(raw_decs):
            if not isinstance(dec, dict):
                continue
            action = str(dec.get("action") or dec.get("decision") or "").strip().lower()
            row_id = str(dec.get("row_id") or "").strip()
            dec_id = str(dec.get("decision_id") or f"R12-{idx + 1:02d}")
            if action in ("accept", "no_change", ""):
                continue
            basis = dec.get("basis") if isinstance(dec.get("basis"), dict) else {}
            quote = str(basis.get("quote") or dec.get("quote") or "").strip()
            norm_q = norm_quote(quote)
            matched = len(norm_q) >= 2 and any(norm_q in doc for doc in corpus)
            if not matched:
                rej = dict(dec)
                rej["decision_id"] = dec_id
                rej["status"] = "rejected"
                rej["reason"] = "review_decision_basis_unverified: basis.quote not found verbatim in source snapshots"
                self.rejected_reviews.append(rej)
                self._add_review(
                    tier="A_blocking",
                    severity="high",
                    code="review_decision_basis_unverified",
                    rule_id="R12",
                    row_ids=[row_id] if row_id else [],
                    source_locators=[str(basis.get("locator") or "")],
                    observed=quote[:120],
                    issue=f"复核决策 {dec_id}（{action}）所附原文引语未能在源文件中逐字命中，已驳回未生效。",
                    suggested_action="请核对原文并粘贴逐字原文短引后重新提交复核。",
                )
                continue
            app = dict(dec)
            app["decision_id"] = dec_id
            app["action"] = action
            app["status"] = "applied"
            self.applied_reviews.append(app)
            if row_id:
                by_row[row_id].append(app)
        return by_row

    # ------------------------------------------------------------------
    # Measurement Record Ingestion (Long + Wide + Extra Candidates)
    # ------------------------------------------------------------------

    def _load_all_inputs(
        self, extra_records_path: Optional[Path]
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        manifest_path = self.work_dir / "intake_manifest.json"
        manifest = load_json(manifest_path) if manifest_path.exists() else {"files": [], "case_hints": {}}
        raw_path = self.work_dir / "raw_records.json"
        raw_obj = load_json(raw_path) if raw_path.exists() else {"datasets": []}

        # Merge case_hints from intake if override didn't set them
        case_hints = manifest.get("case_hints") if isinstance(manifest.get("case_hints"), dict) else {}
        if case_hints and not self.override.get("target_units") and isinstance(case_hints.get("target_units"), dict):
            self.override["target_units"] = case_hints["target_units"]

        datasets = list(raw_obj.get("datasets", [])) if isinstance(raw_obj, dict) else []
        extra_snapshot: List[Dict[str, Any]] = []

        if extra_records_path and extra_records_path.exists():
            ex_obj = load_json(extra_records_path)
            if isinstance(ex_obj, dict) and isinstance(ex_obj.get("datasets"), list):
                datasets.extend(ex_obj["datasets"])
                for ds in ex_obj["datasets"]:
                    for r in ds.get("rows", []):
                        extra_snapshot.append(r)
            else:
                flat = ex_obj.get("records", []) if isinstance(ex_obj, dict) else (ex_obj if isinstance(ex_obj, list) else [])
                rows_wrapped = []
                for i, rec in enumerate(flat, start=1):
                    if not isinstance(rec, dict):
                        continue
                    rid = str(rec.get("row_id") or f"EX-R{i:04d}")
                    snap_item = dict(rec)
                    snap_item["row_id"] = rid
                    extra_snapshot.append(snap_item)
                    rows_wrapped.append({
                        "row_id": rid,
                        "source_id": str(rec.get("source_id") or "S1"),
                        "source_locator": str(rec.get("source_locator") or ""),
                        "record_layer": str(rec.get("record_layer") or "primary_obs"),
                        "raw_cells": rec,
                    })
                if rows_wrapped:
                    datasets.append({
                        "dataset_id": "D_EXTRA",
                        "source_id": "EXTRA",
                        "source_file": extra_records_path.name,
                        "table_name": "extra_records",
                        "record_kind": "measurement",
                        "layout": "long",
                        "columns": list(rows_wrapped[0]["raw_cells"].keys()),
                        "rows": rows_wrapped,
                    })

        meas_items: List[Dict[str, Any]] = []
        bib_items: List[Dict[str, Any]] = []

        for ds in datasets:
            rkind = str(ds.get("record_kind") or "measurement").lower()
            layout = str(ds.get("layout") or "long").lower()
            cols = list(ds.get("columns") or [])
            rows = list(ds.get("rows") or [])
            wide_outcomes = list(ds.get("wide_outcome_columns") or [])
            ov_wide = self.override.get("wide_outcome_columns")
            if isinstance(ov_wide, list) and ov_wide:
                wide_outcomes = [c for c in cols if c in ov_wide]
                layout = "wide" if wide_outcomes else layout

            # Map columns for this dataset
            col_to_canon: Dict[str, str] = {}
            for c in cols:
                c_clean, _ = self._extract_header_unit(c)
                nk = norm_key(c)
                nk_clean = norm_key(c_clean)
                if nk in self.col_alias_map:
                    col_to_canon[c] = self.col_alias_map[nk]
                    self.mapped_columns[c] = self.col_alias_map[nk]
                elif nk_clean in self.col_alias_map:
                    col_to_canon[c] = self.col_alias_map[nk_clean]
                    self.mapped_columns[c] = self.col_alias_map[nk_clean]
                elif nk in self.cond_col_hints or nk_clean in self.cond_col_hints:
                    col_to_canon[c] = f"condition:{c_clean}"
                    self.mapped_columns[c] = f"condition:{c_clean}"
                elif layout == "wide" and c in wide_outcomes:
                    col_to_canon[c] = f"wide_outcome:{c}"
                    self.mapped_columns[c] = f"wide_outcome:{c}"
                else:
                    if c not in self.unmapped_columns:
                        self.unmapped_columns.append(c)

            if rkind == "biblio":
                for row in rows:
                    bib_items.append({"dataset": ds, "col_map": col_to_canon, "row": row})
                continue

            # Auto-promote semi-wide tables (e.g. "样品名称, 抗压强度, 单位, 龄期") that have no explicit
            # raw_value column but contain 1+ unmapped numeric/measurement-like metric columns.
            if (
                "raw_value" not in col_to_canon.values()
                and not (layout == "wide" and wide_outcomes)
                and rows
            ):
                inferred_wide: List[str] = []
                for c in cols:
                    if c in col_to_canon:
                        continue
                    vals = []
                    for r_chk in rows[:50]:
                        rc_chk = r_chk.get("raw_cells") if isinstance(r_chk.get("raw_cells"), dict) else r_chk
                        v_chk = str(rc_chk.get(c) or "").strip()
                        if v_chk:
                            vals.append(v_chk)
                    if not vals:
                        continue
                    meas_hits = sum(
                        1 for v_chk in vals
                        if re.search(r"\d", v_chk) or v_chk.lower() in self.missing_map
                    )
                    if meas_hits / len(vals) >= 0.6:
                        inferred_wide.append(c)
                if inferred_wide:
                    wide_outcomes = inferred_wide
                    layout = "wide"
                    for oc in wide_outcomes:
                        col_to_canon[oc] = f"wide_outcome:{oc}"
                        self.mapped_columns[oc] = f"wide_outcome:{oc}"
                        if oc in self.unmapped_columns:
                            self.unmapped_columns.remove(oc)

            # Detect paired unit columns in wide tables (e.g. "Temperature" + "Unit_T", "Temp" + "Temp_unit")
            paired_unit_cols: Dict[str, str] = {}
            used_as_paired_unit: Set[str] = set()
            for idx_c, c in enumerate(cols):
                if c in col_to_canon:
                    continue
                nk_c = norm_key(c)
                if re.match(r"^(?:unit|uom|单位)", nk_c) or re.search(r"(?:unit|uom|单位)$", nk_c):
                    # Try matching stem to another column or adjacent left column
                    stem = re.sub(r"^(?:unit|uom|单位)|(?:unit|uom|单位)$", "", nk_c)
                    target_c: Optional[str] = None
                    if stem:
                        for cand in cols:
                            if cand == c:
                                continue
                            cand_nk = norm_key(self._extract_header_unit(cand)[0])
                            if cand_nk == stem or cand_nk.startswith(stem) or stem.startswith(cand_nk):
                                target_c = cand
                                break
                    if target_c is None and idx_c > 0:
                        left_c = cols[idx_c - 1]
                        if col_to_canon.get(left_c) not in ("entity", "row_id", "source_id", "replicate_id"):
                            target_c = left_c
                    if target_c is not None:
                        paired_unit_cols[target_c] = c
                        used_as_paired_unit.add(c)
                        col_to_canon[c] = f"paired_unit:{target_c}"
                        self.mapped_columns[c] = f"paired_unit:{target_c}"
                        if c in self.unmapped_columns:
                            self.unmapped_columns.remove(c)

            # Promote condition column paired with an explicit heterogeneous unit column (e.g. Temperature + Unit_T)
            # into wide_outcomes so its mixed units (°F/°C/K) are deterministically standardized & audited too.
            if layout == "wide" and paired_unit_cols:
                for tc in list(paired_unit_cols.keys()):
                    if tc not in wide_outcomes and col_to_canon.get(tc, "").startswith("condition:"):
                        wide_outcomes.insert(0, tc)

            if layout == "wide" and wide_outcomes:
                # Unpivot wide rows into atomic single-metric rows
                single_outcome = len(wide_outcomes) == 1
                for row in rows:
                    raw_cells = row.get("raw_cells") if isinstance(row.get("raw_cells"), dict) else row
                    base_rid = str(row.get("row_id") or "")
                    for c_idx, oc in enumerate(wide_outcomes, start=1):
                        val_lit = "" if raw_cells.get(oc) is None else str(raw_cells.get(oc))
                        m_name, hdr_unit = self._extract_header_unit(oc)
                        paired_u_col = paired_unit_cols.get(oc)
                        paired_u_val = str(raw_cells.get(paired_u_col) or "").strip() if paired_u_col else ""
                        if single_outcome and base_rid:
                            unpiv_rid = base_rid
                        else:
                            slug = re.sub(r"[^A-Za-z0-9]+", "", oc)[:12] or f"c{c_idx}"
                            unpiv_rid = f"{base_rid}_{slug}"
                        meas_items.append({
                            "row_id": unpiv_rid,
                            "parent_row_id": base_rid,
                            "source_id": str(row.get("source_id") or ds.get("source_id") or "S1"),
                            "source_locator": f"{row.get('source_locator', '')} [{oc}]".strip(),
                            "record_layer": str(row.get("record_layer") or "primary_obs"),
                            "col_map": col_to_canon,
                            "raw_cells": raw_cells,
                            "wide_metric": m_name,
                            "wide_raw_value": val_lit,
                            "wide_header_unit": hdr_unit,
                            "wide_paired_unit": paired_u_val,
                            "paired_unit_cols": paired_unit_cols,
                        })
            else:
                for row in rows:
                    raw_cells = row.get("raw_cells") if isinstance(row.get("raw_cells"), dict) else row
                    meas_items.append({
                        "row_id": str(row.get("row_id") or ""),
                        "parent_row_id": "",
                        "source_id": str(row.get("source_id") or ds.get("source_id") or "S1"),
                        "source_locator": str(row.get("source_locator") or ""),
                        "record_layer": str(row.get("record_layer") or "primary_obs"),
                        "col_map": col_to_canon,
                        "raw_cells": raw_cells,
                        "wide_metric": "",
                        "wide_raw_value": None,
                        "wide_header_unit": "",
                        "wide_paired_unit": "",
                        "paired_unit_cols": paired_unit_cols,
                    })

        return manifest, meas_items, bib_items, extra_snapshot

    # ------------------------------------------------------------------
    # R05 Bibliographic Cleaning & Deduplication
    # ------------------------------------------------------------------

    def _process_biblio(self, bib_items: List[Dict[str, Any]]) -> List[Dict[str, str]]:
        cleaned_bib: List[Dict[str, str]] = []
        for idx, item in enumerate(bib_items, start=1):
            row = item["row"]
            col_map = item["col_map"]
            cells = row.get("raw_cells") if isinstance(row.get("raw_cells"), dict) else row
            rid = str(row.get("row_id") or f"BIB-R{idx:04d}")
            src_id = str(row.get("source_id") or "S1")
            loc = str(row.get("source_locator") or "")
            rule_ids: List[str] = ["R01", "R05"]
            rev_ids: List[str] = []

            def get_field(canon_name: str, fallback_keys: Sequence[str] = ()) -> str:
                for orig_c, mapped in col_map.items():
                    if mapped == canon_name and cells.get(orig_c) not in (None, ""):
                        return str(cells.get(orig_c))
                for fk in fallback_keys:
                    if cells.get(fk) not in (None, ""):
                        return str(cells.get(fk))
                return ""

            title_raw = get_field("bib_title", ("title", "TI"))
            authors_raw = get_field("bib_authors", ("author", "authors", "AU"))
            journal_raw = get_field("bib_journal", ("journal", "JO", "T2"))
            year_raw = get_field("bib_year", ("year", "pub_year", "PY"))
            online_raw = get_field("bib_online_date", ("online_first_date", "DA", "epub_date"))
            doi_raw = get_field("bib_doi", ("doi", "DO"))
            pmid_raw = get_field("bib_pmid", ("pmid", "PMID", "AN"))
            arxiv_raw = get_field("bib_arxiv", ("arxiv", "arxiv_id", "eprint"))

            # R02 Encoding + LaTeX decode on title/authors/journal
            title_std, t_notes, t_fffd = repair_encoding_text(title_raw, self.mojibake_map, is_biblio=True)
            authors_std, a_notes, a_fffd = repair_encoding_text(authors_raw, self.mojibake_map, is_biblio=True)
            journal_std, j_notes, j_fffd = repair_encoding_text(journal_raw, self.mojibake_map, is_biblio=True)
            if t_notes or a_notes or j_notes:
                rule_ids.append("R02")
                if title_std != title_raw:
                    self._add_change(rid, "title_std", "format", title_raw, title_std, "R02", "FMT-ENC", "", ",".join(t_notes), loc)
                if authors_std != authors_raw:
                    self._add_change(rid, "authors_std", "format", authors_raw, authors_std, "R02", "FMT-ENC", "", ",".join(a_notes), loc)
            if t_fffd or a_fffd or j_fffd:
                rev_ids.append(self._add_review("A_blocking", "high", "unrecoverable_mojibake", "R02", [rid], [loc], title_raw[:80], "书目字段含不可恢复乱码 U+FFFD。", "请核对原始题录文件编码。"))

            # Strip outer BibTeX braces cleanly
            title_std = re.sub(r"[{}]", "", title_std).strip()
            authors_std = re.sub(r"[{}]", "", authors_std).strip()
            journal_std = re.sub(r"[{}]", "", journal_std).strip()

            # Normalize DOI
            doi_std = ""
            doi_valid = ""
            if doi_raw.strip():
                d_clean = doi_raw.strip()
                d_clean = re.sub(r"^https?://(?:dx\.)?doi\.org/", "", d_clean, flags=re.I)
                d_clean = re.sub(r"^doi\s*:\s*", "", d_clean, flags=re.I).strip().lower()
                if DOI_VALID_RE.match(d_clean):
                    doi_std = d_clean
                    doi_valid = "syntax_valid_only"
                    if doi_std != doi_raw.strip():
                        self._add_change(rid, "doi_std", "format", doi_raw, doi_std, "R05", "FMT-BIB", "", "仅语法合法，非在线注册验证", loc)
                else:
                    doi_std = ""
                    doi_valid = "invalid"
                    rev_ids.append(self._add_review(
                        "A_blocking", "high", "invalid_doi", "R05", [rid], [loc], doi_raw,
                        f"DOI 语法非法（{doi_raw}），已置空未强行补全。",
                        "请回原文献核查正确 DOI。",
                    ))

            # Normalize PMID
            pmid_std = ""
            if pmid_raw.strip():
                pm_clean = re.sub(r"^pmid\s*:\s*", "", pmid_raw.strip(), flags=re.I).strip()
                if re.match(r"^\d{4,10}$", pm_clean):
                    pmid_std = pm_clean
                else:
                    rev_ids.append(self._add_review(
                        "A_blocking", "medium", "invalid_pmid", "R05", [rid], [loc], pmid_raw,
                        f"PMID 格式异常（{pmid_raw}），已置空。",
                        "请核查原文 PubMed 编号。",
                    ))

            # Normalize arXiv
            arxiv_std = ""
            if arxiv_raw.strip():
                ma = ARXIV_CLEAN_RE.search(arxiv_raw.strip())
                if ma:
                    arxiv_std = ma.group(1).lower()

            # Dual pub_year + online_first_date preservation
            pub_year = ""
            if year_raw.strip():
                my = re.search(r"\b(\d{4})\b", year_raw.strip())
                if my and 1400 <= int(my.group(1)) <= 2100:
                    pub_year = my.group(1)
                else:
                    rev_ids.append(self._add_review(
                        "A_blocking", "medium", "invalid_year", "R05", [rid], [loc], year_raw,
                        f"出版年份超出有效范围 1400–2100（{year_raw}），已置空。",
                        "请核对原刊卷期年份。",
                    ))

            online_std = ""
            if online_raw.strip():
                # Normalize YYYY/MM/DD or YYYY-MM-DD -> YYYY-MM-DD
                md = re.match(r"^(\d{4})[/.-](\d{1,2})[/.-](\d{1,2})", online_raw.strip())
                if md:
                    online_std = f"{md.group(1)}-{int(md.group(2)):02d}-{int(md.group(3)):02d}"
                    if online_std != online_raw.strip():
                        self._add_change(rid, "online_first_date", "format", online_raw, online_std, "R05", "FMT-BIB", "", "ISO日期统一，与卷期年并存", loc)
                else:
                    online_std = online_raw.strip()

            cleaned_bib.append({
                "row_id": rid,
                "source_id": src_id,
                "source_locator": loc,
                "title_raw": title_raw,
                "title_std": title_std,
                "authors_std": authors_std,
                "journal_std": journal_std,
                "pub_year": pub_year,
                "online_first_date": online_std,
                "doi_std": doi_std,
                "doi_syntax_valid": doi_valid,
                "pmid_std": pmid_std,
                "arxiv_std": arxiv_std,
                "dup_status": "unique",
                "duplicate_of": "",
                "merged_row_ids": "",
                "rule_ids": ";".join(dict.fromkeys(rule_ids)),
                "review_ids": ";".join(rev_ids),
            })

        # Bibliographic dedup & identifier_conflict detection
        def norm_title_key(r: Dict[str, str]) -> str:
            t = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", unicodedata.normalize("NFKC", r["title_std"]).lower())
            first_au = re.split(r"[,;\s]+", r["authors_std"].strip().lower())[0] if r["authors_std"].strip() else ""
            return f"{t}|{first_au}|{r['pub_year']}"

        def norm_title_cmp(r: Dict[str, str]) -> str:
            t = unicodedata.normalize("NFKD", r["title_std"])
            t = "".join(ch for ch in t if not unicodedata.combining(ch))
            return re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", t.lower())

        def first_surname(r: Dict[str, str]) -> str:
            a = r["authors_std"].strip()
            if not a:
                return ""
            first = re.split(r"\s+and\s+|;", a, maxsplit=1, flags=re.I)[0].strip()
            if "," in first:
                sn = first.split(",", 1)[0]
            else:
                toks = first.split()
                sn = toks[-1] if toks else first
            sn = unicodedata.normalize("NFKD", sn)
            sn = "".join(ch for ch in sn if not unicodedata.combining(ch))
            return re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", sn.lower())

        doi_index: Dict[str, int] = {}
        title_index: Dict[str, int] = {}
        for i, rec in enumerate(cleaned_bib):
            match_idx: Optional[int] = None
            match_reason = ""
            if rec["doi_std"] and rec["doi_std"] in doi_index:
                match_idx = doi_index[rec["doi_std"]]
                match_reason = "doi"
            else:
                tk = norm_title_key(rec)
                if tk and tk in title_index:
                    match_idx = title_index[tk]
                    match_reason = "title"

            if match_idx is not None:
                rep = cleaned_bib[match_idx]
                # Check same-DOI cross-title/author/year collision (prevents merging unrelated papers with a bad DOI!)
                title_conflict = False
                author_conflict = False
                year_conflict = False
                sim = 1.0
                if match_reason == "doi":
                    t1, t2 = norm_title_cmp(rep), norm_title_cmp(rec)
                    if t1 and t2:
                        sim = difflib.SequenceMatcher(None, t1, t2).ratio()
                        if sim < 0.75:
                            title_conflict = True
                    a1, a2 = first_surname(rep), first_surname(rec)
                    if a1 and a2 and a1 != a2:
                        author_conflict = True
                    if rep["pub_year"] and rec["pub_year"]:
                        try:
                            if abs(int(rep["pub_year"]) - int(rec["pub_year"])) > 2:
                                year_conflict = True
                        except ValueError:
                            pass

                doi_conflict = bool(rep["doi_std"] and rec["doi_std"] and rep["doi_std"] != rec["doi_std"])
                pmid_conflict = bool(rep["pmid_std"] and rec["pmid_std"] and rep["pmid_std"] != rec["pmid_std"])
                if title_conflict or author_conflict or year_conflict or doi_conflict or pmid_conflict:
                    if title_conflict or author_conflict or year_conflict:
                        observed = (
                            f"同 DOI={rep['doi_std']} 但题名/作者冲突："
                            f"T1=({rep['title_std'][:60]}) vs T2=({rec['title_std'][:60]}); title_sim={sim:.2f}"
                        )
                        issue = "DOI 相同但标题或首作者明显冲突（疑似 DOI 碰撞或错贴），已阻断自动合并。"
                    else:
                        observed = f"DOI=({rep['doi_std']} vs {rec['doi_std']}), PMID=({rep['pmid_std']} vs {rec['pmid_std']})"
                        issue = "两条同名/同标识题录的 DOI 或 PMID 互相冲突，已阻断自动合并。"
                    rev_id = self._add_review(
                        "A_blocking", "high", "identifier_conflict", "R05",
                        [rep["row_id"], rec["row_id"]],
                        [rep["source_locator"], rec["source_locator"]],
                        observed, issue,
                        "请人工核对两条题录是否为同一篇文献并确认正确标识号。",
                    )
                    rep["review_ids"] = ";".join(filter(None, [rep["review_ids"], rev_id]))
                    rec["review_ids"] = ";".join(filter(None, [rec["review_ids"], rev_id]))
                    rec["dup_status"] = "identifier_conflict"
                    rep["dup_status"] = "identifier_conflict"
                    self.duplicates_log.append({
                        "group_id": f"DUP-{len(self.duplicates_log) + 1:04d}",
                        "verdict": "identifier_conflict",
                        "group_key": f"biblio|conflict|{rep['doi_std'] or norm_title_key(rep)}",
                        "row_ids": f"{rep['row_id']}; {rec['row_id']}",
                        "values_seen": f"{rep['title_std'][:60]} || {rec['title_std'][:60]}",
                        "rel_diff_pct": "",
                        "reason": "同 DOI 但标题/作者/年份不兼容或标识互相冲突，禁止自动合并，双边保留待人工裁决。",
                    })
                else:
                    # Safe field completeness merge onto representative while keeping non-destructive duplicate row
                    rec["dup_status"] = "duplicate_record"
                    rec["duplicate_of"] = rep["row_id"]
                    merged = list(filter(None, rep["merged_row_ids"].split(";")))
                    merged.append(rec["row_id"])
                    rep["merged_row_ids"] = ";".join(merged)
                    if not rep["online_first_date"] and rec["online_first_date"]:
                        rep["online_first_date"] = rec["online_first_date"]
                    if not rep["pmid_std"] and rec["pmid_std"]:
                        rep["pmid_std"] = rec["pmid_std"]
                    if not rep["doi_std"] and rec["doi_std"]:
                        rep["doi_std"] = rec["doi_std"]
                        rep["doi_syntax_valid"] = rec["doi_syntax_valid"]
                    self.duplicates_log.append({
                        "group_id": f"DUP-{len(self.duplicates_log) + 1:04d}",
                        "verdict": "duplicate_record",
                        "group_key": f"biblio|{rep['doi_std'] or norm_title_key(rep)}",
                        "row_ids": f"{rep['row_id']}; {rec['row_id']}",
                        "values_seen": rep["title_std"][:80],
                        "rel_diff_pct": "0",
                        "reason": "同 DOI 或同标题+首作者+年份且无标识冲突，已保留代表行并合并互补元数据。",
                    })
            else:
                if rec["doi_std"]:
                    doi_index[rec["doi_std"]] = i
                tk = norm_title_key(rec)
                if tk:
                    title_index[tk] = i

        # Link arXiv preprints to matching published journal versions without dropping either record
        for idx, rec in enumerate(cleaned_bib):
            if rec["dup_status"] != "unique" or not rec["arxiv_std"]:
                continue
            jl = rec["journal_std"].lower()
            if rec["doi_std"] and "arxiv" not in jl and "preprint" not in jl:
                continue
            t_pre, a_pre = norm_title_cmp(rec), first_surname(rec)
            best_idx: Optional[int] = None
            best_sim = 0.0
            for j, pub in enumerate(cleaned_bib):
                if j == idx or pub["dup_status"] in ("duplicate_record", "identifier_conflict"):
                    continue
                if not pub["doi_std"] or "arxiv" in pub["journal_std"].lower() or "preprint" in pub["journal_std"].lower():
                    continue
                t_pub = norm_title_cmp(pub)
                if not t_pre or not t_pub:
                    continue
                sim_p = difflib.SequenceMatcher(None, t_pre, t_pub).ratio()
                a_pub = first_surname(pub)
                year_ok = True
                if rec["pub_year"] and pub["pub_year"]:
                    try:
                        year_ok = abs(int(rec["pub_year"]) - int(pub["pub_year"])) <= 2
                    except ValueError:
                        pass
                if sim_p >= 0.90 and (not a_pre or not a_pub or a_pre == a_pub) and year_ok and sim_p > best_sim:
                    best_sim = sim_p
                    best_idx = j
            if best_idx is not None:
                pub = cleaned_bib[best_idx]
                rec["dup_status"] = "preprint_version"
                rec["duplicate_of"] = pub["row_id"]
                if not pub["arxiv_std"]:
                    pub["arxiv_std"] = rec["arxiv_std"]
                self.duplicates_log.append({
                    "group_id": f"DUP-{len(self.duplicates_log) + 1:04d}",
                    "verdict": "preprint_version",
                    "group_key": f"biblio|preprint|{rec['arxiv_std']}",
                    "row_ids": f"{pub['row_id']}; {rec['row_id']}",
                    "values_seen": f"{rec['title_std'][:80]} (title_sim={best_sim:.2f})",
                    "rel_diff_pct": "",
                    "reason": f"预印本 {rec['arxiv_std']} 与正式发表版 {pub['row_id']} 同源，保留双版本记录并关联。",
                })

        return cleaned_bib

    # ------------------------------------------------------------------
    # Full 12-Stage Measurement Pipeline
    # ------------------------------------------------------------------

    def run(self, extra_records_path: Optional[Path] = None) -> Dict[str, Any]:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        manifest, meas_items, bib_items, extra_snapshot = self._load_all_inputs(extra_records_path)
        verified_reviews = self._verify_reviews()

        cleaned_bib = self._process_biblio(bib_items)

        # Stage R01–R07: Parse and normalize each measurement row (keeping raw_value & raw_unit IMMUTABLE!)
        records: List[Dict[str, Any]] = []
        seen_row_ids: Set[str] = set()

        for idx, item in enumerate(meas_items, start=1):
            col_map = item["col_map"]
            raw_cells = item["raw_cells"]
            rid = item["row_id"] or f"R{idx:04d}"
            src_id = item["source_id"] or "S1"
            loc = item["source_locator"]
            rlayer = item["record_layer"] or "primary_obs"
            rule_ids: List[str] = ["R01"]

            def get_cell(canon: str, fallback: Sequence[str] = ()) -> str:
                for orig_c, mapped in col_map.items():
                    if mapped == canon and raw_cells.get(orig_c) not in (None, ""):
                        return str(raw_cells.get(orig_c))
                for fk in fallback:
                    if raw_cells.get(fk) not in (None, ""):
                        return str(raw_cells.get(fk))
                return ""

            # Allow per-row row_id / source_id / locator / record_layer overrides from columns
            c_rid = get_cell("row_id")
            if c_rid:
                rid = c_rid.strip()
            c_src = get_cell("source_id")
            if c_src:
                src_id = c_src.strip()
            c_loc = get_cell("source_locator")
            if c_loc:
                loc = c_loc.strip()
            c_layer = get_cell("record_layer")
            if c_layer.strip().lower() in ("primary_obs", "derived_stat", "secondary_cite", "figure_est"):
                rlayer = c_layer.strip().lower()

            if rid in seen_row_ids:
                self._add_review("A_blocking", "high", "duplicate_row_id", "R01", [rid], [loc], rid, f"输入行号 {rid} 重复。", "请修复输入表唯一行号后重跑。")
                rid = f"{rid}__dup{idx}"
            seen_row_ids.add(rid)

            if not loc:
                self._add_review("B_advisory", "low", "missing_source_locator", "R01", [rid], [""], rid, "该行缺少来源页码/表号定位，证据强度偏弱。", "建议补齐原文页码或表号。")

            entity_raw = get_cell("entity", ("entity_raw",))
            metric_raw = item["wide_metric"] if item["wide_metric"] else get_cell("metric", ("metric_raw",))
            raw_value = item["wide_raw_value"] if item["wide_raw_value"] is not None else get_cell("raw_value", ("value",))
            paired_u = item.get("wide_paired_unit", "")
            raw_unit = paired_u if paired_u else (item["wide_header_unit"] if item["wide_header_unit"] else get_cell("raw_unit", ("unit",)))
            denom_basis = get_cell("denominator_basis")
            stat_type = get_cell("stat_type")
            baseline = get_cell("baseline")
            quote = get_cell("quote")
            replicate_id = get_cell("replicate_id")

            # Collect condition columns + conditions cell (+ endpoint context in wide clinical/empirical tables)
            conds: Dict[str, str] = {}
            if item["wide_metric"]:
                ep_ctx = get_cell("metric", ("metric_raw",))
                if ep_ctx and ep_ctx.strip() and ep_ctx.strip().lower() != item["wide_metric"].strip().lower():
                    conds["endpoint"] = ep_ctx.strip()
            cond_raw_str = get_cell("conditions")
            if cond_raw_str:
                try:
                    parsed_c = json.loads(cond_raw_str)
                    if isinstance(parsed_c, dict):
                        for ck, cv in parsed_c.items():
                            conds[str(ck).strip()] = str(cv).strip()
                    else:
                        conds["condition"] = cond_raw_str.strip()
                except Exception:
                    conds["condition"] = cond_raw_str.strip()
            paired_u_map = item.get("paired_unit_cols") or {}
            for orig_c, mapped in col_map.items():
                if mapped.startswith("condition:"):
                    cname = mapped.split(":", 1)[1]
                    # Do not copy the metric currently being unpivoted into its own conditions
                    if item["wide_metric"] and norm_key(cname) == norm_key(item["wide_metric"]):
                        continue
                    cval = raw_cells.get(orig_c)
                    if cval not in (None, ""):
                        cval_s = str(cval).strip()
                        pu_col = paired_u_map.get(orig_c)
                        if pu_col:
                            pu_s = str(raw_cells.get(pu_col) or "").strip()
                            if pu_s:
                                # Normalize temperature condition (°F/K/°C) to °C so 176 °F, 353.15 K, and 80 °C match identically!
                                pu_parsed = self.algebra.parse(pu_s)
                                c_num, _, _ = normalize_numeric_token(cval_s, self.locale)
                                if pu_parsed.valid and (pu_parsed.is_affine or pu_parsed.dim == (0, 0, 0, 0, 1, 0, 0)) and c_num is not None:
                                    dst_c = self.algebra.parse("°C")
                                    if dst_c.valid:
                                        src_scale = pu_parsed.affine_scale if pu_parsed.is_affine else pu_parsed.to_si
                                        src_offset = pu_parsed.affine_offset if pu_parsed.is_affine else Decimal("0")
                                        slope_c = src_scale / dst_c.affine_scale
                                        inter_c = (src_offset - dst_c.affine_offset) / dst_c.affine_scale
                                        val_c = Decimal(c_num) * slope_c + inter_c
                                        val_c_q = val_c.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP).normalize()
                                        if val_c_q == val_c_q.to_integral_value():
                                            val_c_q = val_c_q.quantize(Decimal(1))
                                        cval_s = f"{dec_to_plain_str(val_c_q)} °C"
                                    else:
                                        cval_s = f"{cval_s} {pu_s}"
                                else:
                                    cval_s = f"{cval_s} {pu_s}"
                        conds[cname] = cval_s
            if replicate_id:
                conds["replicate_id"] = replicate_id.strip()

            # R02 Encoding repair on working copies (raw_value / raw_unit stay 100% untouched!)
            work_val, v_enc_notes, v_fffd = repair_encoding_text(raw_value, self.mojibake_map)
            work_unit, u_enc_notes, u_fffd = repair_encoding_text(raw_unit, self.mojibake_map)
            work_ent, e_enc_notes, e_fffd = repair_encoding_text(entity_raw, self.mojibake_map)
            work_met, m_enc_notes, m_fffd = repair_encoding_text(metric_raw, self.mojibake_map)

            if any(x for x in (v_enc_notes, u_enc_notes, e_enc_notes, m_enc_notes)):
                rule_ids.append("R02")
                if work_val != raw_value:
                    self._add_change(rid, "value_work", "format", raw_value, work_val, "R02", "FMT-ENC", "", ",".join(v_enc_notes), loc)
                if work_unit != raw_unit:
                    self._add_change(rid, "unit_std", "format", raw_unit, work_unit, "R02", "FMT-ENC", "", ",".join(u_enc_notes), loc)
            if v_fffd or u_fffd or e_fffd or m_fffd:
                self._add_review("A_blocking", "high", "unrecoverable_mojibake", "R02", [rid], [loc], f"{raw_value} {raw_unit}".strip(), "单元格含不可恢复乱码 U+FFFD。", "请回查原文件或原图确认文字。")

            # R03 Split inline unit from work_val if raw_unit is empty, or detect unit conflict
            if item["wide_header_unit"]:
                rule_ids.append("R03")
                self._add_change(rid, "raw_unit", "mapping", "", item["wide_header_unit"], "R03", "FMT-SYN", "", "从宽表表头拆出单位", loc)

            inline_unit = ""
            m_inline = re.match(
                r"^((?:<=|>=|≤|≥|<|>|~|≈)?\s*[+-]?\d[\d., ]*(?:\s*(?:±|\+/-)\s*[+-]?\d[\d., ]*|\(\d+\)|\s*[\(（][^()（）]+[\)）]|\s*\[[^\[\]]+\]|\s*(?:–|—|~|to|-)\s*[+-]?\d[\d., ]*)?)\s*([A-Za-z°℃℉μµΩΩÅÅ%‰][A-Za-z0-9°℃℉μµΩΩÅÅ%‰/^·•*()._-]*)$",
                work_val,
            )
            if m_inline:
                cand_u = m_inline.group(2).strip()
                if self.algebra.parse(cand_u).valid:
                    old_work_val = work_val
                    work_val = m_inline.group(1).strip()
                    inline_unit = cand_u
                    rule_ids.append("R03")
                    if work_val != old_work_val:
                        self._add_change(rid, "value_work", "format", old_work_val, work_val, "R03", "FMT-SYN", "", f"从数值单元格拆出内嵌单位 {inline_unit}", loc)
                    if not work_unit:
                        work_unit = inline_unit
                        self._add_change(rid, "unit_std", "mapping", "", inline_unit, "R03", "FMT-SYN", "", "从数值单元格拆出内嵌单位", loc)
                    elif self.algebra.parse(work_unit).canonical != self.algebra.parse(inline_unit).canonical:
                        self._add_review(
                            "A_blocking", "high", "header_cell_unit_conflict", "R03", [rid], [loc],
                            f"列单位={raw_unit} vs 格内单位={inline_unit}",
                            "单位列与数值格内嵌单位互相冲突，未擅自择一。",
                            "请回原文核对正确单位。",
                        )

            # R12 Apply verified review decision on unit/synonym/exclude if present for this row
            row_reviews = verified_reviews.get(rid, [])
            review_forced_unit = ""
            review_excluded = False
            for rdec in row_reviews:
                act = rdec["action"]
                if act == "set_unit":
                    new_u = str(rdec.get("new_unit") or rdec.get("unit") or rdec.get("value") or "").strip()
                    if new_u:
                        old_u = work_unit
                        work_unit = new_u
                        review_forced_unit = new_u
                        rule_ids.append("R12")
                        self._add_change(
                            rid, "unit_std", "review", old_u or raw_unit, new_u,
                            "R12", "R-REVIEW-UNIT", "",
                            f"经逐字引文核验应用复核决策 {rdec['decision_id']}", loc,
                        )
                elif act == "exclude_row":
                    review_excluded = True
                    rule_ids.append("R12")
                    self._add_change(rid, "include_in_stats", "review", "true", "false", "R12", "R-REVIEW-EXCL", "", f"复核决策 {rdec['decision_id']} 排除", loc)

            # R07 Synonym normalization for entity, metric, conditions
            ent_chem = work_ent.translate(SUBSCRIPT_MAP).strip()
            ent_std = self.material_synonyms.get(ent_chem.lower(), ent_chem)
            if ent_std != entity_raw and entity_raw:
                rule_ids.append("R07")
                self._add_change(rid, "entity_std", "synonym", entity_raw, ent_std, "R07", "FMT-SYN", "", "实体同义词/化学式下标归一", loc)
                self.synonym_table.append({"kind": "entity", "raw": entity_raw, "canonical": ent_std})

            met_clean = work_met.strip()
            met_std = self.metric_alias_map.get(met_clean.lower(), met_clean)
            if met_std != metric_raw and metric_raw:
                rule_ids.append("R07")
                self._add_change(rid, "metric_std", "synonym", metric_raw, met_std, "R07", "FMT-SYN", "", "指标名称归一", loc)
                self.synonym_table.append({"kind": "metric", "raw": metric_raw, "canonical": met_std})

            norm_conds: Dict[str, str] = {}
            for ck, cv in sorted(conds.items()):
                cv_rep, _, _ = repair_encoding_text(cv, self.mojibake_map)
                norm_conds[ck] = self.condition_synonyms.get(cv_rep.lower(), cv_rep)

            # R04 + R06 Parse measurement value
            eff_locale = self.locale_by_source.get(src_id, self.locale)
            parsed_val = parse_compound_measurement(work_val, eff_locale, self.missing_map, self.sentinels)
            vkind = parsed_val["value_kind"]
            fnotes = parsed_val.get("format_notes", [])

            val_std = parsed_val.get("value_std", "")
            rlow_std = parsed_val.get("range_low_std", "")
            rhigh_std = parsed_val.get("range_high_std", "")
            unc_std = parsed_val.get("uncertainty_std", "")
            unc_type = parsed_val.get("uncertainty_type", "")
            qual_op = parsed_val.get("qualifier_op", "")
            miss_cls = parsed_val.get("missing_class", "")

            # Apply semantic hints returned by R06 clinical/empirical composite parser
            if parsed_val.get("baseline_hint") and not baseline.strip():
                baseline = parsed_val["baseline_hint"]
            if parsed_val.get("denominator_hint") and not denom_basis.strip():
                denom_basis = parsed_val["denominator_hint"]
            if parsed_val.get("inline_unit_hint") and not work_unit:
                work_unit = parsed_val["inline_unit_hint"]
                rule_ids.append("R03")
                self._add_change(rid, "unit_std", "mapping", "", work_unit, "R03", "FMT-SYN", "", "从比例复合单元格提取百分比单位", loc)
            if parsed_val.get("stars_hint"):
                norm_conds["significance_stars"] = parsed_val["stars_hint"]
            if unc_type == "ci_or_iqr":
                m_low = (metric_raw + " " + met_std).lower()
                if "iqr" in m_low or "median" in m_low or "中位" in m_low:
                    unc_type = "iqr"
                elif any(k in m_low for k in ("ci", "hr", "or", "rr", "hazard", "odds", "risk", "置信")):
                    unc_type = "ci95"
            if parsed_val.get("proportion_mismatch"):
                self._add_review(
                    "B_advisory", "medium", "proportion_arithmetic_mismatch", "R06", [rid], [loc],
                    f"{raw_value} ({parsed_val['proportion_mismatch']})",
                    "例数比值与括号内百分比的算术核验存在偏差，请回原文核对分子/分母或印数。",
                    "核对原表例数与百分比是否笔误或分母为有效样本子集。",
                )
            if parsed_val.get("interval_anomaly"):
                self._add_review(
                    "B_advisory", "medium", "interval_order_anomaly", "R06", [rid], [loc],
                    f"{raw_value} ({parsed_val['interval_anomaly']})",
                    "括号内置信区间或四分位距上下界顺序异常。",
                    "请回原表确认区间上下界。",
                )

            if vkind == "missing":
                rule_ids.append("R04")
                self._add_change(rid, "value_std", "missing", raw_value, f"[missing:{miss_cls}]", "R04", "", "", f"缺失分类={miss_cls}（不插补）", loc)
                if parsed_val.get("sentinel"):
                    self._add_review("A_blocking", "high", "sentinel_placeholder", "R04", [rid], [loc], raw_value, f"检测到疑似异常占位码（{raw_value}），已置空隔离。", "请回原文核实是否为缺失占位码。")
                elif miss_cls == "pending_clarification":
                    self._add_review("B_advisory", "low", "missing_ambiguous_dash", "R04", [rid], [loc], raw_value, "短横线/占位符缺失语义待确认（未检出/未测/不适用），已置空不填 0。", "可结合表注确认缺失原因。")
                elif miss_cls == "not_detected":
                    self._add_review("B_advisory", "low", "nd_meaning_ambiguous", "R04", [rid], [loc], raw_value, "原文记为 n.d.，已置空不填 0；需确认含义为未检出或未测定。", "请核对表注确认 n.d. 定义及检出限。")
            elif vkind == "unparseable":
                rule_ids.append("R06")
                err_code = parsed_val.get("error_code", "unparseable_value")
                self._add_review("A_blocking", "high", err_code, "R06", [rid], [loc], raw_value, f"数值格式无法确定性解析（{err_code}：{raw_value}）。", "请核对原文数字格式或声明区域小数规则后重跑。")
            elif fnotes:
                rule_ids.append("R06")
                sub = "FMT-CMP" if vkind in ("uncertainty", "range", "censored") else "FMT-NUM"
                after_repr = val_std or f"{qual_op}{rlow_std}~{rhigh_std}".strip("~")
                self._add_change(rid, "value_std", "format", raw_value, after_repr, "R06", sub, "", ",".join(fnotes), loc)

            records.append({
                "row_id": rid,
                "parent_row_id": item["parent_row_id"],
                "source_id": src_id,
                "source_locator": loc,
                "record_layer": rlayer,
                "entity_raw": entity_raw,
                "entity_std": ent_std,
                "metric_raw": metric_raw,
                "metric_std": met_std,
                "value_kind": vkind,
                "raw_value": raw_value,
                "raw_unit": raw_unit,
                "work_unit": work_unit,
                "review_forced_unit": review_forced_unit,
                "review_excluded": review_excluded,
                "value_std": val_std,
                "range_low_std": rlow_std,
                "range_high_std": rhigh_std,
                "uncertainty_std": unc_std,
                "uncertainty_type": unc_type,
                "qualifier_op": qual_op,
                "unit_std": self.algebra.canonical_symbol(work_unit),
                "missing_class": miss_cls,
                "conditions_dict": norm_conds,
                "conditions_json": json.dumps(norm_conds, ensure_ascii=False, sort_keys=True) if norm_conds else "",
                "denominator_basis": denom_basis.strip(),
                "stat_type": stat_type.strip(),
                "baseline": baseline.strip(),
                "dup_status": "unique",
                "duplicate_of": "",
                "rule_ids_list": rule_ids,
                "include_in_stats": "true",
                "stats_exclusion_reason": "",
                "quote": quote.strip(),
            })

        # Stage R08: Group-aware 7D Unit Conversion & Metrology Guardrails
        self._apply_r08_units(records)

        # Stage R09: Physical bounds & 500x prefix-slip outlier detection
        self._apply_r09_bounds_and_outliers(records)

        # Stage R10: Five-tuple context-isolated dedup & conflict detection
        self._apply_r10_dedup(records)

        # Stage R11: Statistical isolation (R55) & dual-table split
        cleaned_all_rows: List[Dict[str, str]] = []
        stats_ready_rows: List[Dict[str, str]] = []
        for rec in records:
            reasons: List[str] = []
            rid = rec["row_id"]
            if rec["review_excluded"]:
                reasons.append("review_excluded")
            if rec["record_layer"] == "secondary_cite":
                reasons.append("secondary_citation_isolated")
            if rec["record_layer"] == "figure_est" and not self.override.get("include_figure_est"):
                reasons.append("figure_est_not_printed")
            if rec["value_kind"] in ("missing", "range", "censored", "unparseable", "text"):
                reasons.append(f"non_point_value_kind:{rec['value_kind']}")
            if rec["dup_status"] in ("duplicate_record", "scientific_conflict"):
                reasons.append(rec["dup_status"])
            if rid in self.blocking_rows:
                reasons.append("blocking_review_item")

            if reasons:
                rec["include_in_stats"] = "false"
                rec["stats_exclusion_reason"] = ";".join(dict.fromkeys(reasons))
                rec["rule_ids_list"].append("R11")
                self.rules_applied["R11"] += 1
                self.rules_applied["R55"] += 1
            else:
                rec["include_in_stats"] = "true"
                rec["stats_exclusion_reason"] = ""

            out_row = {
                col: (
                    ";".join(dict.fromkeys(rec["rule_ids_list"])) if col == "rule_ids"
                    else ";".join(dict.fromkeys(self.review_by_row.get(rid, []))) if col == "review_ids"
                    else str(rec.get(col, ""))
                )
                for col in CLEANED_ALL_COLUMNS
            }
            cleaned_all_rows.append(out_row)
            if rec["include_in_stats"] == "true":
                stats_ready_rows.append(out_row)

        # Sort review queue: A_blocking first, then high -> medium -> low
        sev_rank = {"high": 0, "medium": 1, "low": 2}
        tier_rank = {"A_blocking": 0, "B_advisory": 1}
        self.review_queue.sort(key=lambda r: (tier_rank.get(r["tier"], 9), sev_rank.get(r["severity"], 9), r["review_id"]))

        # Build K-table (metrics口径登记表)
        k_table = self._build_k_table(cleaned_all_rows)

        # Determine honest status
        a_blocking_cnt = sum(1 for r in self.review_queue if r["tier"] == "A_blocking")
        unreadable_cnt = sum(
            1 for f in (manifest.get("files") or [])
            if isinstance(f, dict) and str(f.get("kind", "")).lower() == "unreadable"
        )
        if len(cleaned_all_rows) == 0 and len(cleaned_bib) == 0:
            status = "failed"
            status_reason = "未发现可清洗的结构化测量记录或书目记录。"
        elif a_blocking_cnt > 0 or unreadable_cnt > 0 or len(self.rejected_reviews) > 0:
            status = "partial"
            status_reason = f"存在 {a_blocking_cnt} 项阻断入统计待确认项、{unreadable_cnt} 个不可读文件、{len(self.rejected_reviews)} 项驳回复核决策。"
        else:
            status = "complete"
            status_reason = "全部输入记录清洗完成且无阻断待审项。"

        # Write all artifacts
        cleaned_all_path = self.out_dir / "cleaned_all.csv"
        stats_ready_path = self.out_dir / "stats_ready.csv"
        change_log_path = self.out_dir / "change_log.csv"
        review_queue_path = self.out_dir / "review_queue.csv"
        duplicates_path = self.out_dir / "duplicates.csv"
        field_mapping_path = self.out_dir / "field_mapping.json"
        bundle_path = self.out_dir / "cleaning_bundle.json"

        write_csv_utf8_sig(cleaned_all_path, CLEANED_ALL_COLUMNS, cleaned_all_rows)
        write_csv_utf8_sig(stats_ready_path, CLEANED_ALL_COLUMNS, stats_ready_rows)
        write_csv_utf8_sig(change_log_path, CHANGE_LOG_COLUMNS, self.change_log)
        write_csv_utf8_sig(review_queue_path, REVIEW_QUEUE_COLUMNS, self.review_queue)
        write_csv_utf8_sig(duplicates_path, DUPLICATES_COLUMNS, self.duplicates_log)

        artifacts: Dict[str, str] = {
            "cleaned_all_csv": str(cleaned_all_path),
            "stats_ready_csv": str(stats_ready_path),
            "change_log_csv": str(change_log_path),
            "review_queue_csv": str(review_queue_path),
            "duplicates_csv": str(duplicates_path),
            "field_mapping_json": str(field_mapping_path),
            "cleaning_bundle_json": str(bundle_path),
        }

        if cleaned_bib:
            bib_path = self.out_dir / "biblio_cleaned.csv"
            write_csv_utf8_sig(bib_path, BIBLIO_COLUMNS, cleaned_bib)
            artifacts["biblio_cleaned_csv"] = str(bib_path)

        save_json(field_mapping_path, {
            "mapped_columns": self.mapped_columns,
            "unmapped_columns": self.unmapped_columns,
            "metrics_k_table": k_table,
            "synonym_table": self.synonym_table,
            "skipped_conversions": self.skipped_conversions,
        })

        if self.export_xlsx:
            xlsx_path = self.out_dir / "standardized_workbook.xlsx"
            sheets: List[Tuple[str, List[str], List[Dict[str, Any]]]] = [
                ("stats_ready", CLEANED_ALL_COLUMNS, stats_ready_rows),
                ("cleaned_all", CLEANED_ALL_COLUMNS, cleaned_all_rows),
                ("metrics_k_table", ["metric", "display_zh", "unit_std", "scale", "directionality", "row_count", "comparability_note"], k_table),
                ("review_queue", REVIEW_QUEUE_COLUMNS, self.review_queue),
                ("change_log", CHANGE_LOG_COLUMNS, self.change_log),
                ("duplicates", DUPLICATES_COLUMNS, self.duplicates_log),
            ]
            if cleaned_bib:
                sheets.append(("biblio_cleaned", BIBLIO_COLUMNS, cleaned_bib))
            write_multisheet_xlsx(xlsx_path, sheets)
            artifacts["standardized_workbook_xlsx"] = str(xlsx_path)

        counts = {
            "total_measurement_rows": len(cleaned_all_rows),
            "stats_ready_rows": len(stats_ready_rows),
            "excluded_from_stats_rows": len(cleaned_all_rows) - len(stats_ready_rows),
            "biblio_rows": len(cleaned_bib),
            "change_log_entries": len(self.change_log),
            "review_queue_total": len(self.review_queue),
            "review_a_blocking": a_blocking_cnt,
            "review_b_advisory": len(self.review_queue) - a_blocking_cnt,
            "duplicate_groups": len(self.duplicates_log),
        }

        bundle: Dict[str, Any] = {
            "version": VERSION,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "status": status,
            "status_reason": status_reason,
            "target_system": self.target_system,
            "locale": self.locale,
            "counts": counts,
            "snapshots": [
                {"source_id": f.get("source_id"), "filename": f.get("filename"), "sha256": f.get("sha256"), "snapshot_path": f.get("snapshot_path")}
                for f in (manifest.get("files") or []) if isinstance(f, dict)
            ],
            "extra_records_snapshot": extra_snapshot,
            "rules_applied": dict(self.rules_applied),
            "skipped_conversions": self.skipped_conversions,
            "metrics_k_table": k_table,
            "applied_review_decisions": self.applied_reviews,
            "rejected_review_decisions": self.rejected_reviews,
            "artifacts": artifacts,
        }
        save_json(bundle_path, bundle)
        return bundle

    # ------------------------------------------------------------------
    # R08 Implementation
    # ------------------------------------------------------------------

    def _apply_r08_units(self, records: List[Dict[str, Any]]) -> None:
        override_targets: Dict[str, str] = {
            str(k).strip().lower(): str(v).strip()
            for k, v in (self.override.get("target_units") or {}).items()
        }
        assumed_eq: Dict[str, Any] = self.override.get("assumed_equivalences") or {}

        by_metric: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for rec in records:
            if rec["value_kind"] in ("point", "uncertainty", "range", "censored"):
                by_metric[rec["metric_std"]].append(rec)

        for metric, mrows in by_metric.items():
            mlow = metric.lower()
            # Count parseable units & dimensions in this metric group
            unit_counts: Counter = Counter()
            dim_counts: Counter = Counter()
            parsed_cache: Dict[str, ParsedUnit] = {}
            for r in mrows:
                wu = r["work_unit"]
                if not wu:
                    continue
                pu = self.algebra.parse(wu)
                parsed_cache[wu] = pu
                if pu.valid:
                    unit_counts[pu.canonical] += 1
                    dim_counts[pu.dim] += 1

            # Determine target unit for this metric
            target_u_str = ""
            if mlow in override_targets:
                target_u_str = override_targets[mlow]
            elif self.target_system == "si":
                # SI mode: convert to SI base unit of dominant dimension
                if dim_counts:
                    dom_dim = dim_counts.most_common(1)[0][0]
                    if dom_dim != ZERO_DIM:
                        target_u_str = self.algebra.si_unit_name_for_dim(dom_dim)
                    elif unit_counts:
                        target_u_str = unit_counts.most_common(1)[0][0]
            else:
                # Discipline-preferred mode (DEFAULT)
                pref = self.algebra.discipline_preferred.get(mlow, "")
                if pref:
                    pref_p = self.algebra.parse(pref)
                    # Only apply discipline_preferred if at least one row shares its dimension
                    if pref_p.valid and (pref_p.dim in dim_counts):
                        # Special rule: if ALL rows already share a single clean discipline unit (e.g., all "mM"), keep it!
                        if len(unit_counts) == 1:
                            only_u = next(iter(unit_counts.keys()))
                            # Still normalize awkward huge numbers like 74000 kPa -> MPa or 74000 nm -> μm
                            awkward = any(
                                r["value_std"] and abs(Decimal(r["value_std"])) >= Decimal("10000")
                                for r in mrows if r["value_kind"] in ("point", "uncertainty")
                            )
                            target_u_str = pref_p.canonical if awkward else only_u
                        else:
                            target_u_str = pref_p.canonical
                if not target_u_str and unit_counts:
                    # Dominant unit among valid rows
                    target_u_str = unit_counts.most_common(1)[0][0]

            target_pu = self.algebra.parse(target_u_str) if target_u_str else ParsedUnit("", "", ZERO_DIM, Decimal("1"), valid=False)

            # Log why discipline unit was preserved without forcing SI (anti-false-precision transparency)
            if self.target_system == "discipline" and target_pu.valid and target_pu.canonical in ("°C", "d", "wk", "min", "MPa", "mm", "μm", "%"):
                if target_pu.canonical == "°C":
                    self.skipped_conversions.append({"metric": metric, "kept_unit": "°C", "reason": "学科默认保留 °C，避免加 273.15 制造伪精度"})
                elif target_pu.canonical in ("d", "wk") and mlow in ("curing_age", "follow_up", "treatment_duration", "age"):
                    self.skipped_conversions.append({"metric": metric, "kept_unit": target_pu.canonical, "reason": "名义实验龄期/随访期保留原单位，不强转小时或秒"})

            # Pre-check non-decimal collapse guard across group before committing non-decimal conversion
            collapse_blocked = False
            if target_pu.valid:
                pre_distinct: Set[str] = set()
                post_distinct: Set[str] = set()
                non_dec_involved = False
                for r in mrows:
                    if r["value_kind"] != "point" or not r["work_unit"] or not r["value_std"]:
                        continue
                    pu = parsed_cache.get(r["work_unit"]) or self.algebra.parse(r["work_unit"])
                    if pu.valid and pu.dim == target_pu.dim and not pu.is_affine and not target_pu.is_affine and pu.canonical != target_pu.canonical:
                        fac = pu.to_si / target_pu.to_si
                        if is_power_of_ten(fac) is None:
                            non_dec_involved = True
                            pre_distinct.add(f"{r['value_std']}|{pu.canonical}")
                            conv_v, _ = scale_decimal_preserve_sigfigs(r["value_std"], fac)
                            post_distinct.add(conv_v)
                if non_dec_involved and len(pre_distinct) > len(post_distinct):
                    collapse_blocked = True
                    self.skipped_conversions.append({
                        "metric": metric,
                        "kept_unit": "original",
                        "reason": "non_decimal_collapse_skipped: 非十进制换算修约后导致不同原始实测值塌缩重合，已保留原单位",
                    })

            # Apply per-row unit validation & conversion
            for r in mrows:
                rid = r["row_id"]
                loc = r["source_locator"]
                wu = r["work_unit"]
                if not wu:
                    continue
                pu = parsed_cache.get(wu) or self.algebra.parse(wu)

                # Unknown unit
                if not pu.valid:
                    r["rule_ids_list"].append("R08")
                    r["unit_std"] = wu
                    self._add_review(
                        "A_blocking", "high", "unknown_unit", "R08", [rid], [loc],
                        f"{r['raw_value']} {r['raw_unit']}",
                        f"无法识别单位 '{wu}'，未猜测换算，已从统计表隔离。",
                        "请核对原文单位拼写或在配置中补充显式换算规则。",
                    )
                    continue

                # Ambiguous generic % on composition/concentration without denominator_basis
                if pu.canonical == "%" and mlow not in self.algebra.keep_percent_metrics and not r["denominator_basis"]:
                    # Check if metric looks like composition/content/dosage
                    if any(k in mlow for k in ("content", "conc", "ratio", "modulus", "alkali", "sio2", "cao", "al2o3", "mgo", "fe2o3", "含量", "掺量", "碱当量", "百分比")):
                        self._add_review(
                            "B_advisory", "medium", "ambiguous_percent_basis", "R08", [rid], [loc],
                            f"{metric}={r['raw_value']} %",
                            "百分号未明示计算基准（如 wt%/at%/vol% 或分母定义），保留原值与 % 未擅自补写基准。",
                            "请核查原文确认百分数分母与质量/摩尔基准。",
                        )

                if not target_pu.valid or pu.canonical == target_pu.canonical or collapse_blocked:
                    r["unit_std"] = pu.canonical
                    continue

                # Check assumed_equivalences override
                if pu.canonical in assumed_eq:
                    aeq = assumed_eq[pu.canonical]
                    if isinstance(aeq, dict) and aeq.get("equals") == target_pu.canonical and aeq.get("basis"):
                        fac = Decimal(str(aeq.get("factor", "1")))
                        self._convert_row_linear(r, pu.canonical, target_pu.canonical, fac, f"x*{fac} (依据: {aeq['basis']})", "CONV-LIN")
                        continue

                # Check explicit unconvertible pairs (missing physical constant)
                miss_const = self.algebra.check_unconvertible_pair(pu.canonical, target_pu.canonical)
                if miss_const:
                    r["rule_ids_list"].append("R08")
                    r["unit_std"] = pu.canonical
                    self._add_review(
                        "A_blocking", "high", "unconvertible_missing_constant", "R08", [rid], [loc],
                        f"{r['raw_value']} {pu.canonical} -> 目标 {target_pu.canonical}",
                        f"从 {pu.canonical} 换算为 {target_pu.canonical} 缺少必需物性常数（{miss_const}），已拒换并从统计表隔离。",
                        f"请从原文补充 {miss_const} 后再换算，或保持独立口径。",
                    )
                    continue

                # Dimension mismatch (e.g. mm vs min in setting_time!)
                if pu.dim != target_pu.dim:
                    r["rule_ids_list"].append("R08")
                    r["unit_std"] = pu.canonical
                    self._add_review(
                        "A_blocking", "high", "dimension_mismatch", "R08", [rid], [loc],
                        f"{metric}: {r['raw_value']} {pu.canonical} vs 目标 {target_pu.canonical}",
                        f"单位 '{pu.canonical}' 与同指标目标单位 '{target_pu.canonical}' 量纲不符（疑似原刊表头笔误），已保留原始列并隔离。",
                        "请回原论文核对该表表头单位，确认后可通过复核决策重跑。",
                    )
                    continue

                # Tagged dimensionless mismatch (e.g., wt% vs at% or % vs ppm)
                if pu.tag and target_pu.tag and pu.tag != target_pu.tag:
                    if not ({"percent_generic", "mass_fraction", "atomic_fraction", "volume_fraction"} >= {pu.tag, target_pu.tag}):
                        # e.g. ppm vs % -> exact dimensionless ratio only if compatible
                        pass
                    elif pu.tag != "percent_generic" and target_pu.tag != "percent_generic":
                        r["rule_ids_list"].append("R08")
                        r["unit_std"] = pu.canonical
                        self._add_review(
                            "A_blocking", "high", "unconvertible_missing_constant", "R08", [rid], [loc],
                            f"{pu.canonical} vs {target_pu.canonical}",
                            f"{pu.canonical} 与 {target_pu.canonical} 基准不同，缺原子量/密度无法换算。",
                            "请勿跨基准混并。",
                        )
                        continue

                # Affine temperature conversion (°C <-> K <-> °F): LINEAR-ONLY scaling for uncertainty!
                if pu.is_affine or target_pu.is_affine:
                    self._convert_row_affine(r, pu, target_pu)
                    continue

                # Standard 7D dimensional linear / compound conversion
                fac = pu.to_si / target_pu.to_si
                sub_code = "CONV-PCT" if (pu.tag or target_pu.tag) else ("CONV-CMP" if ("/" in pu.canonical or "^" in pu.canonical or "/" in target_pu.canonical or "^" in target_pu.canonical) else "CONV-LIN")
                fac_str = dec_to_plain_str(fac.normalize())
                self._convert_row_linear(r, pu.canonical, target_pu.canonical, fac, f"x * {fac_str}", sub_code)

    def _convert_row_linear(
        self, r: Dict[str, Any], from_u: str, to_u: str, factor: Decimal, formula: str, sub_code: str
    ) -> None:
        rid = r["row_id"]
        loc = r["source_locator"]
        r["rule_ids_list"].append("R08")
        exact_notes: List[str] = []

        if r["value_kind"] in ("point", "uncertainty") and r["value_std"]:
            old_v = r["value_std"]
            new_v, ex_v = scale_decimal_preserve_sigfigs(old_v, factor)
            r["value_std"] = new_v
            exact_notes.append(f"exact={ex_v}")
            if r["uncertainty_std"]:
                old_u = r["uncertainty_std"]
                new_u, ex_u = scale_decimal_preserve_sigfigs(old_u, abs(factor))
                r["uncertainty_std"] = new_u
                exact_notes.append(f"unc_exact={ex_u}")
                before_s = f"{old_v} ± {old_u} {from_u}"
                after_s = f"{new_v} ± {new_u} {to_u}"
            elif r["range_low_std"] and r["range_high_std"]:
                old_lo, old_hi = r["range_low_std"], r["range_high_std"]
                r["range_low_std"], ex_lo = scale_decimal_preserve_sigfigs(old_lo, factor)
                r["range_high_std"], ex_hi = scale_decimal_preserve_sigfigs(old_hi, factor)
                exact_notes.append(f"ci_exact={ex_lo}~{ex_hi}")
                before_s = f"{old_v} ({old_lo}–{old_hi}) {from_u}"
                after_s = f"{new_v} ({r['range_low_std']}–{r['range_high_std']}) {to_u}"
            else:
                before_s = f"{old_v} {from_u}"
                after_s = f"{new_v} {to_u}"
        elif r["value_kind"] in ("range", "censored"):
            old_lo, old_hi = r["range_low_std"], r["range_high_std"]
            if old_lo:
                r["range_low_std"], ex_lo = scale_decimal_preserve_sigfigs(old_lo, factor)
                exact_notes.append(f"low_exact={ex_lo}")
            if old_hi:
                r["range_high_std"], ex_hi = scale_decimal_preserve_sigfigs(old_hi, factor)
                exact_notes.append(f"high_exact={ex_hi}")
            before_s = f"{r['qualifier_op']}{old_lo}~{old_hi} {from_u}".strip("~")
            after_s = f"{r['qualifier_op']}{r['range_low_std']}~{r['range_high_std']} {to_u}".strip("~")
        else:
            return

        r["unit_std"] = to_u
        self._add_change(
            rid, "value_std,unit_std", "conversion", before_s, after_s,
            "R08", sub_code, formula, "; ".join(exact_notes), loc,
        )

    def _convert_row_affine(self, r: Dict[str, Any], src: ParsedUnit, dst: ParsedUnit) -> None:
        rid = r["row_id"]
        loc = r["source_locator"]
        r["rule_ids_list"].append("R08")

        # x_K = x_src * src.scale + src.offset ; x_dst = (x_K - dst.offset) / dst.scale
        slope = src.affine_scale / dst.affine_scale
        intercept = (src.affine_offset - dst.affine_offset) / dst.affine_scale

        def conv_center(v_str: str) -> Tuple[str, str]:
            exact = Decimal(v_str) * slope + intercept
            ex_s = dec_to_plain_str(exact)
            # For °C <-> K exact offset 273.15, keep exact 2 decimal places (293.15) cleanly
            if slope == Decimal("1"):
                return dec_to_plain_str(exact.normalize() if exact == exact.to_integral_value() else exact), ex_s
            dp = max(2, decimal_places_of(v_str))
            q = Decimal(1).scaleb(-dp)
            return dec_to_plain_str(exact.quantize(q, rounding=ROUND_HALF_UP)), ex_s

        def conv_delta(u_str: str) -> Tuple[str, str]:
            # CRITICAL: Uncertainty / delta temperature uses LINEAR SLOPE ONLY, NEVER offset!
            exact = Decimal(u_str) * abs(slope)
            if abs(slope) == Decimal("1"):
                return u_str, u_str
            sig = max(3, count_sig_figs(u_str))
            return dec_to_plain_str(round_to_sig_figs(exact, sig)), dec_to_plain_str(exact)

        formula = f"center: x*{dec_to_plain_str(slope.normalize())} + {dec_to_plain_str(intercept.normalize())}; uncertainty: Δx*{dec_to_plain_str(abs(slope).normalize())}"
        notes: List[str] = []

        if r["value_kind"] in ("point", "uncertainty") and r["value_std"]:
            old_v = r["value_std"]
            new_v, ex_v = conv_center(old_v)
            r["value_std"] = new_v
            notes.append(f"exact={ex_v}")
            if r["uncertainty_std"]:
                old_u = r["uncertainty_std"]
                new_u, ex_u = conv_delta(old_u)
                r["uncertainty_std"] = new_u
                notes.append(f"unc_linear_only={ex_u}")
                before_s = f"{old_v} ± {old_u} {src.canonical}"
                after_s = f"{new_v} ± {new_u} {dst.canonical}"
            else:
                before_s = f"{old_v} {src.canonical}"
                after_s = f"{new_v} {dst.canonical}"
        elif r["value_kind"] in ("range", "censored"):
            old_lo, old_hi = r["range_low_std"], r["range_high_std"]
            if old_lo:
                r["range_low_std"], ex_lo = conv_center(old_lo)
                notes.append(f"low={ex_lo}")
            if old_hi:
                r["range_high_std"], ex_hi = conv_center(old_hi)
                notes.append(f"high={ex_hi}")
            before_s = f"{r['qualifier_op']}{old_lo}~{old_hi} {src.canonical}".strip("~")
            after_s = f"{r['qualifier_op']}{r['range_low_std']}~{r['range_high_std']} {dst.canonical}".strip("~")
        else:
            return

        r["unit_std"] = dst.canonical
        self._add_change(
            rid, "value_std,unit_std", "conversion", before_s, after_s,
            "R08", "CONV-AFF", formula, "; ".join(notes), loc,
        )

    # ------------------------------------------------------------------
    # R09 Physical Bounds & 500x Outlier Guard
    # ------------------------------------------------------------------

    def _apply_r09_bounds_and_outliers(self, records: List[Dict[str, Any]]) -> None:
        by_mu: Dict[Tuple[str, str], List[Tuple[Decimal, Dict[str, Any]]]] = defaultdict(list)

        for r in records:
            if r["value_kind"] not in ("point", "uncertainty") or not r["value_std"]:
                continue
            try:
                val = Decimal(r["value_std"])
            except InvalidOperation:
                continue

            mlow = r["metric_std"].lower()
            u = r["unit_std"]
            bkey = mlow
            if mlow == "temperature":
                bkey = "temperature_K" if u == "K" else ("temperature_C" if u == "°C" else mlow)

            if bkey in self.bounds:
                lo, hi = Decimal(str(self.bounds[bkey][0])), Decimal(str(self.bounds[bkey][1]))
                if val < lo or val > hi:
                    r["rule_ids_list"].append("R09")
                    hard_impossible = (bkey in ("temperature_K", "r2", "p_value", "dockq", "tm_score"))
                    self._add_review(
                        "A_blocking" if hard_impossible else "B_advisory",
                        "high" if hard_impossible else "medium",
                        "out_of_range", "R09", [r["row_id"]], [r["source_locator"]],
                        f"{r['metric_std']}={r['value_std']} {u} (允许区间 [{lo}, {hi}])",
                        f"数值超出已知物理区间 [{lo}, {hi}]，已保留原值不裁剪。",
                        "请回原论文确认是否为印刷笔误或特殊工况。",
                    )
            if val > 0:
                by_mu[(r["metric_std"], u)].append((val, r))

        # 500x prefix-slip outlier detection
        for (metric, u), items in by_mu.items():
            if len(items) < 4:
                continue
            med = Decimal(str(statistics.median([float(v) for v, _ in items])))
            if med <= 0:
                continue
            for val, r in items:
                ratio = val / med
                if ratio >= Decimal("500") or ratio <= Decimal("0.002"):
                    r["rule_ids_list"].append("R09")
                    self._add_review(
                        "B_advisory", "medium", "prefix_slip_500x_suspect", "R09",
                        [r["row_id"]], [r["source_locator"]],
                        f"{metric}={r['value_std']} {u} (同组中位数={med:.4g})",
                        f"数值偏离同指标中位数逾 500 倍（疑似词头 μ/m/k 录错），保留原值未改动。",
                        "请回原论文核对数值与单位词头。",
                    )

    # ------------------------------------------------------------------
    # R10 Five-Tuple Context-Isolated Dedup & Conflict Detection
    # ------------------------------------------------------------------

    def _apply_r10_dedup(self, records: List[Dict[str, Any]]) -> None:
        # Build identity groups EXCLUDING replicate_id so replicates surface inside the same group
        groups: Dict[Tuple[str, ...], List[Dict[str, Any]]] = defaultdict(list)
        for r in records:
            if r["record_layer"] == "secondary_cite":
                continue
            if r["value_kind"] not in ("point", "uncertainty") or not r["value_std"]:
                continue
            cond_no_rep = {k: v for k, v in r["conditions_dict"].items() if k != "replicate_id"}
            cond_sig = json.dumps(cond_no_rep, ensure_ascii=False, sort_keys=True)
            key = (
                r["source_id"].lower(),
                r["entity_std"].lower(),
                r["metric_std"].lower(),
                cond_sig.lower(),
                r["denominator_basis"].lower(),
                r["unit_std"],
            )
            groups[key].append(r)

        def vals_equal(a: str, b: str) -> bool:
            try:
                da, db = Decimal(a), Decimal(b)
                if da == db:
                    return True
                denom = max(abs(da), abs(db), Decimal("1e-12"))
                return abs(da - db) / denom <= Decimal("1e-9")
            except InvalidOperation:
                return a == b

        for key, grows in groups.items():
            if len(grows) < 2:
                continue
            key_str = " | ".join(key)
            rep_ids = [r["conditions_dict"].get("replicate_id", "").strip() for r in grows]
            distinct_nonempty_reps = {x for x in rep_ids if x}

            # Case 1: Replicate experiments (distinct non-empty replicate_id) -> NEVER merge, keep ALL!
            if len(distinct_nonempty_reps) >= 2 and len(distinct_nonempty_reps) == len(grows):
                for r in grows:
                    r["dup_status"] = "replicate_experiment"
                    r["rule_ids_list"].append("R10")
                vals_f = [float(r["value_std"]) for r in grows]
                mean_v = statistics.mean(vals_f)
                sd_v = statistics.stdev(vals_f) if len(vals_f) >= 2 else 0.0
                self.duplicates_log.append({
                    "group_id": f"DUP-{len(self.duplicates_log) + 1:04d}",
                    "verdict": "replicate_experiment",
                    "group_key": key_str,
                    "row_ids": "; ".join(r["row_id"] for r in grows),
                    "values_seen": "; ".join(r["value_std"] for r in grows),
                    "rel_diff_pct": f"{(max(vals_f)-min(vals_f))/max(abs(mean_v),1e-12)*100:.2f}",
                    "reason": f"同条件独立平行重复试验（编号：{', '.join(rep_ids)}），全量保留原行未合并取均值（参考均值={mean_v:.4g}, SD={sd_v:.4g}）。",
                })
                continue

            # Check if all values in group are equal -> exact duplicate_record
            first_val = grows[0]["value_std"]
            if all(vals_equal(first_val, r["value_std"]) for r in grows[1:]):
                rep_row = grows[0]
                rep_row["dup_status"] = "primary"
                rep_row["rule_ids_list"].append("R10")
                for dup_r in grows[1:]:
                    dup_r["dup_status"] = "duplicate_record"
                    dup_r["duplicate_of"] = rep_row["row_id"]
                    dup_r["rule_ids_list"].append("R10")
                self.duplicates_log.append({
                    "group_id": f"DUP-{len(self.duplicates_log) + 1:04d}",
                    "verdict": "duplicate_record",
                    "group_key": key_str,
                    "row_ids": "; ".join(r["row_id"] for r in grows),
                    "values_seen": first_val,
                    "rel_diff_pct": "0.00",
                    "reason": f"同源同条件同数值重复录入，保留代表行 {rep_row['row_id']}，其余行归档隔离不物理删行。",
                })
            else:
                # Same key, DIFFERENT values, no replicate_id -> scientific_conflict!
                vals_f = [float(r["value_std"]) for r in grows]
                vmin, vmax = min(vals_f), max(vals_f)
                rel_pct = (vmax - vmin) / max(abs(vmin), 1e-12) * 100.0
                for r in grows:
                    r["dup_status"] = "scientific_conflict"
                    r["rule_ids_list"].append("R10")
                self.duplicates_log.append({
                    "group_id": f"DUP-{len(self.duplicates_log) + 1:04d}",
                    "verdict": "scientific_conflict",
                    "group_key": key_str,
                    "row_ids": "; ".join(r["row_id"] for r in grows),
                    "values_seen": "; ".join(r["value_std"] for r in grows),
                    "rel_diff_pct": f"{rel_pct:.2f}",
                    "reason": "同源同条件但数值矛盾（科学冲突），双边保留且移出统计表待人工裁决。",
                })
                self._add_review(
                    "A_blocking", "high", "scientific_conflict", "R10",
                    [r["row_id"] for r in grows],
                    [r["source_locator"] for r in grows],
                    " vs ".join(f"{r['row_id']}={r['value_std']} {r['unit_std']}" for r in grows),
                    f"同条件出现互相矛盾的实测值（偏差 {rel_pct:.2f}%），已双边保留并移出统计表，绝不静默取均值。",
                    "请回查两处原文位置确认是否存在隐藏条件差异或原刊笔误。",
                )

        # Failure-mode probe: distinct_context (equal display value across DIFFERENT conditions within same source+entity+metric)
        by_sem: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
        for r in records:
            if r["record_layer"] == "secondary_cite" or r["value_kind"] not in ("point", "uncertainty") or not r["value_std"]:
                continue
            by_sem[(r["source_id"].lower(), r["entity_std"].lower(), r["metric_std"].lower(), r["unit_std"])].append(r)

        for sem_key, srows in by_sem.items():
            if len(srows) < 2:
                continue
            by_val: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for r in srows:
                try:
                    vnorm = dec_to_plain_str(Decimal(r["value_std"]).normalize())
                except InvalidOperation:
                    vnorm = r["value_std"]
                by_val[vnorm].append(r)
            for vnorm, vrows in by_val.items():
                cond_sigs = {r["conditions_json"] for r in vrows}
                if len(cond_sigs) >= 2:
                    self.duplicates_log.append({
                        "group_id": f"DUP-{len(self.duplicates_log) + 1:04d}",
                        "verdict": "distinct_context",
                        "group_key": " | ".join(sem_key),
                        "row_ids": "; ".join(r["row_id"] for r in vrows),
                        "values_seen": vnorm,
                        "rel_diff_pct": "0.00",
                        "reason": "归一化显示值相等但实验条件不同（前置探针拦截），保持独立行禁止跨条件误并。",
                    })

        # Cross-source same value check (NEVER merge across papers!)
        by_cross: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
        for r in records:
            if r["record_layer"] == "secondary_cite" or r["value_kind"] not in ("point", "uncertainty") or not r["value_std"]:
                continue
            by_cross[(r["entity_std"].lower(), r["metric_std"].lower(), r["conditions_json"].lower(), r["unit_std"])].append(r)

        for ckey, crows in by_cross.items():
            srcs = {r["source_id"] for r in crows}
            if len(srcs) >= 2:
                self.duplicates_log.append({
                    "group_id": f"DUP-{len(self.duplicates_log) + 1:04d}",
                    "verdict": "cross_source_same_value",
                    "group_key": " | ".join(ckey),
                    "row_ids": "; ".join(r["row_id"] for r in crows),
                    "values_seen": "; ".join(f"{r['source_id']}:{r['value_std']}" for r in crows),
                    "rel_diff_pct": "",
                    "reason": "跨不同来源文献记录禁止自动合并，已各自保留独立来源行。",
                })

    def _build_k_table(self, cleaned_all_rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
        grouped: Dict[str, List[Dict[str, str]]] = defaultdict(list)
        for r in cleaned_all_rows:
            grouped[r["metric_std"]].append(r)
        ov_meta = self.override.get("metric_metadata") if isinstance(self.override.get("metric_metadata"), dict) else {}
        dir_zh = {
            "higher_better": "越大越优",
            "lower_better": "越小越优",
            "target_optimal": "适中/目标区间为优",
            "context_dependent": "视具体研究口径而定",
        }
        k_rows: List[Dict[str, Any]] = []
        for m, mrows in sorted(grouped.items()):
            info = self.metric_catalog.get(m.lower(), {})
            om = ov_meta.get(m, {}) if isinstance(ov_meta.get(m), dict) else {}
            units_seen = sorted({r["unit_std"] for r in mrows if r["unit_std"]})
            denoms_seen = sorted({r["denominator_basis"] for r in mrows if r["denominator_basis"]})
            note_parts = []
            if len(units_seen) > 1:
                note_parts.append(f"含多种未合并单位（{', '.join(units_seen)}），禁止直接混合统计")
            elif len(denoms_seen) > 1:
                note_parts.append(f"含多口径基准（{', '.join(denoms_seen)}），仅可并列不可混算")
            else:
                note_parts.append("同指标同单位可组内统计（须先核条件一致）")
            k_rows.append({
                "metric": m,
                "display_zh": om.get("display_zh") or info.get("display_zh") or m,
                "unit_std": ", ".join(units_seen) if units_seen else "无量纲/未标",
                "scale": om.get("scale") or info.get("scale") or "视原文定义",
                "directionality": dir_zh.get(om.get("directionality") or info.get("directionality") or "", "视具体口径"),
                "row_count": len(mrows),
                "comparability_note": "；".join(note_parts),
            })
        return k_rows


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic 12-stage literature data cleaning engine.")
    parser.add_argument("--work", required=True, help="Work directory created by clean_intake.py")
    parser.add_argument("--out", default="", help="Output directory (defaults to <work>/output)")
    parser.add_argument("--extra-records", default="", help="Optional raw_candidates.json extracted from papers")
    parser.add_argument("--override", default="", help="Optional rule_override.json")
    parser.add_argument("--review", default="", help="Optional review_decisions.json for R12 replay")
    parser.add_argument("--target-system", choices=["discipline", "si"], default="discipline", help="Target unit strategy")
    parser.add_argument("--locale", choices=["auto", "us", "eu"], default="auto", help="Numeric locale rule")
    parser.add_argument("--no-xlsx", action="store_true", help="Skip generating standardized_workbook.xlsx")
    args = parser.parse_args(argv)

    work_dir = Path(args.work).expanduser().resolve()
    out_dir = Path(args.out).expanduser().resolve() if args.out else (work_dir / "output")
    override = load_json(Path(args.override)) if args.override and Path(args.override).exists() else {}
    review_cfg = load_json(Path(args.review)) if args.review and Path(args.review).exists() else {}
    extra_p = Path(args.extra_records).expanduser().resolve() if args.extra_records else None

    engine = CleaningEngine(
        work_dir=work_dir,
        out_dir=out_dir,
        override=override,
        review_cfg=review_cfg,
        target_system=args.target_system,
        locale=args.locale,
        export_xlsx=not args.no_xlsx,
    )
    bundle = engine.run(extra_records_path=extra_p)
    print(json.dumps({
        "ok": bundle["status"] != "failed",
        "out_dir": str(out_dir),
        "status": bundle["status"],
        "status_reason": bundle["status_reason"],
        "counts": bundle["counts"],
        "artifacts": bundle["artifacts"],
    }, ensure_ascii=False))
    return 0 if bundle["status"] != "failed" else 2


if __name__ == "__main__":
    sys.exit(main())
