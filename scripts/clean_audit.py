#!/usr/bin/env python3
"""Independent Zero-Trust Auditor & Scientific Arithmetic Prober (clean_audit.py).

Independently verifies outputs produced by clean_intake.py and clean_engine.py:
- 8 Zero-Trust Hard Gates (G1-G8)
- 5 Read-Only Scientific Arithmetic Probes
- B1-B6 Literal-Pass Baseline Comparison
- Outputs: <out_dir>/audit_report.json, <out_dir>/audit_summary.md, compact stdout JSON

100% Python 3.8+ standard library only. Never modifies cleaned data files.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

import argparse
import contextlib
import csv
import hashlib
import json
import math
import os
import random
import re
import shutil
import statistics
import string
import subprocess
import tempfile
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation, getcontext
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple


@contextlib.contextmanager
def _sandbox_safe_tempdir(prefix: str = "pds_") -> Iterator[str]:
    """Create a temp dir with default inherited ACL (avoids WinError 5 from mode 0o700 in sandboxes)."""
    base = tempfile.gettempdir()
    os.makedirs(base, exist_ok=True)
    created: Optional[str] = None
    for _ in range(500):
        name = prefix + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
        cand = os.path.join(base, name)
        try:
            os.mkdir(cand)
            created = cand
            break
        except FileExistsError:
            continue
    if created is None:
        raise RuntimeError(f"Unable to create temporary directory under {base}")
    try:
        yield created
    finally:
        shutil.rmtree(created, ignore_errors=True)

# High-precision Decimal arithmetic for independent dimensional verification
getcontext().prec = 50

SKILL_DIR = Path(__file__).resolve().parent.parent
RESOURCES_DIR = SKILL_DIR / "resources"
SCRIPTS_DIR = SKILL_DIR / "scripts"

ZERO_DIM = (0, 0, 0, 0, 0, 0, 0)

SUPERSCRIPT_MAP = str.maketrans({
    "⁰": "0", "¹": "1", "²": "2", "³": "3", "⁴": "4",
    "⁵": "5", "⁶": "6", "⁷": "7", "⁸": "8", "⁹": "9",
    "⁻": "-", "⁺": "+",
})

SUBSCRIPT_MAP = str.maketrans({
    "₀": "0", "₁": "1", "₂": "2", "₃": "3", "₄": "4",
    "₅": "5", "₆": "6", "₇": "7", "₈": "8", "₉": "9",
})

OXIDE_OR_ELEMENT_RE = re.compile(
    r"^(?:"
    r"SiO2|CaO|Al2O3|Fe2O3|Fe3O4|FeO|MgO|SO3|Na2O|K2O|TiO2|P2O5|MnO|MnO2|"
    r"Cr2O3|ZnO|CuO|Cu2O|ZrO2|BaO|SrO|NiO|CoO|V2O5|WO3|MoO3|SnO2|PbO|B2O3|Li2O|"
    r"LOI|O|Si|Ca|Al|Fe|Mg|S|Na|K|Ti|C|N|P|Cl|F|Mn|Cr|Ni|Cu|Zn|Zr|Sn|Pb|Li|Co|Pt|Au|Ag|Ba|Sr"
    r")$"
)

COMPOSITION_KEYWORD_RE = re.compile(
    r"(?:oxide|composition|element|xrf|eds|edx|loss\s+on\s+ignition|\bloi\b|"
    r"氧化物|成分|元素|质量分数|原子分数|含量|烧失量|能谱)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Basic I/O & Normalization Helpers
# ---------------------------------------------------------------------------

def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as f:
        return json.load(f)


def load_csv(path: Path) -> List[Dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        rows: List[Dict[str, str]] = []
        for row in reader:
            clean_row: Dict[str, str] = {}
            for k, v in row.items():
                if k is None:
                    continue
                clean_row[k.strip()] = "" if v is None else str(v)
            rows.append(clean_row)
        return rows


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_truthy_str(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in ("true", "1", "yes")


def norm_newlines(val: Any) -> str:
    if val is None:
        return ""
    return str(val).replace("\r\n", "\n").replace("\r", "\n")


def normalize_quote_text(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    return re.sub(r"\s+", " ", nfkc).strip()


def repair_mojibake_for_parse(text: str, replacements: Dict[str, str]) -> str:
    out = text
    for bad, good in replacements.items():
        if bad in out:
            out = out.replace(bad, good)
    return out


def escape_md_cell(text: str, max_len: int = 48) -> str:
    s = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    s = s.replace("|", "\\|")
    # Prevent bare $ from triggering math mode in narrow-pane renderer
    s = s.replace("$", "USD ")
    # Escape consecutive significance asterisks (e.g. ***, **)
    s = re.sub(r"\*{2,}", lambda m: "".join("\\*" for _ in m.group(0)), s)
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return s


def sanitize_user_text(text: str) -> str:
    """Ensure user-facing text avoids bare $ and unescaped significance stars."""
    s = str(text or "").replace("$", "USD ")
    s = re.sub(r"(?<!\\)(\*{2,3})(?=\s|$|[，。；、,.;)])", lambda m: "".join("\\*" for _ in m.group(1)), s)
    return s


def first_nonempty(row: Dict[str, Any], keys: Sequence[str], default: str = "") -> str:
    for k in keys:
        if k in row and row[k] is not None and str(row[k]).strip() != "":
            return str(row[k]).strip()
    return default


def parse_decimal_strict(val: Any) -> Optional[Decimal]:
    if val is None:
        return None
    s = str(val).strip()
    if not s:
        return None
    try:
        d = Decimal(s)
        if not d.is_finite():
            return None
        return d
    except InvalidOperation:
        return None


# ---------------------------------------------------------------------------
# Independent 7D SI Dimensional Algebra Unit Parser (Reads resources/units.json)
# ---------------------------------------------------------------------------

class ParsedUnit:
    __slots__ = ("raw", "dim", "scale", "offset", "is_affine", "tag", "is_mass_ratio")

    def __init__(
        self,
        raw: str,
        dim: Tuple[int, ...],
        scale: Decimal,
        offset: Decimal = Decimal(0),
        is_affine: bool = False,
        tag: Optional[str] = None,
        is_mass_ratio: bool = False,
    ) -> None:
        self.raw = raw
        self.dim = dim
        self.scale = scale
        self.offset = offset
        self.is_affine = is_affine
        self.tag = tag
        self.is_mass_ratio = is_mass_ratio

    def __repr__(self) -> str:
        return (
            f"ParsedUnit(raw={self.raw!r}, dim={self.dim}, scale={self.scale}, "
            f"offset={self.offset}, affine={self.is_affine}, tag={self.tag!r})"
        )


class IndependentUnitParser:
    """Completely independent 7D SI dimensional unit parser driven by units.json."""

    def __init__(self, units_cfg: Dict[str, Any], mojibake_map: Optional[Dict[str, str]] = None) -> None:
        self.cfg = units_cfg
        self.mojibake_map = mojibake_map or {}
        self.prefixes: Dict[str, Decimal] = {
            k: Decimal(str(v)) for k, v in units_cfg.get("si_prefixes", {}).items()
        }
        self.prefix_keys_sorted: List[str] = sorted(self.prefixes.keys(), key=len, reverse=True)

        self.base_units: Dict[str, Dict[str, Any]] = {}
        self.base_aliases: Dict[str, str] = {}
        for sym, meta in units_cfg.get("base_units", {}).items():
            self.base_units[sym] = {
                "dim": tuple(int(x) for x in meta["dim"]),
                "to_si": Decimal(str(meta["to_si"])),
                "prefixable": bool(meta.get("prefixable", False)),
                "case_sensitive": bool(meta.get("case_sensitive", False)),
                "non_decimal": bool(meta.get("non_decimal", False)),
            }
        # Populate aliases WITHOUT ever shadowing an exact base unit symbol (e.g. "A" stays Ampere!)
        for sym, meta in units_cfg.get("base_units", {}).items():
            for alias in meta.get("aliases", []):
                if alias not in self.base_units and alias not in self.base_aliases:
                    self.base_aliases[alias] = sym
        # Extra canonical Unicode symbol equivalents
        if "Ω" in self.base_units:
            self.base_aliases.setdefault("Ω", "Ω")  # U+2126 OHM SIGN
        if "Å" in self.base_units:
            self.base_aliases.setdefault("Å", "Å")  # U+212B ANGSTROM SIGN

        self.affine_units: Dict[str, Dict[str, Any]] = {}
        self.affine_aliases: Dict[str, str] = {}
        for sym, meta in units_cfg.get("affine_units", {}).items():
            if sym == "°F":
                # Exact rational 5/9 and 459.67 * 5/9 to avoid truncation drift
                scale = Decimal(5) / Decimal(9)
                offset = Decimal("459.67") * Decimal(5) / Decimal(9)
            else:
                scale = Decimal(str(meta["scale"]))
                offset = Decimal(str(meta["offset"]))
            self.affine_units[sym] = {
                "base": meta["base"],
                "dim": tuple(int(x) for x in meta["dim"]),
                "scale": scale,
                "offset": offset,
            }
            for alias in meta.get("aliases", []):
                if alias not in self.base_units and alias not in self.affine_units:
                    self.affine_aliases[alias] = sym

        self.tagged_dimless: Dict[str, Dict[str, Any]] = {}
        self.tagged_aliases: Dict[str, str] = {}
        for sym, meta in units_cfg.get("tagged_dimensionless", {}).items():
            self.tagged_dimless[sym] = {
                "tag": meta["tag"],
                "scale": Decimal(str(meta["scale_to_fraction"])),
            }
            for alias in meta.get("aliases", []):
                self.tagged_aliases[alias] = sym

        self.unconvertible_pairs: List[Dict[str, Any]] = list(
            units_cfg.get("unconvertible_pairs", [])
        )

    def _canonical_unit_str(self, unit_str: str, allow_mojibake_repair: bool = False) -> str:
        s = unit_str.strip()
        if allow_mojibake_repair and self.mojibake_map:
            s = repair_mojibake_for_parse(s, self.mojibake_map)
        return s

    def is_unconvertible_pair(self, from_unit: str, to_unit: str) -> Optional[str]:
        fu = self._canonical_unit_str(from_unit, allow_mojibake_repair=True)
        tu = self._canonical_unit_str(to_unit, allow_mojibake_repair=True)
        p_from = self.parse(fu)
        p_to = self.parse(tu)
        from_candidates = {fu, fu.replace("µ", "μ"), fu.replace(" ", "")}
        to_candidates = {tu, tu.replace("µ", "μ"), tu.replace(" ", "")}
        if p_from and p_from.tag:
            from_candidates.add(p_from.tag)
        if p_to and p_to.tag:
            to_candidates.add(p_to.tag)
        for pair in self.unconvertible_pairs:
            ft = set(pair.get("from_tags", []))
            tt = set(pair.get("to_tags", []))
            if (from_candidates & ft and to_candidates & tt) or (
                from_candidates & tt and to_candidates & ft
            ):
                return str(pair.get("missing_constant", "missing_physical_constant"))
        return None

    def _resolve_atom(self, atom: str, inside_compound: bool = False) -> Optional[ParsedUnit]:
        # 1. Exact base unit match (highest priority: "A" -> Ampere, "min" -> minute, "cd" -> candela)
        if atom in self.base_units:
            meta = self.base_units[atom]
            return ParsedUnit(atom, meta["dim"], meta["to_si"])

        # 2. Exact affine unit match
        if atom in self.affine_units:
            meta = self.affine_units[atom]
            if inside_compound:
                return ParsedUnit(atom, meta["dim"], meta["scale"], Decimal(0), is_affine=False)
            return ParsedUnit(atom, meta["dim"], meta["scale"], meta["offset"], is_affine=True)

        # 3. Exact base unit alias match
        if atom in self.base_aliases:
            base_sym = self.base_aliases[atom]
            meta = self.base_units[base_sym]
            return ParsedUnit(atom, meta["dim"], meta["to_si"])

        # 4. Exact affine alias match
        if atom in self.affine_aliases:
            aff_sym = self.affine_aliases[atom]
            meta = self.affine_units[aff_sym]
            if inside_compound:
                return ParsedUnit(atom, meta["dim"], meta["scale"], Decimal(0), is_affine=False)
            return ParsedUnit(atom, meta["dim"], meta["scale"], meta["offset"], is_affine=True)

        # 5. Exact tagged dimensionless match
        if atom in self.tagged_dimless:
            meta = self.tagged_dimless[atom]
            return ParsedUnit(atom, ZERO_DIM, meta["scale"], tag=meta["tag"])
        if atom in self.tagged_aliases:
            tsym = self.tagged_aliases[atom]
            meta = self.tagged_dimless[tsym]
            return ParsedUnit(atom, ZERO_DIM, meta["scale"], tag=meta["tag"])

        # 6. SI prefix + prefixable base unit (or prefixable alias like "l" for "L", "Ohm" for "Ω")
        for pref in self.prefix_keys_sorted:
            if atom.startswith(pref) and len(atom) > len(pref):
                rest = atom[len(pref):]
                base_sym: Optional[str] = None
                if rest in self.base_units and self.base_units[rest]["prefixable"]:
                    base_sym = rest
                elif rest in self.base_aliases:
                    cand = self.base_aliases[rest]
                    if self.base_units[cand]["prefixable"]:
                        base_sym = cand
                if base_sym is not None:
                    meta = self.base_units[base_sym]
                    return ParsedUnit(atom, meta["dim"], self.prefixes[pref] * meta["to_si"])

        return None

    def _tokenize(self, expr: str) -> Optional[List[Tuple[str, str]]]:
        s = expr.strip()
        # Normalize Unicode superscripts into ^<digits>
        s = re.sub(r"[⁰¹²³⁴⁵⁶⁷⁸⁹⁻⁺]+", lambda m: "^" + m.group(0).translate(SUPERSCRIPT_MAP), s)
        # Normalize separators
        s = s.replace("⁄", "/").replace("÷", "/")
        s = s.replace("·", "*").replace("•", "*").replace("⋅", "*").replace("×", "*")
        s = re.sub(r"\s+per\s+", "/", s)

        tokens: List[Tuple[str, str]] = []
        i = 0
        n = len(s)
        while i < n:
            ch = s[i]
            if ch.isspace():
                i += 1
                continue
            if ch == "(":
                tokens.append(("LPAREN", "("))
                i += 1
                continue
            if ch == ")":
                tokens.append(("RPAREN", ")"))
                i += 1
                continue
            if ch == "*":
                tokens.append(("MUL", "*"))
                i += 1
                continue
            if ch == "/":
                tokens.append(("DIV", "/"))
                i += 1
                continue
            if ch == "^":
                tokens.append(("CARET", "^"))
                i += 1
                continue

            # Signed exponent immediately after CARET
            if tokens and tokens[-1][0] == "CARET" and (ch in "+-" or ch.isdigit()):
                m = re.match(r"[+-]?\d+", s[i:])
                if not m:
                    return None
                tokens.append(("INT", m.group(0)))
                i += len(m.group(0))
                continue

            # Attached negative exponent immediately after ATOM or RPAREN (e.g. s-1, cm-2, m-3)
            if ch == "-" and tokens and tokens[-1][0] in ("ATOM", "RPAREN"):
                m = re.match(r"-\d+", s[i:])
                if m:
                    tokens.append(("CARET", "^"))
                    tokens.append(("INT", m.group(0)))
                    i += len(m.group(0))
                    continue
                return None

            # Numeric coefficient (e.g. 100 in g/100mL, 10 in 10^3)
            if ch.isdigit() or (ch == "." and i + 1 < n and s[i + 1].isdigit()):
                # Check if attached positive exponent directly after ATOM (e.g. cm2, m3)
                if tokens and tokens[-1][0] == "ATOM" and i > 0 and not s[i - 1].isspace():
                    m_exp = re.match(r"\d+", s[i:])
                    if m_exp:
                        tokens.append(("CARET", "^"))
                        tokens.append(("INT", m_exp.group(0)))
                        i += len(m_exp.group(0))
                        continue
                m_num = re.match(r"\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", s[i:])
                if not m_num:
                    return None
                tokens.append(("NUM", m_num.group(0)))
                i += len(m_num.group(0))
                continue

            # Unit atom (letters, Greek/special unit symbols, degree sign, %, ‰)
            m_atom = re.match(r"[A-Za-zμµΩΩÅÅ°℃℉%‰_]+", s[i:])
            if m_atom:
                atom_txt = m_atom.group(0)
                tokens.append(("ATOM", atom_txt))
                i += len(atom_txt)
                continue

            return None
        return tokens

    def parse(self, unit_str: str, allow_mojibake_repair: bool = False) -> Optional[ParsedUnit]:
        s = self._canonical_unit_str(unit_str, allow_mojibake_repair=allow_mojibake_repair)
        if not s:
            return None

        # Explicit dimensionless fraction labels
        if s in ("1", "dimensionless", "unitless", "fraction", "ratio"):
            return ParsedUnit(s, ZERO_DIM, Decimal(1), tag="fraction")

        # Fast-path standalone tagged dimensionless (including aliases with dots/slashes like wt.%, w/w%, v/v%)
        if s in self.tagged_dimless:
            meta = self.tagged_dimless[s]
            return ParsedUnit(s, ZERO_DIM, meta["scale"], tag=meta["tag"])
        if s in self.tagged_aliases:
            tsym = self.tagged_aliases[s]
            meta = self.tagged_dimless[tsym]
            return ParsedUnit(s, ZERO_DIM, meta["scale"], tag=meta["tag"])

        # Fast-path standalone affine temperature
        if s in self.affine_units:
            meta = self.affine_units[s]
            return ParsedUnit(s, meta["dim"], meta["scale"], meta["offset"], is_affine=True)
        if s in self.affine_aliases:
            asym = self.affine_aliases[s]
            meta = self.affine_units[asym]
            return ParsedUnit(s, meta["dim"], meta["scale"], meta["offset"], is_affine=True)

        # Fast-path standalone single base/prefixed atom
        direct = self._resolve_atom(s, inside_compound=False)
        if direct is not None:
            return direct

        tokens = self._tokenize(s)
        if not tokens:
            return None

        pos = 0
        atom_count = sum(1 for t, _ in tokens if t == "ATOM")
        has_ops = any(t in ("MUL", "DIV", "CARET", "LPAREN", "NUM") for t, _ in tokens)
        is_compound = atom_count > 1 or has_ops

        def peek() -> Optional[Tuple[str, str]]:
            return tokens[pos] if pos < len(tokens) else None

        def consume() -> Tuple[str, str]:
            nonlocal pos
            tok = tokens[pos]
            pos += 1
            return tok

        def mul_dim(d1: Tuple[int, ...], d2: Tuple[int, ...], sign: int = 1) -> Tuple[int, ...]:
            return tuple(a + sign * b for a, b in zip(d1, d2))

        def pow_dim(d: Tuple[int, ...], exp: int) -> Tuple[int, ...]:
            return tuple(a * exp for a in d)

        # Track whether numerator and denominator are both pure mass (e.g. g/100g, mg/kg)
        mass_num_present = False
        mass_den_present = False

        def parse_primary() -> Optional[Tuple[Tuple[int, ...], Decimal]]:
            tok = peek()
            if tok is None:
                return None
            kind, val = tok
            if kind == "LPAREN":
                consume()
                inner = parse_expr()
                if inner is None:
                    return None
                nxt = peek()
                if nxt is None or nxt[0] != "RPAREN":
                    return None
                consume()
                return inner
            if kind == "NUM":
                consume()
                try:
                    return (ZERO_DIM, Decimal(val))
                except InvalidOperation:
                    return None
            if kind == "ATOM":
                consume()
                pu = self._resolve_atom(val, inside_compound=is_compound)
                if pu is None:
                    return None
                return (pu.dim, pu.scale)
            return None

        def parse_factor() -> Optional[Tuple[Tuple[int, ...], Decimal]]:
            base = parse_primary()
            if base is None:
                return None
            dim, scale = base
            if peek() is not None and peek()[0] == "CARET":
                consume()
                exp_tok = peek()
                if exp_tok is None or exp_tok[0] not in ("INT", "NUM"):
                    return None
                consume()
                try:
                    exp_int = int(exp_tok[1])
                except ValueError:
                    return None
                dim = pow_dim(dim, exp_int)
                if exp_int >= 0:
                    scale = scale ** exp_int
                else:
                    if scale == 0:
                        return None
                    scale = Decimal(1) / (scale ** (-exp_int))
            return (dim, scale)

        def parse_product() -> Optional[Tuple[Tuple[int, ...], Decimal]]:
            first = parse_factor()
            if first is None:
                return None
            dim, scale = first
            while True:
                tok = peek()
                if tok is None or tok[0] in ("DIV", "RPAREN"):
                    break
                if tok[0] == "MUL":
                    consume()
                    nxt = parse_factor()
                    if nxt is None:
                        return None
                    dim = mul_dim(dim, nxt[0], 1)
                    scale = scale * nxt[1]
                elif tok[0] in ("ATOM", "NUM", "LPAREN"):
                    # Implicit multiplication (e.g. "100 mL", "mA cm^-2", "10^3 kg")
                    nxt = parse_factor()
                    if nxt is None:
                        return None
                    dim = mul_dim(dim, nxt[0], 1)
                    scale = scale * nxt[1]
                else:
                    break
            return (dim, scale)

        def parse_expr() -> Optional[Tuple[Tuple[int, ...], Decimal]]:
            nonlocal mass_num_present, mass_den_present
            left = parse_product()
            if left is None:
                return None
            dim, scale = left
            if dim == (0, 1, 0, 0, 0, 0, 0):
                mass_num_present = True
            while peek() is not None and peek()[0] == "DIV":
                consume()
                right = parse_product()
                if right is None or right[1] == 0:
                    return None
                if right[0] == (0, 1, 0, 0, 0, 0, 0):
                    mass_den_present = True
                dim = mul_dim(dim, right[0], -1)
                scale = scale / right[1]
            return (dim, scale)

        res = parse_expr()
        if res is None or pos != len(tokens):
            return None
        dim, scale = res
        is_mass_ratio = (dim == ZERO_DIM and mass_num_present and mass_den_present)
        return ParsedUnit(s, dim, scale, Decimal(0), is_affine=False, tag=None, is_mass_ratio=is_mass_ratio)

    def convert(
        self,
        val: Decimal,
        from_u: ParsedUnit,
        to_u: ParsedUnit,
        is_uncertainty: bool = False,
    ) -> Optional[Decimal]:
        if from_u.dim != to_u.dim:
            return None
        if is_uncertainty or (not from_u.is_affine and not to_u.is_affine):
            if to_u.scale == 0:
                return None
            return val * (from_u.scale / to_u.scale)
        # Affine temperature value conversion
        si_val = val * from_u.scale + from_u.offset
        return (si_val - to_u.offset) / to_u.scale

    def inverse_convert(
        self,
        std_val: Decimal,
        from_u: ParsedUnit,
        to_u: ParsedUnit,
        is_uncertainty: bool = False,
    ) -> Optional[Decimal]:
        return self.convert(std_val, to_u, from_u, is_uncertainty=is_uncertainty)


# ---------------------------------------------------------------------------
# Independent Raw Value Parser (for G5 verification & B1 baseline diff)
# ---------------------------------------------------------------------------

def parse_scientific_number_str(raw: str, decimal_comma: bool = False) -> Optional[Decimal]:
    """Parse a single clean/localized/scientific number string into Decimal."""
    s = unicodedata.normalize("NFKC", raw).strip()
    if not s:
        return None
    # Strip significance stars at end (e.g. 0.072***)
    s = re.sub(r"\*+$", "", s).strip()
    # Normalize unicode minus
    s = s.replace("−", "-").replace("–", "-")
    # Handle scientific notation like 1.2×10^5, 1.2 × 10⁵, 1.2*10^-3
    s = re.sub(r"[⁰¹²³⁴⁵⁶⁷⁸⁹⁻⁺]+", lambda m: "^" + m.group(0).translate(SUPERSCRIPT_MAP), s)
    sci_m = re.match(
        r"^([+-]?[\d\s.,]+?)\s*[×xX*]\s*10\s*\^?\s*([+-]?\d+)$",
        s,
    )
    if sci_m:
        mant = parse_scientific_number_str(sci_m.group(1), decimal_comma=decimal_comma)
        if mant is None:
            return None
        exp = int(sci_m.group(2))
        return mant * (Decimal(10) ** exp)

    # Space-grouped digits (e.g. "74 000", "1 234 567.8")
    if re.match(r"^[+-]?\d{1,3}(?:[ \u00a0\u202f]\d{3})+(?:[.,]\d+)?$", s):
        s = re.sub(r"[ \u00a0\u202f]", "", s)

    # Comma handling
    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            # EU thousands dot + decimal comma: 1.234,56
            s = s.replace(".", "").replace(",", ".")
        else:
            # US thousands comma + decimal dot: 1,234.56
            s = s.replace(",", "")
    elif "," in s:
        parts = s.split(",")
        if len(parts) == 2 and (decimal_comma or len(parts[1]) != 3):
            s = parts[0] + "." + parts[1]
        elif all(len(p) == 3 for p in parts[1:]):
            s = "".join(parts)

    try:
        d = Decimal(s)
        return d if d.is_finite() else None
    except InvalidOperation:
        return None


def parse_raw_measurement(
    raw_value: str,
    raw_unit: str,
    mojibake_map: Dict[str, str],
    decimal_comma: bool = False,
) -> Dict[str, Optional[Decimal]]:
    """Independently extract center, uncertainty, low, high, bound from raw_value."""
    res: Dict[str, Optional[Decimal]] = {
        "center": None,
        "err": None,
        "low": None,
        "high": None,
        "bound": None,
    }
    s = repair_mojibake_for_parse(raw_value or "", mojibake_map).strip()
    if not s:
        return res

    # Strip trailing raw_unit if duplicated in cell
    ru_clean = repair_mojibake_for_parse(raw_unit or "", mojibake_map).strip()
    if ru_clean and s.endswith(ru_clean) and len(s) > len(ru_clean):
        cand = s[: -len(ru_clean)].strip()
        if cand:
            s = cand

    # 0. Clinical/empirical composite forms: reference baseline, n/N (%), point (low-high), regression stars
    ref_m = re.match(r"^([+-]?\d+(?:[.,]\d+)?)\s*[\(（]\s*(?:ref\.?|reference|基线|参考|参照)\s*[\)）]$", s, re.I)
    if ref_m:
        c = parse_scientific_number_str(ref_m.group(1), decimal_comma=decimal_comma)
        if c is not None:
            res["center"] = c
            return res

    fp_m = re.match(r"^\d[\d,]*\s*(?:/\s*\d[\d,]*)?\s*[\(（]\s*([+-]?\d+(?:[.,]\d+)?)\s*%?\s*[\)）]$", s)
    if fp_m and ("/" in s or "%" in s):
        c = parse_scientific_number_str(fp_m.group(1), decimal_comma=decimal_comma)
        if c is not None:
            res["center"] = c
            return res

    pci_m = re.match(
        r"^([+-]?\d[\d., ]*?)\s*[\(（\[]\s*(?:(?:95%\s*)?CI[:\s]*|IQR[:\s]*)?([+-]?\d[\d., ]*?)\s*(?:–|—|~|,|to|-)\s*([+-]?\d[\d., ]*?)\s*[\)）\]](?:\s*[A-Za-z°℃℉μµ%‰/].*)?$",
        s, re.I,
    )
    if pci_m:
        c = parse_scientific_number_str(pci_m.group(1), decimal_comma=decimal_comma)
        lo = parse_scientific_number_str(pci_m.group(2), decimal_comma=decimal_comma)
        hi = parse_scientific_number_str(pci_m.group(3), decimal_comma=decimal_comma)
        if c is not None and lo is not None and hi is not None:
            res["center"] = c
            res["low"] = lo
            res["high"] = hi
            return res

    reg_m = re.match(r"^([+-]?\d[\d., ]*?)\*{1,3}(?:\s*[\(（]\s*([+-]?\d[\d., ]*?)\s*[\)）])?$", s)
    if reg_m:
        c = parse_scientific_number_str(reg_m.group(1), decimal_comma=decimal_comma)
        if c is not None:
            res["center"] = c
            if reg_m.group(2):
                res["err"] = parse_scientific_number_str(reg_m.group(2), decimal_comma=decimal_comma)
            return res

    # 1. Plus-minus form: "20 ± 2" or "20 +/- 2" (with optional trailing unit)
    pm_m = re.match(
        r"^([+-]?[\d\s.,×xX*^⁰¹²³⁴⁵⁶⁷⁸⁹⁻⁺eE+-]+?)\s*(?:±|\+/-|\+-)\s*([\d\s.,×xX*^⁰¹²³⁴⁵⁶⁷⁸⁹⁻⁺eE+-]+?)(?:\s*[A-Za-z°℃℉μµ%‰/].*)?$",
        s,
    )
    if pm_m:
        c = parse_scientific_number_str(pm_m.group(1), decimal_comma=decimal_comma)
        e = parse_scientific_number_str(pm_m.group(2), decimal_comma=decimal_comma)
        if c is not None and e is not None:
            res["center"] = c
            res["err"] = e
            return res

    # 2. Parenthetical last-digit uncertainty: "5.23(4)" -> center=5.23, err=0.04
    par_m = re.match(r"^([+-]?\d+(?:[.,](\d+))?)\((\d+)\)(?:\s*[A-Za-z°℃℉μµ%‰/].*)?$", s)
    if par_m:
        c = parse_scientific_number_str(par_m.group(1), decimal_comma=decimal_comma)
        frac = par_m.group(2) or ""
        unc_digits = int(par_m.group(3))
        if c is not None:
            res["center"] = c
            res["err"] = Decimal(unc_digits) * (Decimal(10) ** (-len(frac)))
            return res

    # 3. Censored inequality: "<0.01", "≤ 0.5", "> 100"
    cen_m = re.match(r"^(?:<=|>=|<|>|≤|≥)\s*([+-]?[\d\s.,×xX*^eE+-]+?)(?:\s*[A-Za-z°℃℉μµ%‰/].*)?$", s)
    if cen_m:
        b = parse_scientific_number_str(cen_m.group(1), decimal_comma=decimal_comma)
        if b is not None:
            res["bound"] = b
            return res

    # 4. Range: "180–220", "180-220", "180~220", "180 to 220"
    rng_m = re.match(
        r"^([+-]?\d+(?:[.,]\d+)?)\s*(?:–|—|~|to|-)\s*([+-]?\d+(?:[.,]\d+)?)(?:\s*[A-Za-z°℃℉μµ%‰/].*)?$",
        s,
    )
    if rng_m:
        lo = parse_scientific_number_str(rng_m.group(1), decimal_comma=decimal_comma)
        hi = parse_scientific_number_str(rng_m.group(2), decimal_comma=decimal_comma)
        if lo is not None and hi is not None:
            res["low"] = lo
            res["high"] = hi
            return res

    # 5. Plain/localized/scientific number (possibly followed by trailing unit)
    num = parse_scientific_number_str(s, decimal_comma=decimal_comma)
    if num is not None:
        res["center"] = num
        return res

    # Strip trailing unit token and retry
    lead_m = re.match(r"^([+-]?[\d\s.,]+(?:[eE][+-]?\d+)?)\s+[A-Za-z°℃℉μµ%‰/].*$", s)
    if lead_m:
        num = parse_scientific_number_str(lead_m.group(1), decimal_comma=decimal_comma)
        if num is not None:
            res["center"] = num
    return res


def extract_raw_records_list(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        if isinstance(data.get("datasets"), list):
            out: List[Dict[str, Any]] = []
            for ds in data["datasets"]:
                if not isinstance(ds, dict):
                    continue
                rkind = str(ds.get("record_kind") or "measurement").strip().lower()
                sfmt = str(ds.get("source_file") or "").rsplit(".", 1)[-1].lower()
                for row in (ds.get("rows") or []):
                    if isinstance(row, dict):
                        item = dict(row)
                        item.setdefault("record_type", rkind)
                        item.setdefault("source_format", sfmt)
                        out.append(item)
            if out:
                return out
        for key in ("records", "measurement_records", "rows", "data", "items"):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
    return []


def build_raw_lookup(
    work_dir: Path,
    out_dir: Path,
    bundle: Dict[str, Any],
) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    """Load original raw records from raw_records.json + any extra_records_snapshot in bundle."""
    lookup: Dict[str, Dict[str, Any]] = {}
    sources_loaded: List[str] = []

    raw_path = work_dir / "raw_records.json"
    if raw_path.exists():
        try:
            recs = extract_raw_records_list(load_json(raw_path))
            for r in recs:
                rid = str(r.get("row_id", "")).strip()
                if rid:
                    lookup[rid] = r
            sources_loaded.append(str(raw_path))
        except Exception:
            pass

    # Check extra_records_snapshot / extra_records_path in cleaning_bundle.json
    extra_snap = bundle.get("extra_records_snapshot")
    if isinstance(extra_snap, list):
        for r in extra_snap:
            if isinstance(r, dict):
                rid = str(r.get("row_id", "")).strip()
                if rid:
                    lookup[rid] = r
        sources_loaded.append("cleaning_bundle.json:extra_records_snapshot")
    elif isinstance(extra_snap, str) and extra_snap.strip():
        ep = Path(extra_snap)
        if not ep.is_absolute():
            ep = work_dir / ep if (work_dir / ep).exists() else out_dir / ep
        if ep.exists():
            try:
                recs = extract_raw_records_list(load_json(ep))
                for r in recs:
                    rid = str(r.get("row_id", "")).strip()
                    if rid:
                        lookup[rid] = r
                sources_loaded.append(str(ep))
            except Exception:
                pass

    for key in ("extra_records_path", "extra_records_file"):
        ep_str = bundle.get(key)
        if isinstance(ep_str, str) and ep_str.strip():
            ep = Path(ep_str)
            if not ep.is_absolute():
                ep = work_dir / ep if (work_dir / ep).exists() else out_dir / ep
            if ep.exists():
                try:
                    recs = extract_raw_records_list(load_json(ep))
                    for r in recs:
                        rid = str(r.get("row_id", "")).strip()
                        if rid and rid not in lookup:
                            lookup[rid] = r
                    sources_loaded.append(str(ep))
                except Exception:
                    pass

    return lookup, sources_loaded


def extract_orig_val_unit(
    raw_rec: Dict[str, Any],
    field_aliases: Dict[str, Any],
    field_mapping: Any,
) -> Tuple[Optional[str], Optional[str]]:
    """Extract original (raw_value, raw_unit) from a raw_records.json entry."""
    # Direct canonical keys
    val: Optional[str] = None
    unit: Optional[str] = None

    if "raw_value" in raw_rec:
        val = norm_newlines(raw_rec["raw_value"])
    if "raw_unit" in raw_rec:
        unit = norm_newlines(raw_rec["raw_unit"])
    if val is not None and unit is not None:
        return val, unit

    # Check nested raw dict if present
    container = raw_rec
    for nested_k in ("raw_cells", "raw", "fields", "raw_row", "data"):
        if isinstance(raw_rec.get(nested_k), dict):
            container = raw_rec[nested_k]
            break

    val_aliases = [a.lower() for a in field_aliases.get("column_aliases", {}).get("raw_value", [])]
    unit_aliases = [a.lower() for a in field_aliases.get("column_aliases", {}).get("raw_unit", [])]

    # Try field_mapping hints first
    mapped_val_cols: List[str] = []
    mapped_unit_cols: List[str] = []
    if isinstance(field_mapping, dict):
        # Support {"mappings": [...]} or {"source": {"orig": "canon"}} or {"orig": "canon"}
        candidates: List[Dict[str, Any]] = []
        if isinstance(field_mapping.get("mappings"), list):
            for item in field_mapping["mappings"]:
                if isinstance(item, dict):
                    orig = item.get("original") or item.get("source_column") or item.get("raw_column")
                    canon = item.get("canonical") or item.get("target_column") or item.get("mapped_to")
                    if orig and canon == "raw_value":
                        mapped_val_cols.append(str(orig))
                    elif orig and canon == "raw_unit":
                        mapped_unit_cols.append(str(orig))
        else:
            for k, v in field_mapping.items():
                if isinstance(v, str):
                    if v == "raw_value":
                        mapped_val_cols.append(str(k))
                    elif v == "raw_unit":
                        mapped_unit_cols.append(str(k))
                elif isinstance(v, dict):
                    candidates.append(v)
            for sub in candidates:
                for k, v in sub.items():
                    if v == "raw_value":
                        mapped_val_cols.append(str(k))
                    elif v == "raw_unit":
                        mapped_unit_cols.append(str(k))

    if val is None:
        for col in mapped_val_cols:
            if col in container:
                val = norm_newlines(container[col])
                break
    if val is None:
        for k, v in container.items():
            if str(k).strip().lower() in val_aliases:
                val = norm_newlines(v)
                break

    if unit is None:
        for col in mapped_unit_cols:
            if col in container:
                unit = norm_newlines(container[col])
                break
    if unit is None:
        for k, v in container.items():
            if str(k).strip().lower() in unit_aliases:
                unit = norm_newlines(v)
                break

    return val, unit


# ---------------------------------------------------------------------------
# Reference Corpus Extraction (for G7 Verbatim Quote Verification)
# ---------------------------------------------------------------------------

def extract_text_from_office_zip(path: Path) -> List[str]:
    texts: List[str] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            if "word/document.xml" in names:
                for nm in names:
                    if nm.startswith("word/") and nm.endswith(".xml"):
                        try:
                            root = ET.fromstring(zf.read(nm))
                            # Join text per paragraph
                            chunks: List[str] = []
                            for elem in root.iter():
                                tag = elem.tag.split("}")[-1]
                                if tag == "t" and elem.text:
                                    chunks.append(elem.text)
                                elif tag in ("p", "tr", "br"):
                                    chunks.append(" ")
                            texts.append("".join(chunks))
                        except Exception:
                            pass
            elif any(nm.startswith("xl/") for nm in names):
                shared: List[str] = []
                if "xl/sharedStrings.xml" in names:
                    try:
                        root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                        for si in root.iter():
                            if si.tag.split("}")[-1] == "si":
                                parts = [e.text for e in si.iter() if e.tag.split("}")[-1] == "t" and e.text]
                                shared.append("".join(parts))
                        texts.append(" ".join(shared))
                    except Exception:
                        pass
                for nm in names:
                    if nm.startswith("xl/worksheets/") and nm.endswith(".xml"):
                        try:
                            root = ET.fromstring(zf.read(nm))
                            row_chunks: List[str] = []
                            for elem in root.iter():
                                tag = elem.tag.split("}")[-1]
                                if tag == "c":
                                    ctype = elem.attrib.get("t", "")
                                    v_el = None
                                    for ch in elem:
                                        ctag = ch.tag.split("}")[-1]
                                        if ctag == "v":
                                            v_el = ch
                                        elif ctag == "is":
                                            t_parts = [t.text for t in ch.iter() if t.tag.split("}")[-1] == "t" and t.text]
                                            row_chunks.append("".join(t_parts))
                                    if v_el is not None and v_el.text is not None:
                                        if ctype == "s":
                                            try:
                                                idx = int(v_el.text)
                                                if 0 <= idx < len(shared):
                                                    row_chunks.append(shared[idx])
                                            except ValueError:
                                                pass
                                        else:
                                            row_chunks.append(v_el.text)
                            texts.append(" ".join(row_chunks))
                        except Exception:
                            pass
    except Exception:
        pass
    return texts


def read_text_best_effort(path: Path) -> List[str]:
    suffix = path.suffix.lower()
    if suffix in (".docx", ".xlsx"):
        return extract_text_from_office_zip(path)
    if suffix in (".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".zip"):
        return []
    try:
        raw_bytes = path.read_bytes()
    except Exception:
        return []
    results: List[str] = []
    try:
        txt = raw_bytes.decode("utf-8-sig")
        results.append(txt)
    except UnicodeDecodeError:
        for enc in ("gb18030", "latin-1"):
            try:
                results.append(raw_bytes.decode(enc))
                break
            except UnicodeDecodeError:
                continue
        if not results:
            results.append(raw_bytes.decode("utf-8", errors="replace"))

    # For CSV/TSV snapshots, also index cell-space-joined rows so quotes across cells match cleanly
    if suffix in (".csv", ".tsv") and results:
        try:
            delim = "\t" if suffix == ".tsv" else ","
            rows_joined: List[str] = []
            for row in csv.reader(results[0].splitlines(), delimiter=delim):
                rows_joined.append(" ".join(c.strip() for c in row if c.strip()))
            results.append("\n".join(rows_joined))
        except Exception:
            pass
    return results


def load_reference_corpus(work_dir: Path) -> List[Tuple[str, str]]:
    """Return list of (source_label, normalized_text) from snapshots/* and papers/*/doc.md."""
    corpus: List[Tuple[str, str]] = []
    snap_dir = work_dir / "snapshots"
    if snap_dir.exists() and snap_dir.is_dir():
        for p in sorted(snap_dir.rglob("*")):
            if p.is_file():
                for chunk in read_text_best_effort(p):
                    norm = normalize_quote_text(chunk)
                    if norm:
                        corpus.append((str(p), norm))
    papers_dir = work_dir / "papers"
    if papers_dir.exists() and papers_dir.is_dir():
        for p in sorted(papers_dir.glob("*/doc.md")):
            if p.is_file():
                for chunk in read_text_best_effort(p):
                    norm = normalize_quote_text(chunk)
                    if norm:
                        corpus.append((str(p), norm))
        for p in sorted(papers_dir.glob("*/doc_clean.md")):
            if p.is_file():
                for chunk in read_text_best_effort(p):
                    norm = normalize_quote_text(chunk)
                    if norm:
                        corpus.append((str(p), norm))
    return corpus


# ---------------------------------------------------------------------------
# 8 Zero-Trust Hard Gates (G1-G8)
# ---------------------------------------------------------------------------

def run_gate_g1(work_dir: Path, manifest: Dict[str, Any], strict: bool) -> Dict[str, Any]:
    failures: List[Dict[str, Any]] = []
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, list) or len(files) == 0:
        failures.append({
            "code": "MISSING_MANIFEST_FILES",
            "message": "intake_manifest.json is missing or has no files entries.",
        })
        return {
            "gate": "G1",
            "name": "G1_snapshot_integrity",
            "pass": False,
            "details": "Manifest files list missing or empty.",
            "failures": failures,
        }

    verified = 0
    for idx, fentry in enumerate(files):
        if not isinstance(fentry, dict):
            failures.append({"code": "INVALID_FILE_ENTRY", "index": idx})
            continue
        status = str(fentry.get("status", "")).strip().lower()
        snap = fentry.get("snapshot_path") or fentry.get("snapshot")
        expected_sha = fentry.get("sha256")
        if status in ("unreadable", "missing", "failed", "error") and not snap and not expected_sha:
            # Unreadable/missing input has no snapshot; G8 handles honest status linkage
            continue
        if not snap:
            failures.append({
                "code": "MISSING_SNAPSHOT_PATH",
                "file": fentry.get("original_path") or fentry.get("filename") or idx,
            })
            continue
        if not expected_sha or not isinstance(expected_sha, str):
            failures.append({
                "code": "MISSING_SNAPSHOT_SHA256",
                "snapshot_path": str(snap),
            })
            continue
        snap_path = Path(str(snap))
        if not snap_path.is_absolute():
            snap_path = work_dir / snap_path
        if not snap_path.exists() or not snap_path.is_file():
            failures.append({
                "code": "SNAPSHOT_FILE_MISSING",
                "snapshot_path": str(snap_path),
            })
            continue
        actual_sha = sha256_file(snap_path)
        if actual_sha.lower() != expected_sha.strip().lower():
            failures.append({
                "code": "SNAPSHOT_SHA256_MISMATCH",
                "snapshot_path": str(snap_path),
                "expected": expected_sha.strip().lower(),
                "actual": actual_sha.lower(),
            })
        else:
            verified += 1

    passed = len(failures) == 0 and (verified > 0 or not strict)
    return {
        "gate": "G1",
        "name": "G1_snapshot_integrity",
        "pass": passed,
        "details": f"Verified SHA-256 on {verified}/{len(files)} snapshot file(s); {len(failures)} failure(s).",
        "failures": failures,
    }


def run_gate_g2(
    cleaned_all: List[Dict[str, str]],
    stats_ready: List[Dict[str, str]],
    biblio_cleaned: List[Dict[str, str]],
    raw_lookup: Dict[str, Dict[str, Any]],
    bundle: Dict[str, Any],
) -> Dict[str, Any]:
    failures: List[Dict[str, Any]] = []

    # 1. Unique non-empty row_id in cleaned_all.csv
    seen_ids: Set[str] = set()
    included_ids: Set[str] = set()
    excluded_count = 0
    for idx, row in enumerate(cleaned_all):
        rid = row.get("row_id", "").strip()
        if not rid:
            failures.append({"code": "EMPTY_ROW_ID", "row_index": idx})
        elif rid in seen_ids:
            failures.append({"code": "DUPLICATE_ROW_ID", "row_id": rid})
        else:
            seen_ids.add(rid)

        if is_truthy_str(row.get("include_in_stats", "")):
            included_ids.add(rid)
        else:
            excluded_count += 1

        # Zero silent imputation check
        vkind = row.get("value_kind", "").strip().lower()
        vstd = row.get("value_std", "").strip()
        if vkind == "missing" and vstd != "":
            failures.append({
                "code": "SILENT_ZERO_OR_VALUE_IMPUTATION",
                "row_id": rid,
                "raw_value": row.get("raw_value", ""),
                "value_std": vstd,
                "message": "Missing row must have empty value_std (zero silent imputation).",
            })

    # 2. Row conservation equation: len(cleaned_all) == len(stats_ready) + count(include_in_stats != "true")
    if len(cleaned_all) != len(stats_ready) + excluded_count:
        failures.append({
            "code": "ROW_CONSERVATION_MISMATCH",
            "cleaned_all_rows": len(cleaned_all),
            "stats_ready_rows": len(stats_ready),
            "excluded_rows": excluded_count,
        })

    # Exact row_id set agreement between included rows and stats_ready.csv
    stats_ids: Set[str] = set()
    for idx, row in enumerate(stats_ready):
        rid = row.get("row_id", "").strip()
        if rid in stats_ids:
            failures.append({"code": "DUPLICATE_STATS_ROW_ID", "row_id": rid})
        stats_ids.add(rid)

        vkind = row.get("value_kind", "").strip().lower()
        if vkind in ("missing", "range", "censored", "unparseable"):
            failures.append({
                "code": "STATS_POLLUTED_VALUE_KIND",
                "row_id": rid,
                "value_kind": vkind,
            })

        rlayer = row.get("record_layer", "").strip().lower()
        if rlayer == "secondary_cite":
            failures.append({
                "code": "STATS_POLLUTED_SECONDARY_CITE",
                "row_id": rid,
            })

        dstat = row.get("dup_status", "").strip().lower()
        if dstat in ("duplicate_record", "scientific_conflict"):
            failures.append({
                "code": "STATS_POLLUTED_DUP_STATUS",
                "row_id": rid,
                "dup_status": dstat,
            })

        if "include_in_stats" in row and not is_truthy_str(row.get("include_in_stats", "")):
            failures.append({
                "code": "STATS_ROW_NOT_INCLUDED",
                "row_id": rid,
                "include_in_stats": row.get("include_in_stats", ""),
            })

    if stats_ids != included_ids:
        missing_in_stats = sorted(included_ids - stats_ids)[:10]
        extra_in_stats = sorted(stats_ids - included_ids)[:10]
        failures.append({
            "code": "STATS_ID_SET_MISMATCH",
            "missing_in_stats": missing_in_stats,
            "extra_in_stats": extra_in_stats,
        })

    # 3. Cross-check against cleaning_bundle.json["counts"]
    counts = bundle.get("counts") if isinstance(bundle, dict) else None
    if not isinstance(counts, dict):
        failures.append({"code": "MISSING_BUNDLE_COUNTS"})
    else:
        b_total = counts.get("total_measurement_rows")
        b_stats = counts.get("stats_ready_rows")
        if b_total is None or int(b_total) != len(cleaned_all):
            failures.append({
                "code": "BUNDLE_TOTAL_ROWS_MISMATCH",
                "bundle_total_measurement_rows": b_total,
                "actual_cleaned_all_rows": len(cleaned_all),
            })
        if b_stats is None or int(b_stats) != len(stats_ready):
            failures.append({
                "code": "BUNDLE_STATS_ROWS_MISMATCH",
                "bundle_stats_ready_rows": b_stats,
                "actual_stats_ready_rows": len(stats_ready),
            })

    # 4. Cross-check raw_records conservation (no silent drop of raw measurement rows)
    biblio_ids: Set[str] = set()
    for r in biblio_cleaned:
        rid = r.get("row_id", "").strip()
        if rid:
            biblio_ids.add(rid)
        for mcol in ("merged_row_ids", "source_row_ids", "duplicate_row_ids", "member_row_ids"):
            mval = r.get(mcol, "").strip()
            if mval:
                for tok in re.split(r"[;,|\s]+", mval):
                    if tok.strip():
                        biblio_ids.add(tok.strip())
    # Also allow parent_row_id prefix matches for wide-table unpivoting
    parent_ids_in_cleaned: Set[str] = set(seen_ids)
    for r in cleaned_all:
        pid = r.get("parent_row_id", "").strip()
        if pid:
            parent_ids_in_cleaned.add(pid)
    # Build prefix index for unpivoted IDs like "<raw_id>_c1" or "<raw_id>::col"
    for raw_id, raw_rec in raw_lookup.items():
        rtype = str(raw_rec.get("record_type", raw_rec.get("kind", ""))).strip().lower()
        sfmt = str(raw_rec.get("source_format", raw_rec.get("format", ""))).strip().lower()
        if rtype in ("biblio", "bibliographic", "reference", "citation") or sfmt in ("bib", "bibtex", "ris"):
            continue
        if raw_id in parent_ids_in_cleaned or raw_id in biblio_ids:
            continue
        # Check if any cleaned row_id starts with raw_id + separator (unpivoted wide table)
        if any(
            cid.startswith(raw_id + "_") or cid.startswith(raw_id + ":") or cid.startswith(raw_id + ".")
            for cid in seen_ids
        ):
            continue
        # Check if raw record was completely empty (all values blank)
        non_meta = [
            v for k, v in raw_rec.items()
            if k not in ("row_id", "source_id", "source_locator", "record_type", "file", "sheet", "line_no")
            and str(v or "").strip() != ""
        ]
        if not non_meta:
            continue
        failures.append({
            "code": "SILENT_ROW_DROP_FROM_RAW",
            "row_id": raw_id,
            "message": "Raw measurement record is absent from cleaned_all.csv and biblio_cleaned.csv.",
        })

    return {
        "gate": "G2",
        "name": "G2_row_conservation",
        "pass": len(failures) == 0,
        "details": (
            f"cleaned_all={len(cleaned_all)}, stats_ready={len(stats_ready)}, "
            f"excluded={excluded_count}, failures={len(failures)}."
        ),
        "failures": failures,
    }


def run_gate_g3(
    cleaned_all: List[Dict[str, str]],
    raw_lookup: Dict[str, Dict[str, Any]],
    field_aliases: Dict[str, Any],
    field_mapping: Any,
    change_log: List[Dict[str, str]],
    strict: bool,
) -> Dict[str, Any]:
    failures: List[Dict[str, Any]] = []

    if len(cleaned_all) > 0 and len(raw_lookup) == 0:
        failures.append({
            "code": "MISSING_RAW_RECORDS_SOURCE",
            "message": "Cannot verify raw column immutability because raw_records.json / extra_records_snapshot is empty or missing.",
        })
        return {
            "gate": "G3",
            "name": "G3_raw_column_immutability",
            "pass": False,
            "details": "Raw records source missing.",
            "failures": failures,
        }

    # Index R03 header-unit split entries (only valid when original raw_unit was absent/empty)
    r03_unit_split_rows: Set[str] = set()
    for ch in change_log:
        rid = ch.get("row_id", "").strip()
        rule_id = ch.get("rule_id", "").strip()
        field = ch.get("field", "").strip().lower()
        if rid and rule_id == "R03" and "unit" in field:
            r03_unit_split_rows.add(rid)

    checked = 0
    for row in cleaned_all:
        rid = row.get("row_id", "").strip()
        c_val = norm_newlines(row.get("raw_value", ""))
        c_unit = norm_newlines(row.get("raw_unit", ""))

        raw_rec = raw_lookup.get(rid)
        if raw_rec is None:
            pid = row.get("parent_row_id", "").strip()
            if pid and pid in raw_lookup:
                raw_rec = raw_lookup[pid]
            else:
                # Try unpivoted prefix match
                for sep in ("_", ":", "."):
                    if sep in rid:
                        pref = rid.rsplit(sep, 1)[0]
                        if pref in raw_lookup:
                            raw_rec = raw_lookup[pref]
                            break

        if raw_rec is None:
            failures.append({
                "code": "ORPHAN_CLEANED_ROW_ID",
                "row_id": rid,
                "message": "row_id in cleaned_all.csv has no matching record in raw_records.json.",
            })
            continue

        checked += 1
        orig_val, orig_unit = extract_orig_val_unit(raw_rec, field_aliases, field_mapping)

        if orig_val is not None:
            if c_val != orig_val:
                failures.append({
                    "code": "RAW_VALUE_MUTATED",
                    "row_id": rid,
                    "original_raw_value": orig_val,
                    "cleaned_raw_value": c_val,
                })
        else:
            # Wide-table unpivoted row: ensure c_val matches one of the original raw cells
            raw_vals = {norm_newlines(v) for v in raw_rec.values() if not isinstance(v, (dict, list))}
            for nk in ("raw_cells", "raw"):
                if isinstance(raw_rec.get(nk), dict):
                    raw_vals |= {norm_newlines(v) for v in raw_rec[nk].values()}
            if c_val not in raw_vals and strict:
                failures.append({
                    "code": "RAW_VALUE_UNVERIFIABLE_IN_PARENT",
                    "row_id": rid,
                    "cleaned_raw_value": c_val,
                })

        if orig_unit is not None:
            if c_unit != orig_unit:
                # Never allow mutating a non-empty raw_unit!
                if orig_unit != "" or rid not in r03_unit_split_rows:
                    failures.append({
                        "code": "RAW_UNIT_MUTATED",
                        "row_id": rid,
                        "original_raw_unit": orig_unit,
                        "cleaned_raw_unit": c_unit,
                    })

    return {
        "gate": "G3",
        "name": "G3_raw_column_immutability",
        "pass": len(failures) == 0,
        "details": f"Checked {checked}/{len(cleaned_all)} rows against raw_records; {len(failures)} violation(s).",
        "failures": failures,
    }


def run_gate_g4(
    cleaned_all: List[Dict[str, str]],
    biblio_cleaned: List[Dict[str, str]],
    change_log: List[Dict[str, str]],
    rules_catalog: Dict[str, Any],
) -> Dict[str, Any]:
    failures: List[Dict[str, Any]] = []

    valid_rule_ids: Set[str] = set()
    for r in rules_catalog.get("rules", []):
        if isinstance(r, dict) and r.get("rule_id"):
            valid_rule_ids.add(str(r["rule_id"]).strip())
    for sc in rules_catalog.get("sub_codes", {}).keys():
        valid_rule_ids.add(str(sc).strip())

    def is_valid_rule_id(rid: str) -> bool:
        if not rid:
            return False
        if rid in valid_rule_ids:
            return True
        if re.match(r"^R-REVIEW-[A-Z0-9_-]+$", rid):
            return True
        # Allow composite "R08/CONV-LIN" or "R08:CONV-LIN" if every part is valid
        for sep in ("/", ":"):
            if sep in rid:
                parts = [p.strip() for p in rid.split(sep)]
                if all(p in valid_rule_ids or re.match(r"^R-REVIEW-[A-Z0-9_-]+$", p) for p in parts):
                    return True
        return False

    valid_row_ids: Set[str] = {
        r.get("row_id", "").strip() for r in cleaned_all if r.get("row_id", "").strip()
    } | {
        r.get("row_id", "").strip() for r in biblio_cleaned if r.get("row_id", "").strip()
    }

    logged_row_ids: Set[str] = set()
    for idx, ch in enumerate(change_log):
        rid = ch.get("row_id", "").strip()
        rule_id = ch.get("rule_id", "").strip()
        sub_code = ch.get("sub_code", "").strip()
        ckind = ch.get("change_kind", "").strip().lower()
        before = ch.get("before", "")
        after = ch.get("after", "")

        if not is_valid_rule_id(rule_id):
            failures.append({
                "code": "INVALID_RULE_ID",
                "log_index": idx,
                "row_id": rid,
                "rule_id": rule_id,
            })
        if sub_code and not is_valid_rule_id(sub_code):
            failures.append({
                "code": "INVALID_SUB_CODE",
                "log_index": idx,
                "row_id": rid,
                "sub_code": sub_code,
            })

        if not rid or rid not in valid_row_ids:
            failures.append({
                "code": "INVALID_CHANGELOG_ROW_ID",
                "log_index": idx,
                "row_id": rid,
            })
        else:
            logged_row_ids.add(rid)

        # Verify non-empty before/after where applicable
        if ckind == "conversion":
            if str(before).strip() == "" or str(after).strip() == "":
                failures.append({
                    "code": "EMPTY_CONVERSION_BEFORE_AFTER",
                    "log_index": idx,
                    "row_id": rid,
                    "before": before,
                    "after": after,
                })
        elif rule_id not in ("R11", "R55", "R01"):
            if str(before).strip() == "" and str(after).strip() == "":
                failures.append({
                    "code": "EMPTY_CHANGELOG_BEFORE_AND_AFTER",
                    "log_index": idx,
                    "row_id": rid,
                    "rule_id": rule_id,
                })

    # Reconcile cleaned_all mutations back to change_log
    for row in cleaned_all:
        rid = row.get("row_id", "").strip()
        raw_val = row.get("raw_value", "")
        val_std = row.get("value_std", "")
        raw_unit = row.get("raw_unit", "")
        unit_std = row.get("unit_std", "")
        vkind = row.get("value_kind", "").strip().lower()

        unit_changed = (unit_std != raw_unit and val_std.strip() != "")
        point_val_changed = (vkind == "point" and val_std != raw_val)

        if (unit_changed or point_val_changed) and rid not in logged_row_ids:
            failures.append({
                "code": "UNLOGGED_VALUE_OR_UNIT_CHANGE",
                "row_id": rid,
                "raw_value": raw_val,
                "value_std": val_std,
                "raw_unit": raw_unit,
                "unit_std": unit_std,
            })

    return {
        "gate": "G4",
        "name": "G4_changelog_reconciliation",
        "pass": len(failures) == 0,
        "details": f"Validated {len(change_log)} change_log entries across {len(valid_row_ids)} rows; {len(failures)} failure(s).",
        "failures": failures,
    }


def _decimal_ulp(d: Decimal) -> Decimal:
    tup = d.as_tuple()
    exp = tup.exponent if isinstance(tup.exponent, int) else 0
    return Decimal(1).scaleb(exp)


def _is_within_sigfig_tolerance(actual: Decimal, expected: Decimal) -> bool:
    diff = abs(actual - expected)
    if diff == 0:
        return True
    ulp = _decimal_ulp(actual)
    abs_tol = max(Decimal("0.6") * ulp, abs(expected) * Decimal("1e-6"), Decimal("1e-9"))
    if expected == 0:
        return diff <= abs_tol
    rel_err = diff / abs(expected)
    # Must satisfy BOTH rounding ULP tolerance AND bounded relative error (<= 5% even for 1-sig-fig)
    return diff <= abs_tol and rel_err <= Decimal("0.05")


def _has_geometric_exponent(unit_str: str, parsed_u: ParsedUnit) -> bool:
    if abs(parsed_u.dim[0]) >= 2:
        return True
    return bool(re.search(r"(?:\^?[23]|[²³])", unit_str))


def _extract_trailing_unit(text: str, mojibake_map: Dict[str, str]) -> str:
    s = repair_mojibake_for_parse(text or "", mojibake_map).strip()
    if not s:
        return ""
    m = re.search(r"[\d)]\s+([A-Za-z°℃℉μµΩΩÅÅ%‰][A-Za-z0-9°℃℉μµΩΩÅÅ%‰/^·•*()._-]*)$", s)
    return m.group(1).strip() if m else ""


def run_gate_g5(
    cleaned_all: List[Dict[str, str]],
    change_log: List[Dict[str, str]],
    bundle: Dict[str, Any],
    unit_parser: IndependentUnitParser,
    mojibake_map: Dict[str, str],
    strict: bool,
) -> Dict[str, Any]:
    failures: List[Dict[str, Any]] = []
    rows_by_id: Dict[str, Dict[str, str]] = {
        r.get("row_id", "").strip(): r for r in cleaned_all if r.get("row_id", "").strip()
    }

    # Detect whether decimal_comma override was enabled
    cfg = bundle.get("config") if isinstance(bundle.get("config"), dict) else {}
    override = bundle.get("rule_override") if isinstance(bundle.get("rule_override"), dict) else {}
    decimal_comma = bool(
        bundle.get("decimal_comma")
        or cfg.get("decimal_comma")
        or override.get("decimal_comma")
        or override.get("eu_decimal")
        or str(override.get("locale", cfg.get("locale", ""))).lower() in ("eu", "de", "fr")
    )

    # Identify rows whose unit_std came from R-REVIEW-UNIT (label correction, not conversion)
    review_unit_rows: Set[str] = set()
    for dec in (bundle.get("applied_review_decisions") or []):
        if isinstance(dec, dict):
            act = str(dec.get("action") or dec.get("decision_type") or dec.get("type") or "").lower()
            rid = str(dec.get("row_id", "")).strip()
            if rid and ("unit" in act or str(dec.get("rule_id", "")).startswith("R-REVIEW-UNIT")):
                review_unit_rows.add(rid)
    for ch in change_log:
        rid = ch.get("row_id", "").strip()
        if rid and (
            ch.get("rule_id", "").strip() == "R-REVIEW-UNIT"
            or ch.get("sub_code", "").strip() == "R-REVIEW-UNIT"
        ):
            review_unit_rows.add(rid)

    conversion_row_ids: Set[str] = set()
    conversion_entries: List[Tuple[str, Optional[Dict[str, str]]]] = []

    # Collect all explicit conversion entries in change_log.csv
    for ch in change_log:
        ckind = ch.get("change_kind", "").strip().lower()
        rule_id = ch.get("rule_id", "").strip()
        sub_code = ch.get("sub_code", "").strip()
        rid = ch.get("row_id", "").strip()
        is_conv = (
            ckind == "conversion"
            or rule_id.startswith("CONV-")
            or sub_code.startswith("CONV-")
            or (rule_id == "R08" and ckind in ("conversion", "unit_conversion", ""))
        )
        if is_conv and rid:
            conversion_row_ids.add(rid)
            conversion_entries.append((rid, ch))

    # Also catch any row in cleaned_all where unit changed (and not R-REVIEW-UNIT / pure mojibake/alias)
    for rid, row in rows_by_id.items():
        if rid in conversion_row_ids or rid in review_unit_rows:
            continue
        ru = row.get("raw_unit", "").strip()
        su = row.get("unit_std", "").strip()
        vstd = row.get("value_std", "").strip()
        if ru and su and vstd and repair_mojibake_for_parse(ru, mojibake_map) != su:
            conversion_entries.append((rid, None))

    checked_conversions = 0
    seen_checked: Set[Tuple[str, str, str]] = set()
    # Track expected vs actual for non-collapse check: (source_id, metric_std, raw_unit, unit_std) -> list of (row_id, expected, actual)
    collapse_buckets: Dict[Tuple[str, str, str, str], List[Tuple[str, Decimal, str]]] = defaultdict(list)

    for rid, ch in conversion_entries:
        row = rows_by_id.get(rid)
        if row is None:
            continue

        raw_unit = row.get("raw_unit", "").strip()
        unit_std = row.get("unit_std", "").strip()
        if ch is not None:
            raw_unit = first_nonempty(ch, ("from_unit", "raw_unit"), raw_unit)
            unit_std = first_nonempty(ch, ("to_unit", "unit_std"), unit_std)
        if not raw_unit:
            raw_unit = _extract_trailing_unit(
                (ch.get("before", "") if ch else "") or row.get("raw_value", ""),
                mojibake_map,
            )

        dedup_key = (rid, raw_unit, unit_std)
        if dedup_key in seen_checked:
            continue
        seen_checked.add(dedup_key)

        if not raw_unit or not unit_std:
            continue

        # Check forbidden unconvertible pairs
        unconv = unit_parser.is_unconvertible_pair(raw_unit, unit_std)
        if unconv is not None:
            failures.append({
                "code": "UNCONVERTIBLE_PAIR_VIOLATION",
                "row_id": rid,
                "raw_unit": raw_unit,
                "unit_std": unit_std,
                "missing_constant": unconv,
            })
            continue

        from_u = unit_parser.parse(raw_unit, allow_mojibake_repair=True)
        to_u = unit_parser.parse(unit_std, allow_mojibake_repair=False)

        if from_u is None or to_u is None:
            if ch is not None or strict:
                failures.append({
                    "code": "UNPARSEABLE_CONVERSION_UNIT",
                    "row_id": rid,
                    "raw_unit": raw_unit,
                    "unit_std": unit_std,
                })
            continue

        # 7D dimension compatibility check
        if from_u.dim != to_u.dim:
            failures.append({
                "code": "DIMENSION_MISMATCH",
                "row_id": rid,
                "raw_unit": raw_unit,
                "from_dim": list(from_u.dim),
                "unit_std": unit_std,
                "to_dim": list(to_u.dim),
            })
            continue

        # Dimensionless tag compatibility check (prevent silent wt% <-> at% / vol% etc.)
        if from_u.tag and to_u.tag:
            incompatible_tags = {
                ("mass_fraction", "atomic_fraction"),
                ("atomic_fraction", "mass_fraction"),
                ("mass_fraction", "volume_fraction"),
                ("volume_fraction", "mass_fraction"),
                ("atomic_fraction", "volume_fraction"),
                ("volume_fraction", "atomic_fraction"),
            }
            if (from_u.tag, to_u.tag) in incompatible_tags:
                failures.append({
                    "code": "INCOMPATIBLE_DIMENSIONLESS_TAG",
                    "row_id": rid,
                    "raw_unit": raw_unit,
                    "unit_std": unit_std,
                    "from_tag": from_u.tag,
                    "to_tag": to_u.tag,
                })
                continue

        # Parse raw numeric value(s)
        raw_parsed = parse_raw_measurement(
            row.get("raw_value", ""), raw_unit, mojibake_map, decimal_comma=decimal_comma
        )
        # Fallback to change_log before if raw_value didn't parse cleanly
        if (
            raw_parsed["center"] is None
            and raw_parsed["low"] is None
            and raw_parsed["bound"] is None
            and ch is not None
        ):
            raw_parsed = parse_raw_measurement(
                ch.get("before", ""), raw_unit, mojibake_map, decimal_comma=decimal_comma
            )

        checked_conversions += 1

        # A. Verify center value conversion + reverse round-trip
        actual_center = parse_decimal_strict(row.get("value_std", ""))
        if raw_parsed["center"] is not None and actual_center is not None:
            expected_center = unit_parser.convert(raw_parsed["center"], from_u, to_u, is_uncertainty=False)
            if expected_center is None:
                failures.append({
                    "code": "CONVERSION_COMPUTE_FAILED",
                    "row_id": rid,
                    "raw_unit": raw_unit,
                    "unit_std": unit_std,
                })
                continue

            if not _is_within_sigfig_tolerance(actual_center, expected_center):
                is_geom = _has_geometric_exponent(raw_unit, from_u) or _has_geometric_exponent(unit_std, to_u)
                code = "GEOMETRIC_DIMENSION_MISMATCH" if is_geom else "CONVERSION_FACTOR_MISMATCH"
                failures.append({
                    "code": code,
                    "row_id": rid,
                    "raw_value": row.get("raw_value", ""),
                    "raw_unit": raw_unit,
                    "unit_std": unit_std,
                    "expected_value_std": str(expected_center.normalize()),
                    "actual_value_std": str(actual_center),
                })
            else:
                # Reverse round-trip verification
                reconstructed = unit_parser.inverse_convert(actual_center, from_u, to_u, is_uncertainty=False)
                if reconstructed is not None:
                    # Tolerance in raw units = mapped ULP of actual_center back to raw units
                    scale_ratio = abs(to_u.scale / from_u.scale) if from_u.scale != 0 else Decimal(1)
                    raw_tol = max(
                        Decimal("0.6") * _decimal_ulp(actual_center) * scale_ratio,
                        abs(raw_parsed["center"]) * Decimal("1e-6"),
                        Decimal("1e-9"),
                    )
                    if abs(reconstructed - raw_parsed["center"]) > raw_tol:
                        failures.append({
                            "code": "ROUNDTRIP_INVERSION_MISMATCH",
                            "row_id": rid,
                            "raw_numeric": str(raw_parsed["center"]),
                            "reconstructed_raw": str(reconstructed),
                            "value_std": str(actual_center),
                        })

            # Also check change_log["after"] numeric consistency if change_log entry exists
            if ch is not None and ch.get("after", "").strip():
                after_parsed = parse_raw_measurement(
                    ch.get("after", ""), unit_std, mojibake_map, decimal_comma=False
                )
                if after_parsed["center"] is not None:
                    if not _is_within_sigfig_tolerance(after_parsed["center"], expected_center):
                        is_geom = _has_geometric_exponent(raw_unit, from_u) or _has_geometric_exponent(unit_std, to_u)
                        failures.append({
                            "code": "GEOMETRIC_DIMENSION_MISMATCH" if is_geom else "CHANGELOG_AFTER_CONVERSION_MISMATCH",
                            "row_id": rid,
                            "changelog_after": ch.get("after", ""),
                            "expected_value_std": str(expected_center.normalize()),
                        })

            bkey = (row.get("source_id", ""), row.get("metric_std", ""), raw_unit, unit_std)
            collapse_buckets[bkey].append((rid, expected_center, row.get("value_std", "").strip()))

        # B. Verify uncertainty / ± error linear-only scaling (CRITICAL for affine temperature!)
        raw_err = raw_parsed["err"]
        actual_err_str = first_nonempty(
            row,
            (
                "uncertainty_std", "error_std", "err_std", "unc_std", "value_uncertainty",
                "value_sd", "sd_std", "value_err", "uncertainty", "error", "sd",
            ),
            "",
        )
        actual_err = parse_decimal_strict(actual_err_str)
        # Also inspect change_log after for "293.15 ± 275.15 K"
        if actual_err is None and ch is not None and ch.get("after", "").strip():
            after_p = parse_raw_measurement(ch.get("after", ""), unit_std, mojibake_map, decimal_comma=False)
            if after_p["err"] is not None:
                actual_err = after_p["err"]

        if raw_err is not None and actual_err is not None:
            expected_err = unit_parser.convert(raw_err, from_u, to_u, is_uncertainty=True)
            if expected_err is not None and not _is_within_sigfig_tolerance(actual_err, expected_err):
                is_temp_affine = (from_u.is_affine or to_u.is_affine)
                failures.append({
                    "code": "TEMP_UNCERTAINTY_OFFSET_ERROR" if is_temp_affine else "UNCERTAINTY_SCALING_MISMATCH",
                    "row_id": rid,
                    "raw_unit": raw_unit,
                    "unit_std": unit_std,
                    "raw_err": str(raw_err),
                    "expected_err_std": str(expected_err.normalize()),
                    "actual_err_std": str(actual_err),
                })

        # C. Verify range bounds if range was converted
        if raw_parsed["low"] is not None and raw_parsed["high"] is not None:
            act_lo = parse_decimal_strict(first_nonempty(row, ("value_low", "range_low", "low_std"), ""))
            act_hi = parse_decimal_strict(first_nonempty(row, ("value_high", "range_high", "high_std"), ""))
            if act_lo is not None:
                exp_lo = unit_parser.convert(raw_parsed["low"], from_u, to_u, is_uncertainty=False)
                if exp_lo is not None and not _is_within_sigfig_tolerance(act_lo, exp_lo):
                    failures.append({
                        "code": "RANGE_LOW_CONVERSION_MISMATCH",
                        "row_id": rid,
                        "expected": str(exp_lo.normalize()),
                        "actual": str(act_lo),
                    })
            if act_hi is not None:
                exp_hi = unit_parser.convert(raw_parsed["high"], from_u, to_u, is_uncertainty=False)
                if exp_hi is not None and not _is_within_sigfig_tolerance(act_hi, exp_hi):
                    failures.append({
                        "code": "RANGE_HIGH_CONVERSION_MISMATCH",
                        "row_id": rid,
                        "expected": str(exp_hi.normalize()),
                        "actual": str(act_hi),
                    })

        # D. Verify censored bound if converted
        if raw_parsed["bound"] is not None:
            act_b = parse_decimal_strict(
                first_nonempty(row, ("censored_value", "bound_value", "value_high", "value_low"), "")
            )
            if act_b is not None:
                exp_b = unit_parser.convert(raw_parsed["bound"], from_u, to_u, is_uncertainty=False)
                if exp_b is not None and not _is_within_sigfig_tolerance(act_b, exp_b):
                    failures.append({
                        "code": "CENSORED_BOUND_CONVERSION_MISMATCH",
                        "row_id": rid,
                        "expected": str(exp_b.normalize()),
                        "actual": str(act_b),
                    })

    # Non-collapse check: distinct expected values must not silently collapse to identical value_std
    for bkey, items in collapse_buckets.items():
        if len(items) < 2:
            continue
        by_actual: Dict[str, List[Tuple[str, Decimal]]] = defaultdict(list)
        for rid, exp_d, act_s in items:
            by_actual[act_s].append((rid, exp_d))
        for act_s, grp in by_actual.items():
            if len(grp) < 2:
                continue
            vals = [x[1] for x in grp]
            vmin, vmax = min(vals), max(vals)
            denom = max(abs(vmin), abs(vmax), Decimal("1e-12"))
            if (vmax - vmin) / denom > Decimal("0.01"):
                failures.append({
                    "code": "CONVERSION_VALUE_COLLAPSE",
                    "bucket": list(bkey),
                    "collapsed_value_std": act_s,
                    "row_ids": [x[0] for x in grp],
                    "distinct_expected": [str(x[1].normalize()) for x in grp],
                })

    return {
        "gate": "G5",
        "name": "G5_roundtrip_and_geometric_dimension",
        "pass": len(failures) == 0,
        "details": f"Independently verified {checked_conversions} unit conversion(s) via 7D SI algebra; {len(failures)} failure(s).",
        "failures": failures,
    }


def run_gate_g6(
    cleaned_all: List[Dict[str, str]],
    bundle: Dict[str, Any],
    mojibake_map: Dict[str, str],
    strict: bool,
) -> Dict[str, Any]:
    failures: List[Dict[str, Any]] = []

    point_rows = [
        r for r in cleaned_all
        if r.get("value_kind", "").strip().lower() == "point"
        and is_truthy_str(r.get("include_in_stats", ""))
        and r.get("value_std", "").strip() != ""
    ]
    if not point_rows:
        return {
            "gate": "G6",
            "name": "G6_idempotency_check",
            "pass": True,
            "details": "0 stats_ready point rows to re-standardize; trivially idempotent.",
            "failures": [],
        }

    # Static canonicality check on standardized values & units
    for row in point_rows:
        rid = row.get("row_id", "").strip()
        vstd = row.get("value_std", "").strip()
        ustd = row.get("unit_std", "").strip()
        if parse_decimal_strict(vstd) is None:
            failures.append({
                "code": "NON_CANONICAL_STD_VALUE",
                "row_id": rid,
                "value_std": vstd,
            })
        if ustd and repair_mojibake_for_parse(ustd, mojibake_map) != ustd:
            failures.append({
                "code": "MOJIBAKE_REMAINS_IN_UNIT_STD",
                "row_id": rid,
                "unit_std": ustd,
            })

    # Dynamic Pass-2 re-invocation of clean_intake.py + clean_engine.py in an isolated temp dir
    intake_script = SCRIPTS_DIR / "clean_intake.py"
    engine_script = SCRIPTS_DIR / "clean_engine.py"
    pass2_ran = False

    if intake_script.exists() and engine_script.exists():
        with _sandbox_safe_tempdir(prefix="pds_g6_") as tmp_root:
            tmp_root_p = Path(tmp_root)
            pass2_csv = tmp_root_p / "pass2_input.csv"
            tmp_work = tmp_root_p / "work"
            tmp_out = tmp_root_p / "out"
            tmp_work.mkdir(parents=True, exist_ok=True)
            tmp_out.mkdir(parents=True, exist_ok=True)

            cols = [
                "row_id", "source_id", "source_locator", "record_layer",
                "entity", "metric", "raw_value", "raw_unit",
                "conditions", "denominator_basis", "stat_type", "replicate_id",
            ]
            with pass2_csv.open("w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=cols)
                w.writeheader()
                for r in point_rows:
                    w.writerow({
                        "row_id": r.get("row_id", ""),
                        "source_id": r.get("source_id", ""),
                        "source_locator": r.get("source_locator", ""),
                        "record_layer": r.get("record_layer", "primary_obs") or "primary_obs",
                        "entity": first_nonempty(r, ("entity_std", "entity"), ""),
                        "metric": first_nonempty(r, ("metric_std", "metric"), ""),
                        "raw_value": r.get("value_std", ""),
                        "raw_unit": r.get("unit_std", ""),
                        "conditions": first_nonempty(r, ("conditions_json", "conditions_std", "conditions"), ""),
                        "denominator_basis": r.get("denominator_basis", ""),
                        "stat_type": r.get("stat_type", ""),
                        "replicate_id": r.get("replicate_id", ""),
                    })

            p1 = subprocess.run(
                [sys.executable, str(intake_script), str(pass2_csv), "--out", str(tmp_work)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            if p1.returncode == 0:
                eng_cmd = [
                    sys.executable,
                    str(engine_script),
                    "--work",
                    str(tmp_work),
                    "--out",
                    str(tmp_out),
                ]
                cfg = bundle.get("config") if isinstance(bundle.get("config"), dict) else {}
                target_sys = str(
                    bundle.get("target_system") or cfg.get("target_system") or ""
                ).strip().lower()
                if target_sys == "si":
                    eng_cmd.extend(["--target-system", "si"])

                p2 = subprocess.run(
                    eng_cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=60,
                )
                if p2.returncode == 0 and (tmp_out / "cleaned_all.csv").exists():
                    pass2_ran = True
                    p2_rows = load_csv(tmp_out / "cleaned_all.csv")
                    p2_log = load_csv(tmp_out / "change_log.csv")

                    # Check zero conversions on pass 2
                    for ch in p2_log:
                        ckind = ch.get("change_kind", "").strip().lower()
                        sub = ch.get("sub_code", "").strip()
                        if ckind == "conversion" or sub.startswith("CONV-"):
                            failures.append({
                                "code": "NON_IDEMPOTENT_RULES",
                                "row_id": ch.get("row_id", ""),
                                "detail": "Pass 2 triggered a unit conversion on already standardized data.",
                                "before": ch.get("before", ""),
                                "after": ch.get("after", ""),
                            })

                    p2_by_id = {r.get("row_id", "").strip(): r for r in p2_rows}
                    for idx, orig in enumerate(point_rows):
                        rid = orig.get("row_id", "").strip()
                        r2 = p2_by_id.get(rid)
                        if r2 is None and idx < len(p2_rows):
                            r2 = p2_rows[idx]
                        if r2 is None:
                            failures.append({
                                "code": "NON_IDEMPOTENT_ROW_LOST",
                                "row_id": rid,
                            })
                            continue
                        v1 = orig.get("value_std", "").strip()
                        u1 = orig.get("unit_std", "").strip()
                        v2 = r2.get("value_std", "").strip()
                        u2 = r2.get("unit_std", "").strip()
                        if v1 != v2 or u1 != u2:
                            failures.append({
                                "code": "NON_IDEMPOTENT_RULES",
                                "row_id": rid,
                                "pass1": {"value_std": v1, "unit_std": u1},
                                "pass2": {"value_std": v2, "unit_std": u2},
                            })
                elif strict:
                    failures.append({
                        "code": "PASS2_ENGINE_FAILED",
                        "returncode": p2.returncode,
                        "stderr": p2.stderr[:300],
                    })
            elif strict:
                failures.append({
                    "code": "PASS2_INTAKE_FAILED",
                    "returncode": p1.returncode,
                    "stderr": p1.stderr[:300],
                })
    elif strict:
        failures.append({
            "code": "PASS2_SCRIPTS_UNAVAILABLE",
            "message": "clean_intake.py or clean_engine.py not found for pass-2 idempotency run.",
        })

    mode_desc = "pass-2 engine replay" if pass2_ran else "static canonicality check"
    return {
        "gate": "G6",
        "name": "G6_idempotency_check",
        "pass": len(failures) == 0,
        "details": f"Checked {len(point_rows)} stats_ready point row(s) via {mode_desc}; {len(failures)} failure(s).",
        "failures": failures,
    }


def run_gate_g7(work_dir: Path, bundle: Dict[str, Any]) -> Dict[str, Any]:
    failures: List[Dict[str, Any]] = []
    applied = bundle.get("applied_review_decisions")
    if not isinstance(applied, list) or len(applied) == 0:
        return {
            "gate": "G7",
            "name": "G7_verbatim_quote_gate",
            "pass": True,
            "details": "0 applied review decisions; verbatim quote gate trivially satisfied.",
            "failures": [],
        }

    corpus = load_reference_corpus(work_dir)
    verified = 0
    for idx, dec in enumerate(applied):
        if not isinstance(dec, dict):
            failures.append({"code": "INVALID_REVIEW_DECISION_ENTRY", "index": idx})
            continue
        basis = dec.get("basis") if isinstance(dec.get("basis"), dict) else {}
        quote = basis.get("quote") or dec.get("quote") or ""
        norm_q = normalize_quote_text(str(quote))
        if len(norm_q) < 2:
            failures.append({
                "code": "UNVERIFIED_REVIEW_QUOTE",
                "decision_id": dec.get("decision_id", idx),
                "row_id": dec.get("row_id", ""),
                "reason": "Missing or trivially short basis.quote.",
            })
            continue
        matched = any(norm_q in text for _, text in corpus)
        if not matched:
            failures.append({
                "code": "UNVERIFIED_REVIEW_QUOTE",
                "decision_id": dec.get("decision_id", idx),
                "row_id": dec.get("row_id", ""),
                "quote": str(quote)[:160],
                "reason": "basis.quote not found verbatim (NFKC + whitespace-normalized) in snapshots/* or papers/*/doc.md.",
            })
        else:
            verified += 1

    return {
        "gate": "G7",
        "name": "G7_verbatim_quote_gate",
        "pass": len(failures) == 0,
        "details": f"Verified {verified}/{len(applied)} applied review decision quote(s) against {len(corpus)} corpus source(s).",
        "failures": failures,
    }


def run_gate_g8(
    review_queue: List[Dict[str, str]],
    manifest: Dict[str, Any],
    bundle: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    failures: List[Dict[str, Any]] = []

    a_blocking = [
        r for r in review_queue
        if first_nonempty(r, ("tier", "severity_tier", "level"), "").lower() in ("a_blocking", "blocking", "a")
    ]
    unreadable_files: List[str] = []
    for f in (manifest.get("files") or []):
        if isinstance(f, dict):
            st = str(f.get("status", "")).strip().lower()
            if st in ("unreadable", "error", "failed", "corrupt", "missing") or f.get("readable") is False:
                unreadable_files.append(str(f.get("original_path") or f.get("filename") or f.get("source_id") or "unknown"))

    rejected = bundle.get("rejected_review_decisions")
    rejected_count = len(rejected) if isinstance(rejected, list) else 0

    claimed_status = str(bundle.get("status", "")).strip().lower() if isinstance(bundle, dict) else ""
    has_blocking = (len(a_blocking) > 0) or (len(unreadable_files) > 0) or (rejected_count > 0)

    if not claimed_status:
        failures.append({
            "code": "MISSING_BUNDLE_STATUS",
            "message": "cleaning_bundle.json is missing a top-level status field.",
        })
    elif has_blocking and claimed_status in ("complete", "completed", "success", "ok", "passed"):
        failures.append({
            "code": "DISHONEST_COMPLETE_STATUS",
            "claimed_status": claimed_status,
            "a_blocking_count": len(a_blocking),
            "unreadable_files": unreadable_files,
            "rejected_review_decisions": rejected_count,
            "message": "Bundle claimed complete/success despite active A_blocking items, unreadable inputs, or rejected review decisions.",
        })

    meta = {
        "a_blocking_count": len(a_blocking),
        "unreadable_files": unreadable_files,
        "rejected_review_decisions": rejected_count,
        "has_blocking": has_blocking,
        "claimed_status": claimed_status,
    }
    gate = {
        "gate": "G8",
        "name": "G8_honest_status_linkage",
        "pass": len(failures) == 0,
        "details": (
            f"claimed_status={claimed_status!r}, A_blocking={len(a_blocking)}, "
            f"unreadable_files={len(unreadable_files)}, rejected_reviews={rejected_count}."
        ),
        "failures": failures,
    }
    return gate, meta


# ---------------------------------------------------------------------------
# 5 Read-Only Scientific Arithmetic Probes
# ---------------------------------------------------------------------------

def _normalize_chem_formula(s: str) -> str:
    return s.translate(SUBSCRIPT_MAP).strip()


def probe_composition_sum(cleaned_all: List[Dict[str, str]]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    pct_units = {"%", "wt%", "at%", "vol%"}

    # Layout A: metric is oxide/element -> group by (source_id, entity, conditions, unit)
    groups_a: Dict[Tuple[str, str, str, str], Dict[str, Tuple[Decimal, str]]] = defaultdict(dict)
    # Layout B: entity is oxide/element & metric is composition -> group by (source_id, metric, conditions, unit)
    groups_b: Dict[Tuple[str, str, str, str], Dict[str, Tuple[Decimal, str]]] = defaultdict(dict)

    for row in cleaned_all:
        if row.get("dup_status", "").strip().lower() == "duplicate_record":
            continue
        if row.get("record_layer", "").strip().lower() == "secondary_cite":
            continue
        unit = first_nonempty(row, ("unit_std", "raw_unit"), "")
        if unit not in pct_units:
            continue
        val = parse_decimal_strict(row.get("value_std", ""))
        if val is None or val < 0:
            continue

        sid = row.get("source_id", "").strip()
        ent = first_nonempty(row, ("entity_std", "entity"), "")
        met = first_nonempty(row, ("metric_std", "metric"), "")
        cond = first_nonempty(row, ("conditions_std", "conditions"), "")
        rid = row.get("row_id", "").strip()

        met_chem = _normalize_chem_formula(met)
        ent_chem = _normalize_chem_formula(ent)

        if OXIDE_OR_ELEMENT_RE.match(met_chem):
            groups_a[(sid, ent, cond, unit)][met_chem] = (val, rid)
        elif OXIDE_OR_ELEMENT_RE.match(ent_chem) and (
            COMPOSITION_KEYWORD_RE.search(met) or unit in ("wt%", "at%", "vol%")
        ):
            groups_b[(sid, met, cond, unit)][ent_chem] = (val, rid)

    checked_groups = 0
    for layout, grp_map in (("metric_as_component", groups_a), ("entity_as_component", groups_b)):
        for gkey, comps in grp_map.items():
            if len(comps) < 3:
                continue
            checked_groups += 1
            total = sum((v for v, _ in comps.values()), Decimal(0))
            if total < Decimal(95) or total > Decimal(102):
                direction = "below_95" if total < Decimal(95) else "above_102"
                advice = (
                    "合计低于 95%，建议核查是否未列出烧失量（LOI）、轻元素或其他微量组分"
                    if direction == "below_95"
                    else "合计超过 102%，建议核查是否存在重复计入、小数点错位或基准混用"
                )
                findings.append({
                    "severity": "medium",
                    "layout": layout,
                    "source_id": gkey[0],
                    "group": gkey[1],
                    "conditions": gkey[2],
                    "unit": gkey[3],
                    "component_count": len(comps),
                    "components": {k: str(v) for k, (v, _) in comps.items()},
                    "row_ids": [rid for _, rid in comps.values()],
                    "sum": float(round(total, 4)),
                    "direction": direction,
                    "message": f"{gkey[0]} / {gkey[1]}（{gkey[3]}）共 {len(comps)} 项组分合计 {total:.2f}%，{advice}。",
                })

    status = "alert" if findings else ("ok" if checked_groups > 0 else "not_applicable")
    return {
        "probe": "composition_sum_probe",
        "status": status,
        "checked_groups": checked_groups,
        "alert_count": len(findings),
        "findings": findings,
    }


def probe_replicate_intercept_anova(
    cleaned_all: List[Dict[str, str]],
    duplicates: List[Dict[str, str]],
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []

    # 1. Gather replicate_experiment groups from cleaned_all (+ duplicates.csv group_id hints)
    dup_gid_map: Dict[str, str] = {}
    for drow in duplicates:
        if drow.get("dup_status", "").strip().lower() == "replicate_experiment":
            rid = drow.get("row_id", "").strip()
            gid = first_nonempty(drow, ("dup_group_id", "group_id"), "")
            if rid and gid:
                dup_gid_map[rid] = gid

    rep_groups: Dict[Tuple[str, ...], List[Tuple[str, float, str]]] = defaultdict(list)
    for row in cleaned_all:
        if row.get("dup_status", "").strip().lower() != "replicate_experiment":
            continue
        val = parse_decimal_strict(row.get("value_std", ""))
        if val is None:
            continue
        rid = row.get("row_id", "").strip()
        sid = row.get("source_id", "").strip()
        ent = first_nonempty(row, ("entity_std", "entity"), "")
        met = first_nonempty(row, ("metric_std", "metric"), "")
        cond = first_nonempty(row, ("conditions_std", "conditions"), "")
        unit = first_nonempty(row, ("unit_std", "raw_unit"), "")
        gid = dup_gid_map.get(rid) or row.get("dup_group_id", "").strip()
        gkey = (sid, gid, met, unit) if gid else (sid, ent, met, cond, unit)
        rep_groups[gkey].append((rid, float(val), row.get("source_locator", "")))

    rep_stats: List[Dict[str, Any]] = []
    for gkey, items in rep_groups.items():
        if len(items) < 2:
            continue
        vals = [v for _, v, _ in items]
        mean_v = statistics.mean(vals)
        sd_v = statistics.stdev(vals)
        ss_pure = sum((v - mean_v) ** 2 for v in vals)
        rep_stats.append({
            "source_id": gkey[0],
            "metric_std": gkey[-2],
            "unit_std": gkey[-1],
            "n_rep": len(vals),
            "pure_error_df": len(vals) - 1,
            "mean": round(mean_v, 6),
            "sd": round(sd_v, 6),
            "pure_error_ss": round(ss_pure, 6),
            "row_ids": [x[0] for x in items],
        })

    # 2. Gather derived_stat rows for intercept / pure_error_df / ANOVA SS / R2
    derived_by_source: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    for row in cleaned_all:
        rl = row.get("record_layer", "").strip().lower()
        st = row.get("stat_type", "").strip().lower()
        met = first_nonempty(row, ("metric_std", "metric"), "").lower()
        if rl == "derived_stat" or any(
            kw in met or kw in st
            for kw in ("intercept", "常数项", "ss_model", "ss_residual", "ss_total", "anova", "pure_error", "纯误差", "平方和")
        ):
            derived_by_source[row.get("source_id", "").strip()].append(row)

    # Compare replicate mean vs reported intercept & pure-error df
    for rs in rep_stats:
        sid = rs["source_id"]
        for drow in derived_by_source.get(sid, []):
            met = first_nonempty(drow, ("metric_std", "metric"), "").lower()
            st = drow.get("stat_type", "").strip().lower()
            val = parse_decimal_strict(drow.get("value_std", ""))
            if val is None:
                continue
            fval = float(val)
            if any(kw in met or kw in st for kw in ("intercept", "常数项", "b0", "β0")):
                diff = abs(fval - rs["mean"])
                rel = diff / abs(rs["mean"]) if rs["mean"] != 0 else diff
                tol = max(2.5 * rs["sd"], abs(rs["mean"]) * 0.05, 1e-6)
                status_lbl = "consistent" if diff <= tol else "divergent"
                findings.append({
                    "kind": "replicate_vs_intercept",
                    "severity": "info" if status_lbl == "consistent" else "medium",
                    "source_id": sid,
                    "metric_std": rs["metric_std"],
                    "replicate_n": rs["n_rep"],
                    "replicate_mean": rs["mean"],
                    "replicate_sd": rs["sd"],
                    "reported_intercept": fval,
                    "status": status_lbl,
                    "message": (
                        f"{sid} 平行重复试验均值（{rs['mean']:.4g} ± {rs['sd']:.3g}，n={rs['n_rep']}）"
                        f"与回归截距项（{fval:.4g}）"
                        + ("基本自洽。" if status_lbl == "consistent" else f"偏差较大（相对差 {rel*100:.1f}%），建议复核原表中心点或拟合方程。")
                    ),
                })
            elif any(kw in met or kw in st for kw in ("pure_error_df", "pure error df", "纯误差自由度")):
                exp_df = rs["pure_error_df"]
                if int(round(fval)) != exp_df:
                    findings.append({
                        "kind": "pure_error_df_mismatch",
                        "severity": "medium",
                        "source_id": sid,
                        "expected_df": exp_df,
                        "reported_df": fval,
                        "message": f"{sid} 平行重复数 n={rs['n_rep']} 对应纯误差自由度应为 {exp_df}，但报告为 {fval:g}。",
                    })

    # 3. ANOVA SS_model + SS_residual == SS_total closure check (within 1%)
    for sid, drows in derived_by_source.items():
        buckets: Dict[str, Dict[str, Tuple[float, str]]] = defaultdict(dict)
        for drow in drows:
            val = parse_decimal_strict(drow.get("value_std", ""))
            if val is None:
                continue
            met = first_nonempty(drow, ("metric_std", "metric"), "").lower()
            ent = first_nonempty(drow, ("entity_std", "entity"), "default")
            rid = drow.get("row_id", "")
            if any(k in met for k in ("ss_model", "ss_regression", "model_ss", "模型平方和", "回归平方和")):
                buckets[ent]["ss_model"] = (float(val), rid)
            elif any(k in met for k in ("ss_residual", "ss_error", "residual_ss", "残差平方和", "误差平方和")):
                buckets[ent]["ss_residual"] = (float(val), rid)
            elif any(k in met for k in ("ss_total", "total_ss", "总平方和")):
                buckets[ent]["ss_total"] = (float(val), rid)
            elif met in ("r2", "r^2", "r²", "决定系数"):
                buckets[ent]["r2"] = (float(val), rid)

        for ent, kv in buckets.items():
            if "ss_model" in kv and "ss_residual" in kv and "ss_total" in kv:
                ss_m = kv["ss_model"][0]
                ss_r = kv["ss_residual"][0]
                ss_t = kv["ss_total"][0]
                if ss_t != 0:
                    rel_err = abs((ss_m + ss_r) - ss_t) / abs(ss_t)
                    ok_close = rel_err <= 0.01
                    findings.append({
                        "kind": "anova_ss_closure",
                        "severity": "info" if ok_close else "medium",
                        "source_id": sid,
                        "entity": ent,
                        "ss_model": ss_m,
                        "ss_residual": ss_r,
                        "ss_total": ss_t,
                        "rel_diff": round(rel_err, 6),
                        "consistent": ok_close,
                        "message": (
                            f"{sid}/{ent} 方差分析平方和闭合核验："
                            f"SS_model({ss_m:g}) + SS_residual({ss_r:g}) = {ss_m + ss_r:g} vs SS_total({ss_t:g})，"
                            + ("在 1% 舍入容差内闭合。" if ok_close else f"偏差 {rel_err*100:.2f}% 超过 1%，建议核对原表。")
                        ),
                    })
                if "r2" in kv and ss_t > 0:
                    calc_r2 = ss_m / ss_t
                    rep_r2 = kv["r2"][0]
                    if abs(calc_r2 - rep_r2) > 0.01:
                        findings.append({
                            "kind": "anova_r2_mismatch",
                            "severity": "medium",
                            "source_id": sid,
                            "entity": ent,
                            "calc_r2": round(calc_r2, 4),
                            "reported_r2": rep_r2,
                            "message": f"{sid}/{ent} 由平方和推算 R²={calc_r2:.4f}，与报告值 {rep_r2:.4f} 存在差异。",
                        })

    alerts = [f for f in findings if f.get("severity") in ("medium", "high")]
    status = "alert" if alerts else ("ok" if (findings or rep_stats) else "not_applicable")
    return {
        "probe": "replicate_intercept_anova_probe",
        "status": status,
        "replicate_groups": rep_stats,
        "alert_count": len(alerts),
        "findings": findings,
    }


def probe_cv_consistency(
    cleaned_all: List[Dict[str, str]],
    cross_table_conflicts: Set[Tuple[str, str]],
    review_queue: List[Dict[str, str]],
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    unit_flagged_rows = {
        r.get("row_id", "").strip()
        for r in review_queue
        if any(k in (r.get("issue_code", "") + r.get("reason", "")).lower() for k in ("unit", "单位", "dimension"))
    }

    # Group by (source_id, metric_key) collecting mean, sd, cv
    by_sm: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
        lambda: {"means": [], "sds": [], "cvs": [], "row_ids": []}
    )
    for row in cleaned_all:
        if row.get("dup_status", "").strip().lower() == "duplicate_record":
            continue
        sid = row.get("source_id", "").strip()
        met = first_nonempty(row, ("metric_std", "metric"), "").strip()
        st = row.get("stat_type", "").strip().lower()
        val = parse_decimal_strict(row.get("value_std", ""))
        err_val = parse_decimal_strict(
            first_nonempty(row, ("uncertainty_std", "error_std", "err_std", "value_sd", "sd_std"), "")
        )
        unit = first_nonempty(row, ("unit_std", "raw_unit"), "")
        rid = row.get("row_id", "").strip()

        if val is None:
            continue
        fval = float(val)

        # Normalize metric key so "<metric>_cv" or "cv" with entity=<metric> pairs with <metric>
        met_low = met.lower()
        if st in ("cv", "rsd", "c.v.") or met_low in ("cv", "rsd", "c.v.", "变异系数"):
            target_met = first_nonempty(row, ("entity_std", "entity"), met) if met_low in ("cv", "rsd", "c.v.", "变异系数") else met
            if unit in ("%", ""):
                by_sm[(sid, target_met)]["cvs"].append((fval, rid, row.get("source_locator", "")))
                by_sm[(sid, target_met)]["row_ids"].append(rid)
        elif met_low.endswith("_cv") or met_low.endswith(" cv"):
            base_met = re.sub(r"[_ ]cv$", "", met, flags=re.IGNORECASE).strip()
            if unit in ("%", ""):
                by_sm[(sid, base_met)]["cvs"].append((fval, rid, row.get("source_locator", "")))
                by_sm[(sid, base_met)]["row_ids"].append(rid)
        elif st in ("sd", "std", "stdev", "standard_deviation", "标准差"):
            by_sm[(sid, met)]["sds"].append((fval, rid))
            by_sm[(sid, met)]["row_ids"].append(rid)
        else:
            if st in ("mean", "avg", "average", "均值", "") or err_val is not None:
                by_sm[(sid, met)]["means"].append((fval, rid, row.get("source_locator", "")))
                by_sm[(sid, met)]["row_ids"].append(rid)
            if err_val is not None:
                by_sm[(sid, met)]["sds"].append((float(err_val), rid))

    checked = 0
    for (sid, met), grp in by_sm.items():
        if not (grp["means"] and grp["sds"] and grp["cvs"]):
            continue
        mean_v, m_rid, m_loc = grp["means"][0]
        sd_v, _ = grp["sds"][0]
        cv_v, cv_rid, _ = grp["cvs"][0]
        if mean_v == 0:
            continue
        checked += 1
        calc_cv = abs(sd_v / mean_v) * 100.0
        diff_pp = abs(calc_cv - cv_v)
        unit_anomalous = ((sid, met) in cross_table_conflicts) or bool(set(grp["row_ids"]) & unit_flagged_rows)

        if diff_pp <= 0.5:
            msg = (
                f"{sid} / {met} 均值（{mean_v:g}）、标准差（{sd_v:g}）推算 CV={calc_cv:.2f}%，"
                f"与报告 CV={cv_v:.2f}% 吻合（差 {diff_pp:.2f} 个百分点）"
            )
            if unit_anomalous:
                msg += "；均值与变异系数自洽，提示数值本身可信，疑似表头单位笔误。"
            else:
                msg += "，算术自洽。"
            findings.append({
                "severity": "info" if not unit_anomalous else "medium",
                "corroborates_unit_typo": unit_anomalous,
                "source_id": sid,
                "metric_std": met,
                "mean": mean_v,
                "sd": sd_v,
                "reported_cv": cv_v,
                "calculated_cv": round(calc_cv, 4),
                "diff_pp": round(diff_pp, 4),
                "row_ids": [m_rid, cv_rid],
                "message": msg,
            })
        else:
            findings.append({
                "severity": "medium",
                "corroborates_unit_typo": False,
                "source_id": sid,
                "metric_std": met,
                "mean": mean_v,
                "sd": sd_v,
                "reported_cv": cv_v,
                "calculated_cv": round(calc_cv, 4),
                "diff_pp": round(diff_pp, 4),
                "row_ids": [m_rid, cv_rid],
                "message": (
                    f"{sid} / {met} 推算变异系数（{calc_cv:.2f}%）与报告值（{cv_v:.2f}%）相差 {diff_pp:.2f} 个百分点，"
                    "建议核对原表均值、标准差或小数点位置。"
                ),
            })

    alerts = [f for f in findings if f.get("severity") in ("medium", "high")]
    status = "alert" if alerts else ("ok" if checked > 0 else "not_applicable")
    return {
        "probe": "cv_consistency_probe",
        "status": status,
        "checked_groups": checked,
        "alert_count": len(alerts),
        "findings": findings,
    }


def probe_cross_table_unit_conflict(
    cleaned_all: List[Dict[str, str]],
    unit_parser: IndependentUnitParser,
) -> Tuple[Dict[str, Any], Set[Tuple[str, str]]]:
    findings: List[Dict[str, Any]] = []
    conflict_pairs: Set[Tuple[str, str]] = set()

    # Group by (source_id, metric_std) -> dim -> list of examples
    groups: Dict[Tuple[str, str], Dict[Tuple[int, ...], List[Dict[str, str]]]] = defaultdict(lambda: defaultdict(list))
    dimless_tags: Dict[Tuple[str, str], Dict[str, List[Dict[str, str]]]] = defaultdict(lambda: defaultdict(list))

    for row in cleaned_all:
        sid = row.get("source_id", "").strip()
        met = first_nonempty(row, ("metric_std", "metric"), "").strip()
        ru = row.get("raw_unit", "").strip()
        if not sid or not met or not ru:
            continue
        pu = unit_parser.parse(ru, allow_mojibake_repair=True)
        if pu is None:
            continue
        rec_info = {
            "row_id": row.get("row_id", ""),
            "raw_unit": ru,
            "raw_value": row.get("raw_value", ""),
            "source_locator": row.get("source_locator", ""),
            "dim": list(pu.dim),
        }
        groups[(sid, met)][pu.dim].append(rec_info)
        if pu.dim == ZERO_DIM and pu.tag in ("mass_fraction", "atomic_fraction", "volume_fraction"):
            dimless_tags[(sid, met)][pu.tag].append(rec_info)

    for (sid, met), dim_map in groups.items():
        if len(dim_map) >= 2:
            conflict_pairs.add((sid, met))
            sides: List[Dict[str, Any]] = []
            summary_parts: List[str] = []
            for dim, items in dim_map.items():
                units_seen = sorted({x["raw_unit"] for x in items})
                locs_seen = sorted({x["source_locator"] for x in items if x["source_locator"]})
                sides.append({
                    "dim": list(dim),
                    "raw_units": units_seen,
                    "locators": locs_seen,
                    "row_ids": [x["row_id"] for x in items],
                })
                loc_txt = "、".join(locs_seen) if locs_seen else "未标页表位置"
                summary_parts.append(f"{'/'.join(units_seen)}（{loc_txt}）")
            findings.append({
                "severity": "high",
                "conflict_type": "incompatible_7d_dimension",
                "source_id": sid,
                "metric_std": met,
                "sides": sides,
                "message": (
                    f"同文献 {sid} 的同一指标「{met}」在不同位置使用了物理量纲互不相容的原始单位："
                    + " vs ".join(summary_parts)
                    + "，高度疑似表头单位笔误或指标混列，须人工核对原表确认。"
                ),
            })

    for (sid, met), tag_map in dimless_tags.items():
        if len(tag_map) >= 2 and (sid, met) not in conflict_pairs:
            conflict_pairs.add((sid, met))
            sides = []
            for tag, items in tag_map.items():
                sides.append({
                    "tag": tag,
                    "raw_units": sorted({x["raw_unit"] for x in items}),
                    "locators": sorted({x["source_locator"] for x in items if x["source_locator"]}),
                    "row_ids": [x["row_id"] for x in items],
                })
            findings.append({
                "severity": "medium",
                "conflict_type": "incompatible_percent_basis",
                "source_id": sid,
                "metric_std": met,
                "sides": sides,
                "message": f"同文献 {sid} 的指标「{met}」同时出现互不可换算的百分比口径（{' vs '.join(sorted(tag_map.keys()))}），不可直接合并。",
            })

    status = "alert" if findings else ("ok" if groups else "not_applicable")
    return {
        "probe": "cross_table_unit_conflict_probe",
        "status": status,
        "checked_groups": len(groups),
        "alert_count": len(findings),
        "findings": findings,
    }, conflict_pairs


def probe_prefix_slip_500x(cleaned_all: List[Dict[str, str]]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    buckets: Dict[Tuple[str, str], List[Tuple[str, float, str, str]]] = defaultdict(list)

    for row in cleaned_all:
        if row.get("dup_status", "").strip().lower() == "duplicate_record":
            continue
        if row.get("record_layer", "").strip().lower() == "secondary_cite":
            continue
        val = parse_decimal_strict(row.get("value_std", ""))
        if val is None or val <= 0:
            continue
        met = first_nonempty(row, ("metric_std", "metric"), "").strip()
        unit = first_nonempty(row, ("unit_std", "raw_unit"), "").strip()
        if not met:
            continue
        # Skip dimensionless statistical metrics (e.g. p-values, F/t/z stats, R2) where >500x span is normal
        met_low = re.sub(r"[\s_\-]+", "", met.lower())
        if not unit and (
            met_low in {"p", "pvalue", "p值", "显著性", "f", "fvalue", "f值", "t", "tvalue", "t值",
                        "z", "zvalue", "z值", "r2", "adjr2", "r²", "chi2", "aic", "bic", "loglikelihood"}
            or met_low.startswith("pvalue")
            or met_low.endswith("pvalue")
            or met_low.endswith("p值")
        ):
            continue
        buckets[(met, unit)].append((
            row.get("row_id", ""),
            float(val),
            row.get("source_id", ""),
            row.get("source_locator", ""),
        ))

    checked_groups = 0
    for (met, unit), items in buckets.items():
        if len(items) < 4:
            continue
        checked_groups += 1
        med = statistics.median([x[1] for x in items])
        if med <= 0:
            continue
        for rid, fval, sid, loc in items:
            ratio = fval / med
            if ratio >= 500.0 or ratio <= (1.0 / 500.0):
                factor_str = f"{ratio:.1f}×" if ratio >= 1.0 else f"1/{(1.0 / ratio):.1f}×"
                findings.append({
                    "severity": "medium",
                    "row_id": rid,
                    "source_id": sid,
                    "source_locator": loc,
                    "metric_std": met,
                    "unit_std": unit,
                    "value_std": fval,
                    "median": med,
                    "ratio_to_median": ratio,
                    "message": (
                        f"行 {rid}（{sid} {loc}）的「{met}」值 {fval:g} {unit} 偏离同口径中位数（{med:g} {unit}）达 {factor_str}，"
                        "疑似词头滑移（如 m/μ/k 误录）或小数点缺失，已保留原值待核。"
                    ),
                })

    status = "alert" if findings else ("ok" if checked_groups > 0 else "not_applicable")
    return {
        "probe": "prefix_slip_500x_probe",
        "status": status,
        "checked_groups": checked_groups,
        "alert_count": len(findings),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# B1-B6 Literal-Pass Baseline Comparison
# ---------------------------------------------------------------------------

def compute_baseline_diff(
    cleaned_all: List[Dict[str, str]],
    change_log: List[Dict[str, str]],
    review_queue: List[Dict[str, str]],
    mojibake_map: Dict[str, str],
) -> Dict[str, Any]:
    naive_float_ok = 0
    naive_float_fail = 0
    b1_rescued = 0

    for row in cleaned_all:
        rv = row.get("raw_value", "")
        vkind = row.get("value_kind", "").strip().lower()
        try:
            f = float(rv.strip())
            if math.isfinite(f):
                naive_float_ok += 1
                naive_ok = True
            else:
                naive_float_fail += 1
                naive_ok = False
        except Exception:
            naive_float_fail += 1
            naive_ok = False

        if not naive_ok and vkind in ("point", "point_with_error", "range", "censored"):
            has_parsed = any(
                row.get(k, "").strip() != ""
                for k in ("value_std", "value_low", "value_high", "censored_value", "bound_value")
            )
            if has_parsed:
                b1_rescued += 1

    # B2: mixed units standardized across rows
    conv_row_ids: Set[str] = set()
    review_unit_ids: Set[str] = set()
    b6_enc_ids: Set[str] = set()

    for ch in change_log:
        rid = ch.get("row_id", "").strip()
        if not rid:
            continue
        ckind = ch.get("change_kind", "").strip().lower()
        rule_id = ch.get("rule_id", "").strip()
        sub_code = ch.get("sub_code", "").strip()
        if rule_id == "R-REVIEW-UNIT" or sub_code == "R-REVIEW-UNIT":
            review_unit_ids.add(rid)
        if ckind == "conversion" or rule_id.startswith("CONV-") or sub_code.startswith("CONV-"):
            conv_row_ids.add(rid)
        if sub_code == "FMT-ENC" or rule_id in ("FMT-ENC", "R02") or ckind == "encoding":
            b6_enc_ids.add(rid)

    # Include rows with unit_std != raw_unit (excluding pure R-REVIEW-UNIT and pure mojibake)
    unit_std_ids = set(conv_row_ids)
    for row in cleaned_all:
        rid = row.get("row_id", "").strip()
        ru = row.get("raw_unit", "").strip()
        su = row.get("unit_std", "").strip()
        if rid and ru and su and rid not in review_unit_ids:
            if repair_mojibake_for_parse(ru, mojibake_map) != su and row.get("value_std", "").strip() != "":
                unit_std_ids.add(rid)

    # B3: true duplicates isolated
    b3_dups_isolated = sum(
        1 for r in cleaned_all
        if r.get("dup_status", "").strip().lower() == "duplicate_record"
        and not is_truthy_str(r.get("include_in_stats", ""))
    )

    # B4: conflicts and replicates protected from silent averaging or deletion
    b4_protected = sum(
        1 for r in cleaned_all
        if r.get("dup_status", "").strip().lower() in ("scientific_conflict", "replicate_experiment")
    )

    # Simulate naive exact-string dedup on (entity, metric, raw_value, raw_unit) ignoring conditions/replicates
    naive_key_counts: Counter = Counter()
    for row in cleaned_all:
        k = (
            first_nonempty(row, ("entity", "entity_std"), "").strip().lower(),
            first_nonempty(row, ("metric", "metric_std"), "").strip().lower(),
            row.get("raw_value", "").strip(),
            row.get("raw_unit", "").strip(),
        )
        naive_key_counts[k] += 1
    naive_false_merges = 0
    for row in cleaned_all:
        if row.get("dup_status", "").strip().lower() in ("replicate_experiment", "distinct_context"):
            k = (
                first_nonempty(row, ("entity", "entity_std"), "").strip().lower(),
                first_nonempty(row, ("metric", "metric_std"), "").strip().lower(),
                row.get("raw_value", "").strip(),
                row.get("raw_unit", "").strip(),
            )
            if naive_key_counts[k] > 1:
                naive_false_merges += 1

    # B5: missing and unconvertible rows guarded
    b5_ids: Set[str] = set()
    for row in cleaned_all:
        rid = row.get("row_id", "").strip()
        if not rid:
            continue
        if row.get("value_kind", "").strip().lower() == "missing":
            b5_ids.add(rid)
        reason_blob = (
            row.get("exclude_reason", "") + " " + row.get("unit_status", "") + " " + row.get("flags", "")
        ).lower()
        if any(
            kw in reason_blob
            for kw in ("unknown_unit", "unconvertible_missing_constant", "dimension_mismatch", "ambiguous_percent_basis")
        ):
            b5_ids.add(rid)
    for rq in review_queue:
        rid = rq.get("row_id", "").strip()
        ic = (rq.get("issue_code", "") + " " + rq.get("code", "") + " " + rq.get("reason", "")).lower()
        if rid and any(
            kw in ic
            for kw in ("unknown_unit", "unconvertible_missing_constant", "dimension_mismatch", "ambiguous_percent_basis")
        ):
            b5_ids.add(rid)

    return {
        "B1_format_and_compound_rescued": b1_rescued,
        "B2_mixed_unit_standardized": len(unit_std_ids),
        "B3_true_duplicates_isolated": b3_dups_isolated,
        "B4_conflicts_and_replicates_protected": b4_protected,
        "B5_missing_and_unconvertible_guarded": len(b5_ids),
        "B6_encoding_artifacts_repaired": len(b6_enc_ids),
        "naive_float_ok": naive_float_ok,
        "naive_float_failures": naive_float_fail,
        "naive_exact_string_dup_false_merges_prevented": naive_false_merges,
    }


# ---------------------------------------------------------------------------
# Recomputed Counts & Concise User-Facing audit_summary.md (~2-4 KB)
# ---------------------------------------------------------------------------

def recompute_counts(
    cleaned_all: List[Dict[str, str]],
    stats_ready: List[Dict[str, str]],
    biblio_cleaned: List[Dict[str, str]],
    change_log: List[Dict[str, str]],
    review_queue: List[Dict[str, str]],
    manifest: Dict[str, Any],
) -> Dict[str, int]:
    a_blk = 0
    b_adv = 0
    for r in review_queue:
        tier = first_nonempty(r, ("tier", "severity_tier", "level"), "").lower()
        if tier in ("a_blocking", "blocking", "a"):
            a_blk += 1
        else:
            b_adv += 1

    unreadable = 0
    inj_files = 0
    for f in (manifest.get("files") or []):
        if isinstance(f, dict):
            st = str(f.get("status", "")).strip().lower()
            if st in ("unreadable", "error", "failed", "corrupt", "missing") or f.get("readable") is False:
                unreadable += 1
            alerts = f.get("injection_alerts")
            if isinstance(alerts, list) and len(alerts) > 0:
                inj_files += 1

    vkind_c = Counter(r.get("value_kind", "").strip().lower() for r in cleaned_all)
    dup_c = Counter(r.get("dup_status", "").strip().lower() for r in cleaned_all)
    sec_c = sum(1 for r in cleaned_all if r.get("record_layer", "").strip().lower() == "secondary_cite")

    return {
        "total_measurement_rows": len(cleaned_all),
        "stats_ready_rows": len(stats_ready),
        "excluded_from_stats_rows": len(cleaned_all) - len(stats_ready),
        "biblio_rows": len(biblio_cleaned),
        "change_log_rows": len(change_log),
        "review_queue_total": len(review_queue),
        "review_a_blocking": a_blk,
        "review_b_advisory": b_adv,
        "duplicate_record_rows": dup_c.get("duplicate_record", 0),
        "replicate_experiment_rows": dup_c.get("replicate_experiment", 0),
        "scientific_conflict_rows": dup_c.get("scientific_conflict", 0),
        "distinct_context_rows": dup_c.get("distinct_context", 0),
        "secondary_cite_rows": sec_c,
        "missing_rows": vkind_c.get("missing", 0),
        "range_rows": vkind_c.get("range", 0),
        "censored_rows": vkind_c.get("censored", 0),
        "unparseable_rows": vkind_c.get("unparseable", 0),
        "unreadable_files": unreadable,
        "injection_alert_files": inj_files,
    }


def collect_injection_alerts(manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts_out: List[Dict[str, Any]] = []
    for f in (manifest.get("files") or []):
        if not isinstance(f, dict):
            continue
        alerts = f.get("injection_alerts")
        if isinstance(alerts, list) and alerts:
            fname = str(f.get("filename") or Path(str(f.get("original_path", "unknown"))).name)
            pages = sorted({
                str(a.get("page")) for a in alerts
                if isinstance(a, dict) and a.get("page") is not None
            })
            reasons = sorted({
                str(a.get("reason") or a.get("kind") or a.get("type") or "异常隐藏文本")
                for a in alerts if isinstance(a, dict)
            })
            snippets = [
                str(a.get("snippet") or a.get("text") or "")[:80]
                for a in alerts if isinstance(a, dict) and (a.get("snippet") or a.get("text"))
            ][:2]
            alerts_out.append({
                "file": fname,
                "count": len(alerts),
                "pages": pages,
                "reasons": reasons,
                "snippets": snippets,
            })
    return alerts_out


def select_representative_preview(cleaned_all: List[Dict[str, str]], limit: int = 10) -> List[Dict[str, str]]:
    """Pick up to 10 diverse rows (clean, converted, replicate, conflict, missing, censored)."""
    if len(cleaned_all) <= limit:
        return cleaned_all
    chosen: List[Dict[str, str]] = []
    chosen_ids: Set[str] = set()

    def add_matching(pred, cap: int) -> None:
        added = 0
        for r in cleaned_all:
            rid = r.get("row_id", "")
            if rid in chosen_ids:
                continue
            if pred(r):
                chosen.append(r)
                chosen_ids.add(rid)
                added += 1
                if added >= cap or len(chosen) >= limit:
                    break

    add_matching(lambda r: is_truthy_str(r.get("include_in_stats", "")) and r.get("raw_unit", "") != r.get("unit_std", ""), 3)
    add_matching(lambda r: is_truthy_str(r.get("include_in_stats", "")) and r.get("dup_status", "") == "replicate_experiment", 2)
    add_matching(lambda r: r.get("dup_status", "") == "scientific_conflict", 1)
    add_matching(lambda r: r.get("value_kind", "") in ("range", "censored"), 1)
    add_matching(lambda r: r.get("value_kind", "") == "missing", 1)
    add_matching(lambda r: is_truthy_str(r.get("include_in_stats", "")), limit - len(chosen))
    add_matching(lambda r: True, limit - len(chosen))
    return chosen[:limit]


def render_audit_summary_md(
    out_dir: Path,
    report: Dict[str, Any],
    cleaned_all: List[Dict[str, str]],
    review_queue: List[Dict[str, str]],
    field_aliases: Dict[str, Any],
    units_cfg: Dict[str, Any],
) -> str:
    """Render concise (~2-4 KB) plain-Chinese summary with zero internal script names."""
    rc = report["recomputed_counts"]
    bd = report["baseline_diff"]
    honest = report["honest_status"]
    all_pass = report["all_gates_pass"]

    lines: List[str] = []

    # 1. Honest status badge & safety alerts
    if not all_pass:
        failed_names = "、".join(report.get("failed_gates", []))
        lines.append(f"## 交付状态：❌ 复核未通过（存在硬性核验异常，禁止直接交付）")
        lines.append("")
        lines.append(f"- 独立复核拦截项数：{len(report.get('failed_gates', []))} 项（请先修复异常后重跑，切勿直接交付结果表）。")
        for g in report["gates"]:
            if not g["pass"]:
                lines.append(f"  - 异常明细：{sanitize_user_text(g['details'])}")
                for fl in g["failures"][:3]:
                    lines.append(f"    - `{fl.get('code', 'ERROR')}`：{sanitize_user_text(json.dumps(fl, ensure_ascii=False)[:140])}")
    elif honest == "partial":
        lines.append(
            f"## 交付状态：⚠ 部分完成（含 {rc['review_a_blocking']} 项阻断待人工确认）"
        )
    else:
        lines.append("## 交付状态：✅ 已完成")
    lines.append("")

    # Injection & readability alerts
    inj = report.get("injection_alerts") or []
    if inj or rc["unreadable_files"] > 0:
        parts: List[str] = []
        for item in inj:
            pg = f"第 {'/'.join(item['pages'])} 页" if item["pages"] else "全文"
            parts.append(
                f"文件「{item['file']}」（{pg}）检出 {item['count']} 处异常隐藏文本（{'、'.join(item['reasons'])}），已按只读数据剥离忽略"
            )
        if rc["unreadable_files"] > 0:
            parts.append(f"另有 {rc['unreadable_files']} 份输入文件不可读或损坏")
        lines.append(f"⚠ 体检提醒：{'；'.join(parts)}。")
        lines.append("")

    # 2. Overview & B1-B6 net gain
    lines.append("### 清洗概览与净增益")
    lines.append(
        f"- 实测数据总计 **{rc['total_measurement_rows']}** 行，其中可直接入统计 **{rc['stats_ready_rows']}** 行，"
        f"已安全隔离出统计表 **{rc['excluded_from_stats_rows']}** 行"
        f"（重复录入次行 {rc['duplicate_record_rows']}、科学冲突 {rc['scientific_conflict_rows']}、"
        f"缺值 {rc['missing_rows']}、区间/删失 {rc['range_rows'] + rc['censored_rows']}、二手转引 {rc['secondary_cite_rows']}）；"
        f"完整保留平行重复实验 **{rc['replicate_experiment_rows']}** 行（未取均值）。"
    )
    if rc["biblio_rows"] > 0:
        lines.append(f"- 书目题录清洗记录：**{rc['biblio_rows']}** 条。")
    rescue_bits: List[str] = []
    if bd["B1_format_and_compound_rescued"]:
        rescue_bits.append(f"救回非标准数字与复合数值 {bd['B1_format_and_compound_rescued']} 行")
    if bd["B2_mixed_unit_standardized"]:
        rescue_bits.append(f"统一混合单位 {bd['B2_mixed_unit_standardized']} 行")
    if bd["B3_true_duplicates_isolated"]:
        rescue_bits.append(f"隔离重复录入 {bd['B3_true_duplicates_isolated']} 行")
    if bd["B4_conflicts_and_replicates_protected"]:
        rescue_bits.append(f"保护科学冲突与平行重复 {bd['B4_conflicts_and_replicates_protected']} 行免被误删或误平均")
    if bd["B5_missing_and_unconvertible_guarded"]:
        rescue_bits.append(f"拦截缺值插补与缺常数换算 {bd['B5_missing_and_unconvertible_guarded']} 行")
    if bd["B6_encoding_artifacts_repaired"]:
        rescue_bits.append(f"修复可逆乱码/排版字符 {bd['B6_encoding_artifacts_repaired']} 行")
    if rescue_bits:
        lines.append(f"- 本次规则清洗净增益：{'；'.join(rescue_bits)}。")
    lines.append("")

    # 3. K-Table Preview (<= 4 columns)
    k_catalog = field_aliases.get("metric_k_catalog", {})
    disc_units = units_cfg.get("discipline_preferred_units", {})
    dir_zh = {
        "higher_better": "越大越优",
        "lower_better": "越小越优",
        "target_optimal": "适中为优",
        "context_dependent": "视工况而定",
    }
    metric_units: Dict[str, Counter] = defaultdict(Counter)
    for r in cleaned_all:
        m = first_nonempty(r, ("metric_std", "metric"), "")
        u = first_nonempty(r, ("unit_std", "raw_unit"), "无量纲")
        if m:
            metric_units[m][u] += 1

    if metric_units:
        lines.append("### 指标口径登记（K 表预览）")
        lines.append("| 指标 | 采用单位与口径 | 标度 | 优向 |")
        lines.append("| --- | --- | --- | --- |")
        for met, ucounts in list(metric_units.items())[:10]:
            kmeta = k_catalog.get(met, {})
            zh_name = kmeta.get("display_zh", met)
            top_units = "/".join(u for u, _ in ucounts.most_common(2))
            note = "（沿用学科常用单位）" if disc_units.get(met) in ucounts else ""
            scale = kmeta.get("scale", "实数/待核")
            direc = dir_zh.get(kmeta.get("directionality", ""), "视口径")
            lines.append(
                f"| {escape_md_cell(zh_name, 20)} | {escape_md_cell(top_units + note, 24)} | "
                f"{escape_md_cell(scale, 16)} | {escape_md_cell(direc, 12)} |"
            )
        lines.append("")

    # 4. Top 10 Representative Sample Rows (<= 5 columns)
    preview_rows = select_representative_preview(cleaned_all, limit=10)
    if preview_rows:
        lines.append("### 代表性结果预览（前 10 行）")
        lines.append("| 对象与条件 | 指标 | 原值与单位 | 标准化结果 | 状态与出处 |")
        lines.append("| --- | --- | --- | --- | --- |")
        for r in preview_rows:
            ent = first_nonempty(r, ("entity_std", "entity"), "-")
            cond = first_nonempty(r, ("conditions_std", "conditions"), "")
            obj_col = f"{ent}（{cond}）" if cond else ent
            met = first_nonempty(r, ("metric_std", "metric"), "-")
            raw_col = f"{r.get('raw_value', '')} {r.get('raw_unit', '')}".strip()
            vstd = r.get("value_std", "").strip()
            ustd = r.get("unit_std", "").strip()
            err = first_nonempty(r, ("uncertainty_std", "error_std", "err_std", "value_sd"), "")
            vkind = r.get("value_kind", "").strip().lower()
            missing_zh = {
                "not_reported": "未报告",
                "not_detected": "未检出",
                "below_lod_loq": "低于检出限",
                "not_applicable": "不适用",
                "pending_clarification": "待核实",
            }
            if vkind == "missing":
                mcls = r.get("missing_class", "").strip().lower()
                std_col = f"空缺（{missing_zh.get(mcls, '缺失')}）"
            elif vkind == "range":
                lo = first_nonempty(r, ("value_low", "range_low"), "")
                hi = first_nonempty(r, ("value_high", "range_high"), "")
                std_col = f"{lo}–{hi} {ustd}".strip()
            elif vkind == "censored":
                op = first_nonempty(r, ("censored_op", "inequality_op"), "<")
                bv = first_nonempty(r, ("censored_value", "bound_value", "value_high"), "")
                std_col = f"{op}{bv} {ustd}".strip()
            else:
                std_col = f"{vstd} ± {err} {ustd}".strip() if err else f"{vstd} {ustd}".strip()
            inc = "入统计" if is_truthy_str(r.get("include_in_stats", "")) else "已隔离"
            loc = first_nonempty(r, ("source_locator", "source_id"), "")
            st_col = f"{inc}｜{loc}" if loc else inc
            lines.append(
                f"| {escape_md_cell(obj_col, 24)} | {escape_md_cell(met, 18)} | "
                f"{escape_md_cell(raw_col, 20)} | {escape_md_cell(std_col, 22)} | "
                f"{escape_md_cell(st_col, 20)} |"
            )
        lines.append("")

    # 5. Tiered Review Queue (A_blocking vs B_advisory)
    a_items = [
        r for r in review_queue
        if first_nonempty(r, ("tier", "severity_tier", "level"), "").lower() in ("a_blocking", "blocking", "a")
    ]
    b_items = [r for r in review_queue if r not in a_items]

    if a_items or b_items:
        lines.append("### 分级待人工确认清单")
        if a_items:
            lines.append(f"**阻断入统计（共 {len(a_items)} 项，已从干净统计表隔离）：**")
            for item in a_items[:8]:
                loc = first_nonempty(item, ("source_locator", "source_id", "row_id"), "-")
                reason = first_nonempty(item, ("message", "reason", "issue_code"), "待核")
                action = first_nonempty(item, ("suggested_action", "action"), "")
                tail = f"；建议：{action}" if action else ""
                lines.append(f"- [{escape_md_cell(loc, 24)}] {sanitize_user_text(reason[:120])}{sanitize_user_text(tail[:60])}")
            if len(a_items) > 8:
                lines.append(f"- ……其余 {len(a_items) - 8} 项详见待人工确认清单文件。")
        if b_items:
            lines.append(f"**口径待核提示（共 {len(b_items)} 项，已保留在表）：**")
            for item in b_items[:5]:
                loc = first_nonempty(item, ("source_locator", "source_id", "row_id"), "-")
                reason = first_nonempty(item, ("message", "reason", "issue_code"), "待核")
                lines.append(f"- [{escape_md_cell(loc, 24)}] {sanitize_user_text(reason[:120])}")
            if len(b_items) > 5:
                lines.append(f"- ……其余 {len(b_items) - 5} 项详见待人工确认清单文件。")
        lines.append("")

    # 6. Scientific Arithmetic Probes (Read-only)
    probe_msgs: List[str] = []
    for pname, pdata in report.get("probes", {}).items():
        for fnd in pdata.get("findings", [])[:4]:
            msg = fnd.get("message")
            if msg:
                probe_msgs.append(sanitize_user_text(msg))
    if probe_msgs:
        lines.append("### 科研算术自洽复核旁证（只读，不改动原值）")
        for m in probe_msgs[:8]:
            lines.append(f"- {m}")
        lines.append("")

    # 7. Deliverable files list
    lines.append("### 本地交付文件")
    deliverables = [
        ("可直接统计干净表", out_dir / "stats_ready.csv"),
        ("全量留痕清洗表", out_dir / "cleaned_all.csv"),
        ("多页签 Excel 工作簿", out_dir / "standardized_workbook.xlsx"),
        ("逐行变更记录", out_dir / "change_log.csv"),
        ("待人工确认清单", out_dir / "review_queue.csv"),
        ("重复与冲突分组表", out_dir / "duplicates.csv"),
        ("书目题录清洗表", out_dir / "biblio_cleaned.csv"),
    ]
    for label, fp in deliverables:
        if fp.exists():
            lines.append(f"- {label}：`{fp}`")

    return "\n".join(lines).strip() + "\n"


# ---------------------------------------------------------------------------
# Main CLI Orchestration
# ---------------------------------------------------------------------------

def run_audit(work_dir: Path, out_dir: Path, strict: bool = False) -> Tuple[Dict[str, Any], int]:
    rules_catalog = load_json(RESOURCES_DIR / "rules_catalog.json")
    units_cfg = load_json(RESOURCES_DIR / "units.json")
    field_aliases = load_json(RESOURCES_DIR / "field_aliases.json")
    missing_syn = load_json(RESOURCES_DIR / "missing_and_synonyms.json")
    mojibake_map: Dict[str, str] = missing_syn.get("mojibake_replacements", {})

    unit_parser = IndependentUnitParser(units_cfg, mojibake_map=mojibake_map)

    manifest_path = work_dir / "intake_manifest.json"
    manifest = load_json(manifest_path) if manifest_path.exists() else {}

    bundle_path = out_dir / "cleaning_bundle.json"
    bundle = load_json(bundle_path) if bundle_path.exists() else {}

    fm_path = out_dir / "field_mapping.json"
    field_mapping = load_json(fm_path) if fm_path.exists() else {}

    cleaned_all = load_csv(out_dir / "cleaned_all.csv")
    stats_ready = load_csv(out_dir / "stats_ready.csv")
    change_log = load_csv(out_dir / "change_log.csv")
    review_queue = load_csv(out_dir / "review_queue.csv")
    duplicates = load_csv(out_dir / "duplicates.csv")
    biblio_cleaned = load_csv(out_dir / "biblio_cleaned.csv")

    raw_lookup, raw_sources = build_raw_lookup(work_dir, out_dir, bundle)

    # Execute 8 Zero-Trust Hard Gates
    g1 = run_gate_g1(work_dir, manifest, strict=strict)
    g2 = run_gate_g2(cleaned_all, stats_ready, biblio_cleaned, raw_lookup, bundle)
    g3 = run_gate_g3(cleaned_all, raw_lookup, field_aliases, field_mapping, change_log, strict=strict)
    g4 = run_gate_g4(cleaned_all, biblio_cleaned, change_log, rules_catalog)
    g5 = run_gate_g5(cleaned_all, change_log, bundle, unit_parser, mojibake_map, strict=strict)
    g6 = run_gate_g6(cleaned_all, bundle, mojibake_map, strict=strict)
    g7 = run_gate_g7(work_dir, bundle)
    g8, g8_meta = run_gate_g8(review_queue, manifest, bundle)

    gates = [g1, g2, g3, g4, g5, g6, g7, g8]
    failed_gates = [g["gate"] for g in gates if not g["pass"]]
    all_gates_pass = len(failed_gates) == 0

    # Execute 5 Read-Only Scientific Arithmetic Probes
    p_comp = probe_composition_sum(cleaned_all)
    p_rep = probe_replicate_intercept_anova(cleaned_all, duplicates)
    p_cross, cross_pairs = probe_cross_table_unit_conflict(cleaned_all, unit_parser)
    p_cv = probe_cv_consistency(cleaned_all, cross_pairs, review_queue)
    p_slip = probe_prefix_slip_500x(cleaned_all)

    probes = {
        "composition_sum_probe": p_comp,
        "replicate_intercept_anova_probe": p_rep,
        "cv_consistency_probe": p_cv,
        "cross_table_unit_conflict_probe": p_cross,
        "prefix_slip_500x_probe": p_slip,
    }

    # B1-B6 Baseline Comparison
    baseline_diff = compute_baseline_diff(cleaned_all, change_log, review_queue, mojibake_map)

    # Independently Recomputed Counts
    recomputed_counts = recompute_counts(
        cleaned_all, stats_ready, biblio_cleaned, change_log, review_queue, manifest
    )

    if not all_gates_pass:
        honest_status = "failed_audit"
    elif g8_meta["has_blocking"]:
        honest_status = "partial"
    else:
        honest_status = "complete"

    injection_alerts = collect_injection_alerts(manifest)

    output_files = [
        str(p) for p in sorted(out_dir.iterdir())
        if p.is_file() and p.name not in ("audit_report.json", "audit_summary.md")
    ]

    report: Dict[str, Any] = {
        "ok": all_gates_pass,
        "all_gates_pass": all_gates_pass,
        "honest_status": honest_status,
        "claimed_status": g8_meta["claimed_status"],
        "strict_mode": strict,
        "raw_sources_verified": raw_sources,
        "gates": gates,
        "failed_gates": failed_gates,
        "probes": probes,
        "baseline_diff": baseline_diff,
        "recomputed_counts": recomputed_counts,
        "injection_alerts": injection_alerts,
        "output_files": output_files,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "audit_report.json"
    summary_path = out_dir / "audit_summary.md"

    with report_path.open("w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    summary_md = render_audit_summary_md(
        out_dir, report, cleaned_all, review_queue, field_aliases, units_cfg
    )
    with summary_path.open("w", encoding="utf-8") as f:
        f.write(summary_md)

    exit_code = 0 if all_gates_pass else 1
    return report, exit_code


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independent zero-trust auditor for paper-data-standardizer."
    )
    parser.add_argument("--work", required=True, help="Work directory produced by clean_intake.py")
    parser.add_argument("--out", required=True, help="Output directory produced by clean_engine.py")
    parser.add_argument("--strict", action="store_true", help="Enable strict verification checks")
    args = parser.parse_args(argv)

    work_dir = Path(args.work).resolve()
    out_dir = Path(args.out).resolve()

    report, exit_code = run_audit(work_dir, out_dir, strict=args.strict)

    compact = {
        "ok": report["ok"],
        "all_gates_pass": report["all_gates_pass"],
        "honest_status": report["honest_status"],
        "failed_gates": report["failed_gates"],
        "recomputed_counts": {
            "total_measurement_rows": report["recomputed_counts"]["total_measurement_rows"],
            "stats_ready_rows": report["recomputed_counts"]["stats_ready_rows"],
            "review_a_blocking": report["recomputed_counts"]["review_a_blocking"],
            "review_b_advisory": report["recomputed_counts"]["review_b_advisory"],
        },
        "probe_alerts": {
            k: v.get("alert_count", 0) for k, v in report["probes"].items()
        },
        "audit_report": str(out_dir / "audit_report.json"),
        "audit_summary": str(out_dir / "audit_summary.md"),
    }
    print(json.dumps(compact, ensure_ascii=False))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
