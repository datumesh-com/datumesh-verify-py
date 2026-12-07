"""spec-0.6.2 (spec commit 39d6849; CONTRACT-0.6.2-libs items 1 to 4): the units ``shares`` and ``pure``, a rate per
``shares`` and a resolved rate as a whole-unit argument value (7.1, units.md 1 to 3, D111), and the ``public:<https
URL>`` licence with tier 2 (8.1, 8.5, 10.3, D114). The vectors are final; the expected codes come from them and from
the spec text.

* P1: ``shares`` and ``pure`` are literals (``pure`` is not ``1``); a rate's ``per`` may be ``shares`` and nothing
  else new; on resolution a whole-unit argument reference may take ``<of>/<per>`` (exactly one ``/``, a currency code
  before it, a currency code or ``shares`` after it), split only there; ``m/s`` is a listed literal and is not split.
* P4: ``public:`` + an https URL, at most 512 characters in all; tier 2 between public domain and attribution, share-alike
  tier 4 and restricted tier 5; step 5 keeps the byte-greatest of the different ``public:`` licences; entitlement has no
  new reason.
* P3: the named ``test_case`` vectors are ordinary descriptors, receipts and envelopes: no code, they must pass.

Formula-dialect vectors (``formula``, ``formula-eval``) are for implementations of the dialect and are skipped, as the
library evaluates no function.
"""

from __future__ import annotations

import collections
import copy
import json
import unittest
from typing import Any, Dict, Optional

import datumesh
from datumesh import DatumeshError, check_entitlement, function_hash, inherit_licence, input_licences, resolved_unit

from util import ROOT, SPEC, env_keys, expected_output, load_vectors, runner

FORMULA_KINDS = ("formula", "formula-eval", "excel", "decimal", "call")
FN = "calc.example.net/convert"
T1 = "2024-03-16T09:00:00.000000Z"
T0 = "2020-01-01T00:00:00.000000Z"
SEC = "public:https://www.sec.gov/privacy"
TREASURY = "public:https://home.treasury.gov/privacy-policy-and-legal-notices-and-more"


def new_vectors(kind: str = "") -> list:
    """The vectors of spec-0.6.2 (their description says so), of a kind when given."""
    return [v for v in load_vectors()
            if v.get("description", "").startswith("spec-0.6.2") and (not kind or v["kind"] == kind)]


def vector(vid: str) -> Dict[str, Any]:
    v: Dict[str, Any] = json.loads((ROOT / "spec" / "vectors" / f"{vid}.json").read_text(encoding="utf-8"))
    return v


def code_of(fn: Any, *args: Any) -> Optional[str]:
    try:
        fn(*args)
        return None
    except DatumeshError as e:
        return e.code


class NewVectorsTest(unittest.TestCase):
    def test_counts(self) -> None:
        counts = collections.Counter(v["kind"] for v in new_vectors())
        self.assertEqual(sum(counts.values()), 159)
        self.assertEqual(dict(counts), {"unit": 31, "function": 19, "formula": 21, "formula-eval": 14, "licence": 39,
                                        "entitlement": 15, "receipt": 15, "envelope": 5})
        valid = collections.Counter(v["kind"] for v in new_vectors() if v["valid"])
        self.assertEqual(dict(valid), {"unit": 13, "function": 9, "formula": 9, "formula-eval": 11, "licence": 27,
                                       "entitlement": 13, "receipt": 4, "envelope": 2})
        self.assertEqual(sum(valid.values()), 88)

    def test_every_new_vector_in_process(self) -> None:
        run = runner().run_vector
        n = collections.Counter()
        for v in new_vectors():
            if v["kind"] in FORMULA_KINDS:
                self.assertEqual(run(v), {"id": v["id"], "error": None, "skipped": v["kind"]})
                continue
            with self.subTest(v["id"]):
                self.assertEqual(run(v), expected_output(v))
                n[v["kind"]] += 1
        self.assertEqual(dict(n), {"unit": 31, "function": 19, "licence": 39, "entitlement": 15, "receipt": 15,
                                   "envelope": 5})

    def test_every_new_function_vector_hashes_or_fails(self) -> None:
        for v in new_vectors("function"):
            with self.subTest(v["id"]):
                if v["valid"]:
                    self.assertEqual(function_hash(v["input"]), v["sha256"])
                    self.assertEqual(datumesh.canonicalize(v["input"], "function").decode(), v["canonical"])
                else:
                    self.assertEqual(code_of(function_hash, v["input"]), v["error"])


# ---- P1: units

def descriptor(returns: Any, args: Optional[dict] = None) -> dict:
    return {"code": {"body": "", "lang": "stored"}, "inputs": [],
            "signature": {"args": args or {}, "returns": returns}}


def number(unit: Any) -> dict:
    return {"type": "number", "unit": unit}


STR_ARG = {"type": "string", "valid": False}


def rate_desc(of: Any, per: Any) -> dict:
    args = {"date": {"type": "date", "valid": True}, "of": STR_ARG, "per": STR_ARG}
    return descriptor(number({"of": of, "per": per}), args)


def whole_desc() -> dict:
    return descriptor(number({"arg": "unit"}), {"date": {"type": "date", "valid": True}, "unit": STR_ARG})


def cell_of(desc: dict, **strings: str) -> dict:
    args = {"date": {"type": "date", "value": "2025-12-31"}}
    args.update({k: {"type": "string", "value": v} for k, v in strings.items()})
    return {"ns": "data.example.org", "fn": "f", "fn_hash": function_hash(desc), "args": args}


def resolve(desc: dict, **strings: str) -> Any:
    try:
        return resolved_unit(desc, cell_of(desc, **strings))
    except DatumeshError as e:
        return e.code


class SharesAndPureLiteralsTest(unittest.TestCase):
    def test_listed(self) -> None:
        self.assertIn("shares", datumesh.UNITS)
        self.assertIn("pure", datumesh.UNITS)
        self.assertNotIn("shares", datumesh.CURRENCIES)
        self.assertNotIn("pure", datumesh.CURRENCIES)
        self.assertEqual(len(datumesh.CURRENCIES), 189)  # unchanged
        self.assertIn("1", datumesh.UNITS)  # pure is a different string from 1, not a replacement

    def test_schema_and_units_md_name_them(self) -> None:
        defs = json.loads((SPEC / "schemas" / "defs.schema.json").read_text(encoding="utf-8"))["$defs"]
        enum = set(defs["unitLiteral"]["anyOf"][0]["enum"])
        self.assertTrue({"shares", "pure"} <= enum)
        self.assertEqual(enum, set(datumesh.UNITS))

    def test_accepted_as_return_and_argument_unit(self) -> None:
        for unit in ("shares", "pure"):
            with self.subTest(unit):
                self.assertIsNone(code_of(function_hash, descriptor(number(unit))))
                self.assertIsNone(code_of(function_hash, descriptor(
                    "boolean", {"x": {"type": "number", "unit": unit, "valid": False}})))

    def test_byte_for_byte_near_misses(self) -> None:
        for unit in ("Shares", "SHARES", "share", "Pure", "PURE", "shares ", " pure", "pures"):
            with self.subTest(unit):
                self.assertEqual(code_of(function_hash, descriptor(number(unit))), "E_CANON_UNIT")

    def test_pure_and_one_stay_two_strings(self) -> None:
        h = {u: function_hash(descriptor(number(u))) for u in ("1", "pure", "shares", "count")}
        self.assertEqual(len(set(h.values())), 4)

    def test_literals_resolve_to_themselves(self) -> None:
        for unit in ("shares", "pure"):
            desc = descriptor(number(unit), {"date": {"type": "date", "valid": True}})
            self.assertEqual(resolve(desc), unit)
        self.assertEqual(resolved_unit(descriptor(number("pure")), cell_of(descriptor(number("pure")))), "pure")

    def test_existing_hashes_do_not_change(self) -> None:
        # no hash changes: a unit is part of a hash only in a descriptor that uses it
        for vid in ("function/unit-currency", "function/unit-count", "function/unit-rate-literal"):
            v = vector(vid)
            self.assertEqual(function_hash(v["input"]), v["sha256"])


class RatePerSharesTest(unittest.TestCase):
    def test_per_shares_in_a_descriptor(self) -> None:
        self.assertIsNone(code_of(function_hash, descriptor(number({"of": "USD", "per": "shares"}))))
        self.assertIsNone(code_of(function_hash, rate_desc({"arg": "of"}, "shares")))
        self.assertIsNone(code_of(function_hash, rate_desc("USD", {"arg": "per"})))
        # every currency code is a good `of` for per shares
        for cur in sorted(datumesh.CURRENCIES):
            self.assertIsNone(code_of(function_hash, descriptor(number({"of": cur, "per": "shares"}))), cur)

    def test_refused_in_a_descriptor(self) -> None:
        for of, per in (("shares", "USD"), ("shares", "shares"), ("pure", "USD"), ("USD", "pure"), ("USD", "count"),
                        ("USD", "1"), ("USD", "index:2015=100"), ("USD", "percent"), ("USD", "Shares"),
                        ("USD", "share"), ("count", "shares"), ("USD", "m/s"), ("USD", "USD/shares")):
            with self.subTest(of=of, per=per):
                self.assertEqual(code_of(function_hash, descriptor(number({"of": of, "per": per}))), "E_CANON_UNIT")

    def test_rate_stays_an_object_never_a_string(self) -> None:
        for s in ("USD/shares", "USD/EUR", "EUR/shares"):
            with self.subTest(s):
                self.assertEqual(code_of(function_hash, descriptor(number(s))), "E_CANON_UNIT")

    def test_rate_members_unchanged(self) -> None:
        # exactly the members of and per (the vector function-unit-rate-extra-member gives E_SCHEMA for an extra one)
        self.assertEqual(code_of(function_hash, descriptor(number({"of": "USD", "per": "shares", "scale": "1"}))),
                         "E_SCHEMA")
        self.assertIsNotNone(code_of(function_hash, descriptor(number({"of": "USD"}))))

    def test_resolution_of_a_rate(self) -> None:
        self.assertEqual(resolved_unit(descriptor(number({"of": "USD", "per": "shares"})),
                                       cell_of(descriptor(number({"of": "USD", "per": "shares"})))), "USD/shares")
        d = rate_desc({"arg": "of"}, {"arg": "per"})
        self.assertEqual(resolve(d, of="EUR", per="shares"), "EUR/shares")
        self.assertEqual(resolve(d, of="EUR", per="USD"), "EUR/USD")
        d = rate_desc("USD", {"arg": "per"})
        self.assertEqual(resolve(d, of="x", per="shares"), "USD/shares")
        d = rate_desc({"arg": "of"}, "shares")
        self.assertEqual(resolve(d, of="JPY", per="x"), "JPY/shares")

    def test_arguments_on_a_side_of_a_rate(self) -> None:
        d = rate_desc({"arg": "of"}, {"arg": "per"})
        for of, per, want in (
                ("USD", "shares", "USD/shares"),
                ("shares", "USD", "E_CANON_UNIT"),       # shares is per only
                ("shares", "shares", "E_CANON_UNIT"),
                ("USD", "count", "E_CANON_UNIT"),
                ("USD", "pure", "E_CANON_UNIT"),
                ("pure", "USD", "E_CANON_UNIT"),
                ("USD", "Shares", "E_CANON_UNIT"),
                ("USD/shares", "EUR", "E_CANON_UNIT"),   # a rate is not a side of a rate
                ("USD", "EUR/shares", "E_CANON_UNIT"),
                ("USD", "USD/shares", "E_CANON_UNIT"),
                ("usd", "shares", "E_CANON_UNIT"),
        ):
            with self.subTest(of=of, per=per):
                self.assertEqual(resolve(d, of=of, per=per), want)


class ResolvedRateArgumentTest(unittest.TestCase):
    """A whole-unit argument reference may take a listed unit or a rate's resolved form (units.md 3)."""

    def test_accepted_values(self) -> None:
        d = whole_desc()
        for value in ("USD/shares", "EUR/shares", "EUR/USD", "USD/EUR", "JPY/shares",
                      "USD", "shares", "pure", "1", "percent", "count", "index:2015=100"):
            with self.subTest(value):
                self.assertEqual(resolve(d, unit=value), value)

    def test_a_listed_literal_with_a_slash_is_not_split(self) -> None:
        d = whole_desc()
        for value in ("m/s", "km/h", "W/m2"):
            with self.subTest(value):
                self.assertIn(value, datumesh.UNITS)
                self.assertEqual(resolve(d, unit=value), value)

    def test_refused_values(self) -> None:
        d = whole_desc()
        for value in ("USD/shares/EUR",   # two slashes
                      "USD//shares", "//", "/", "/shares", "USD/",      # an empty side
                      "shares/USD",       # shares only after the slash
                      "shares/shares", "pure/USD", "USD/pure", "USD/count", "USD/1", "USD/percent",
                      "usd/shares", "USD/Shares", "USD/share", "X/shares", "XXX/shares",
                      "USD/index:2015=100", "m/shares", "USD/m/s",
                      "USD /shares", "USD/ shares",
                      "Shares", "share", "Pure", "not a unit", "USD/USD/USD"):
            with self.subTest(value):
                self.assertEqual(resolve(d, unit=value), "E_CANON_UNIT")

    def test_a_signature_never_holds_the_string(self) -> None:
        for s in ("USD/shares", "m/s/s"):
            self.assertEqual(code_of(function_hash, descriptor(number(s))), "E_CANON_UNIT")
        self.assertEqual(code_of(function_hash, descriptor(number({"arg": "USD/shares"}), {})), "E_CANON_UNIT")

    def test_checks_before_substitution_still_come_first(self) -> None:
        d = whole_desc()
        c = cell_of(d, unit="USD/shares")
        bad = copy.deepcopy(c)
        bad["fn_hash"] = "0" * 64
        self.assertEqual(code_of(resolved_unit, d, bad), "E_FN_HASH_MISMATCH")
        unbound = copy.deepcopy(c)
        del unbound["args"]["unit"]
        self.assertEqual(code_of(resolved_unit, d, unbound), "E_ARG_MISSING")
        typed = copy.deepcopy(c)
        typed["args"]["unit"] = {"type": "number", "value": "1"}
        self.assertEqual(code_of(resolved_unit, d, typed), "E_ARG_TYPE")

    def test_every_unit_vector_through_resolved_unit(self) -> None:
        n = 0
        for v in new_vectors("unit"):
            obj = json.loads(v["input"])
            with self.subTest(v["id"]):
                got = resolve_vector(obj)
                self.assertEqual(got, v["unit"] if v["valid"] else v["error"])
                n += 1
        self.assertEqual(n, 31)

    def test_unit_vector_ids_are_there(self) -> None:
        ids = {v["id"] for v in new_vectors("unit")}
        for name in ("arg-unit-usd-per-shares", "arg-unit-listed-slash-literal", "rate-arg-per-shares",
                     "rate-literal-per-shares", "literal-pure", "literal-shares",
                     "invalid/unit-arg-unit-two-slashes", "invalid/unit-rate-arg-of-rate"):
            self.assertIn(name if "/" in name else f"unit/{name}", ids)


def resolve_vector(obj: dict) -> Any:
    try:
        return resolved_unit(obj["descriptor"], obj["cell"])
    except DatumeshError as e:
        return e.code


# ---- P4: the public: licence

def parse(licence: str) -> Optional[str]:
    """The code a licence string raises as an input licence (8.1), or None."""
    return code_of(inherit_licence, [licence], None, FN, T1, "MIT")


def inherit(licences: list, declarations: Any = None, mesh: str = "MIT") -> tuple:
    r = inherit_licence(licences, declarations, FN, T1, mesh)
    return (r.licence, r.reason)


class PublicLicenceGrammarTest(unittest.TestCase):
    URL = "https://www.sec.gov/privacy"

    def test_valid(self) -> None:
        for lic in (SEC, TREASURY, "public:https://a", "public:https://a.example/x?y=1&z=%20#f",
                    "public:https://" + "x" * 497):
            with self.subTest(lic):
                self.assertIsNone(parse(lic))

    def test_512_in_all_prefix_included(self) -> None:
        prefix = "public:https://a.example/"
        ok = prefix + "x" * (512 - len(prefix))
        self.assertEqual(len(ok), 512)
        self.assertIsNone(parse(ok))
        self.assertEqual(parse(ok + "x"), "E_CANON_LIMIT")
        # an https URL keeps its own 512, so 512 characters of URL plus the prefix is too long for public:
        url512 = "https://a.example/" + "x" * (512 - len("https://a.example/"))
        self.assertIsNone(parse(url512))
        self.assertEqual(parse("public:" + url512), "E_CANON_LIMIT")

    def test_invalid_grammar(self) -> None:
        for lic in ("public:", "public:https://", "public:http://www.sec.gov/privacy", "public:CC0-1.0",
                    "public:public:https://a.example/", "public: https://a.example/", "public:https://a b",
                    "public:https://a.example/é", "public/https://a.example/", "Public:https://a.example/",
                    "PUBLIC:https://a.example/", "public:HTTPS://a.example/", "public:https:/a.example/",
                    "public:ftp://a.example/", "public:www.sec.gov/privacy", "public:https://a\tb"):
            with self.subTest(lic):
                self.assertEqual(parse(lic), "E_CANON_LICENCE")

    def test_grammar_is_checked_before_length(self) -> None:
        self.assertEqual(parse("public:http://a.example/" + "x" * 600), "E_CANON_LICENCE")
        self.assertEqual(parse("public:https://a.example/ " + "x" * 600), "E_CANON_LICENCE")
        self.assertEqual(parse("public:https://a.example/" + "x" * 600), "E_CANON_LIMIT")

    def test_the_mesh_licence_is_checked_too(self) -> None:
        self.assertIsNone(code_of(inherit_licence, [], None, FN, T1, SEC))
        self.assertEqual(code_of(inherit_licence, [], None, FN, T1, "public:http://a.example/"), "E_CANON_LICENCE")

    def test_other_licences_unchanged(self) -> None:
        for lic in ("CC0-1.0", "https://example.org/terms", "LicenseRef-x"):
            self.assertIsNone(parse(lic))
        self.assertEqual(parse("not a licence"), "E_CANON_LICENCE")
        self.assertEqual(parse("a" * 65), "E_CANON_LIMIT")

    def test_a_receipt_licence(self) -> None:
        v = vector("receipt/licence-public")
        r = json.loads(v["input"])
        self.assertEqual(r["licence"], SEC)
        self.assertEqual(datumesh.receipt_payload(v["input"]).decode(), v["canonical"])
        self.assertTrue(datumesh.verify(v["input"], env_keys(v["keys"])).ok)
        for lic, want in (("public:", "E_CANON_LICENCE"), ("public:http://a.example/", "E_CANON_LICENCE"),
                          ("public:https://a.example/" + "x" * 600, "E_CANON_LIMIT"),
                          ("public:https://a.example/x", None)):
            with self.subTest(lic):
                edited = dict(r, licence=lic)
                self.assertEqual(code_of(datumesh.canonicalize, edited, "receipt"), want)
                if want:
                    res = datumesh.verify(edited, env_keys(v["keys"]))
                    self.assertEqual((res.ok, res.code), (False, want))

    def test_receipt_of_512(self) -> None:
        v = vector("receipt/licence-public-max-length")
        self.assertEqual(len(json.loads(v["input"])["licence"]), 512)
        res = datumesh.verify(v["input"], env_keys(v["keys"]))
        self.assertTrue(res.ok, res)
        self.assertEqual(res.level, "signed")


class TierTest(unittest.TestCase):
    def test_tiers(self) -> None:
        tier = datumesh.licence_tier
        self.assertEqual([tier(x) for x in ("CC0-1.0", "PDDL-1.0")], [1, 1])
        self.assertEqual([tier(x) for x in (SEC, TREASURY, "public:https://a.example/")], [2, 2, 2])
        self.assertEqual([tier(x) for x in ("MIT", "Apache-2.0", "CC-BY-4.0", "OGL-UK-3.0")], [3, 3, 3, 3])
        self.assertEqual([tier(x) for x in ("CC-BY-SA-4.0", "ODbL-1.0")], [4, 4])
        self.assertEqual([tier(x) for x in ("CC-BY-NC-4.0", "https://example.org/terms", "mit", "cc0-1.0")],
                         [5, 5, 5, 5])
        # a public: licence is the whole string: https URLs and identifiers are not public information
        self.assertEqual(tier("https://www.sec.gov/privacy"), 5)
        self.assertEqual(tier("public"), 5)


class PublicInheritanceTest(unittest.TestCase):
    def test_public_alone_needs_no_declaration(self) -> None:
        self.assertEqual(inherit([SEC]), (SEC, "open"))
        self.assertEqual(inherit([SEC, SEC]), (SEC, "open"))
        self.assertEqual(inherit([SEC], {}), (SEC, "open"))

    def test_no_inputs_own_licence(self) -> None:
        self.assertEqual(inherit([], None, SEC), (SEC, "no_inputs"))
        self.assertEqual(inherit([], None, "MIT"), ("MIT", "no_inputs"))

    def test_byte_greatest_public_wins(self) -> None:
        self.assertGreater(SEC, TREASURY)
        self.assertEqual(inherit([SEC, TREASURY]), (SEC, "open"))
        self.assertEqual(inherit([TREASURY, SEC]), (SEC, "open"))  # order does not matter
        longer = SEC + "/more"
        self.assertEqual(inherit([SEC, longer]), (longer, "open"))  # a prefix is smaller than what extends it
        self.assertEqual(inherit([longer, SEC]), (longer, "open"))
        z = "public:https://z.example/"
        self.assertEqual(inherit([TREASURY, z, SEC, SEC]), (z, "open"))
        self.assertEqual(inherit([TREASURY, "public:https://a.example/", SEC]), (SEC, "open"))

    def test_tier_two_against_the_open_tiers(self) -> None:
        self.assertEqual(inherit([SEC, "CC0-1.0"]), (SEC, "open"))
        self.assertEqual(inherit([SEC, "PDDL-1.0"]), (SEC, "open"))
        self.assertEqual(inherit([SEC, "CC0-1.0", "PDDL-1.0"]), (SEC, "open"))
        self.assertEqual(inherit(["PDDL-1.0", SEC]), (SEC, "open"))
        for lic in ("MIT", "Apache-2.0", "CC-BY-4.0", "OGL-UK-3.0"):
            self.assertEqual(inherit([SEC, lic]), (lic, "open"), lic)
        self.assertEqual(inherit([SEC, TREASURY, "CC-BY-4.0"]), ("CC-BY-4.0", "open"))
        self.assertEqual(inherit([SEC, "CC0-1.0", TREASURY]), (SEC, "open"))
        self.assertEqual(inherit([SEC, "CC-BY-4.0", "MIT"]), ("CC-BY-4.0", "open"))

    def test_share_alike_with_public_gives_the_share_alike_licence(self) -> None:
        self.assertEqual(inherit([SEC, "CC-BY-SA-4.0"]), ("CC-BY-SA-4.0", "open"))
        self.assertEqual(inherit([SEC, "ODbL-1.0"]), ("ODbL-1.0", "open"))
        self.assertEqual(inherit(["CC-BY-SA-4.0", SEC, TREASURY, "MIT", "CC0-1.0"]), ("CC-BY-SA-4.0", "open"))

    def test_step_two_is_unchanged(self) -> None:
        self.assertEqual(inherit([SEC, "CC-BY-SA-4.0", "ODbL-1.0"]), (None, "share_alike_conflict"))
        self.assertEqual(inherit([SEC, "CC-BY-SA-4.0", "https://example.org/terms"]), (None, "share_alike_conflict"))
        decl = {FN: [{"licence": "https://example.org/terms", "valid_from": T0}]}
        self.assertEqual(inherit([SEC, "CC-BY-SA-4.0", "https://example.org/terms"], decl),
                         (None, "share_alike_conflict"))

    def test_restricted_with_public(self) -> None:
        r = "https://example.org/terms"
        self.assertEqual(inherit([SEC, r]), (None, "not_declared"))
        self.assertEqual(inherit([r, SEC, TREASURY, "CC0-1.0", "CC-BY-4.0"]), (None, "not_declared"))
        declared = {FN: [{"licence": r, "valid_from": T0}]}
        self.assertEqual(inherit([SEC, r], declared), (r, "declared"))  # it wins over public information
        self.assertEqual(inherit([r, SEC, TREASURY, "CC0-1.0", "CC-BY-4.0"], declared), (r, "declared"))
        closed = {FN: [{"licence": r, "valid_from": T0, "valid_to": "2021-01-01T00:00:00.000000Z"}]}
        self.assertEqual(inherit([SEC, r], closed), (None, "declaration_not_open"))
        self.assertEqual(inherit([SEC, r, "CC-BY-NC-4.0"], declared), (None, "restricted_conflict"))
        # a public: licence is never restricted: declaring it changes nothing
        pub_decl = {FN: [{"licence": SEC, "valid_from": T0}]}
        self.assertEqual(inherit([SEC], pub_decl), (SEC, "open"))

    def test_every_public_licence_vector(self) -> None:
        n = 0
        for v in new_vectors("licence"):
            if not v["valid"]:
                with self.subTest(v["id"]):
                    self.assertEqual(code_of(inherit_licence, v["licences"], v.get("declarations"), v["fn"],
                                             v["issued"], v["mesh_licence"]), v["error"])
                continue
            with self.subTest(v["id"]):
                r = inherit_licence(v["licences"], v.get("declarations"), v["fn"], v["issued"], v["mesh_licence"])
                self.assertEqual((r.licence, r.reason), (v["licence"], v["reason"]))
                self.assertEqual(r.refused, v["licence"] is None)
                n += 1
        self.assertEqual(n, 27)


class PublicEntitlementTest(unittest.TestCase):
    def parts(self, vid: str) -> tuple:
        v = vector(vid)
        r = json.loads(v["input"])
        host = r["cell"]["ns"].split("/")[0]
        return v, r, env_keys({host: v["keys"][host]})[0]

    def test_every_new_entitlement_vector(self) -> None:
        n = 0
        for v0 in new_vectors("entitlement"):
            vid = v0["id"]
            v = vector(vid)
            if not v["valid"]:
                with self.subTest(vid):
                    got = expected_output(v)
                    self.assertEqual(runner().run_vector(v), got)
                    self.assertEqual(got["error"], v["error"])
                continue
            _, r, k = self.parts(vid)
            with self.subTest(vid):
                keys = env_keys(v["keys"])
                self.assertTrue(datumesh.verify(v["input"], keys).ok)
                lic = input_licences(v["input"], v["receipts"], v.get("manifests"), keys)
                res = check_entitlement(v["input"], lic, k)
                self.assertEqual((res.entitled, res.reason), (v["entitled"], v["reason"]))
                n += 1
        self.assertEqual(n, 13)

    def test_open_for_public_inputs(self) -> None:
        v, r, k = self.parts("entitlement/public-open")
        self.assertEqual(r["licence"], SEC)
        res = check_entitlement(v["input"], [SEC], k)
        self.assertEqual((res.entitled, res.reason, res.licence), (True, "open", SEC))
        self.assertEqual(datumesh.REASONS, ("no_inputs", "open", "declared", "share_alike_conflict",
                                            "restricted_conflict", "not_declared", "declaration_not_open",
                                            "licence_mismatch"))  # no new reason

    def test_mismatches(self) -> None:
        v, r, k = self.parts("entitlement/public-open")
        # the receipt carries SEC; the rule gives the greater of two, or the higher tier
        res = check_entitlement(v["input"], [SEC, TREASURY], k)
        self.assertEqual((res.entitled, res.reason, res.licence), (True, "open", SEC))
        res = check_entitlement(v["input"], [SEC, "CC-BY-4.0"], k)
        self.assertEqual((res.entitled, res.reason, res.licence), (False, "licence_mismatch", "CC-BY-4.0"))
        res = check_entitlement(v["input"], [SEC, "https://example.org/terms"], k)
        self.assertEqual((res.entitled, res.reason, res.licence), (False, "not_declared", None))

    def test_stored_receipt_with_public_licence(self) -> None:
        v, r, k = self.parts("entitlement/stored-public")
        res = check_entitlement(v["input"], [], k)
        self.assertEqual((res.entitled, res.reason, res.licence), (True, "no_inputs", r["licence"]))
        self.assertEqual(r["licence"][:7], "public:")

    def test_a_receipt_with_a_bad_public_licence_fails_before_entitlement(self) -> None:
        for vid in ("invalid/entitlement-public-http-receipt", "invalid/entitlement-public-malformed-receipt"):
            v = vector(vid)
            with self.subTest(vid):
                self.assertEqual(v["error"], "E_CANON_LICENCE")
                res = datumesh.verify(v["input"], env_keys(v["keys"]))
                self.assertEqual((res.ok, res.code), (False, "E_CANON_LICENCE"))
                self.assertEqual(code_of(check_entitlement, v["input"], [], env_keys(v["keys"])[0]),
                                 "E_CANON_LICENCE")


# ---- P3: the named test_case needs no code

class NamedTestCaseTest(unittest.TestCase):
    def test_descriptor_receipts_and_envelopes_pass(self) -> None:
        d = vector("function/test-case-named")
        self.assertEqual(function_hash(d["input"]), d["sha256"])
        for vid in ("receipt/test-case-named-true", "receipt/test-case-named-counterexample"):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.verify(v["input"], env_keys(v["keys"]))
                self.assertTrue(res.ok, res)
                self.assertEqual(res.level, v["level"])
        run = runner().run_vector
        for v in new_vectors("envelope"):
            with self.subTest(v["id"]):
                self.assertEqual(run(v), expected_output(v))
                self.assertTrue(v["valid"] or v["error"] == "E_ENVELOPE")


# ---- version and the pin

class SurfaceTest(unittest.TestCase):
    def test_versions(self) -> None:
        self.assertEqual(datumesh.__version__, "0.7.3")  # superseded by the 0.7.0 bump, then 0.7.1 (spec-0.7.1), then 0.7.3 (spec-0.7.3)
        self.assertEqual(datumesh.SPEC_VERSION, "spec-0.7.3")
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(text, r'(?m)^version = "0\.7\.3"$')
        self.assertIn("spec-0.7.3", text)
        self.assertNotIn("spec-0.6.1", text)


if __name__ == "__main__":
    unittest.main()
