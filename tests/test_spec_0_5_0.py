"""The changes of spec-0.5.0 for a verifier library, each tested through the API (the vectors are run by
test_conformance, and once more through the API at the end of this file). Contract items of
CONTRACT-0.5.0-libs.md, and the test classes for them:

1. loopback URLs for unrooted hosts (9.6, 5.5, 5.6, 2.5): LoopbackMeshTest, LoopbackEnvelopeTest;
2. the codes of 10.2 and the two new faults: CodesTest;
3. envelopes (5.5): resolved, shadows, the codes of a not_covered, bad_request and error envelope:
   EnvelopeMembersTest;
4. function descriptors (7): classes, default, a returned key, key_normalisation: FunctionDescriptorTest;
5. classes (16.1, 16.2): ClassDescriptorTest, DefineClassTest;
6. key normalisation (16.4): KeyNormalisationTest;
7. object keys (16.5): ObjectKeyTest;
8. describe (16.8): DescribeTest;
9. define (2.5): DefineFunctionTest.

The expected codes come from the spec text; the vectors cross-check them (and tools/canon.py was run, as a
black box, on the hand-built cases that the vectors do not pose). New API (IMPL-NOTES-0.5.0.md): everything
is reached as ``datumesh.<name>``, so each test fails on its own while a name is missing.
"""

from __future__ import annotations

import copy
import hashlib
import json
import unittest
from typing import Any, Dict, List, Optional, Tuple

from util import ROOT, env_keys, vectors_of

import datumesh


def vector(vid: str) -> Dict[str, Any]:
    v: Dict[str, Any] = json.loads((ROOT / "spec" / "vectors" / f"{vid}.json").read_text(encoding="utf-8"))
    return v


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def code_of(fn: Any, *args: Any, **kwargs: Any) -> Optional[str]:
    """The code of the DatumeshError ``fn`` raises, or None when it returns."""
    try:
        fn(*args, **kwargs)
    except datumesh.DatumeshError as e:
        return e.code
    return None


def check_table(test: unittest.TestCase, table: List[Tuple[Any, ...]], run: Any) -> None:
    """Each row is (label, input, expected code or None); ``run(input)`` returns the code or None."""
    for row in table:
        label, expected = row[0], row[-1]
        with test.subTest(label):
            test.assertEqual(run(*row[1:-1]), expected)


# ---------------------------------------------------------------------------------------------------------------
# 1. Loopback URLs for unrooted hosts (9.6, 5.5, 5.6, 2.5)

UNROOTED = "local.invalid"
ORIGIN = "http://127.0.0.1:8471"  # the origin of the mesh vectors
MESH_VECTOR = vector("mesh/unrooted-loopback-port")
KEYDOC_UNROOTED = MESH_VECTOR["env"]["keys"]["https"]["body"]
MESH_BODY = MESH_VECTOR["env"]["mesh"]["https"]["body"]

#: A loopback origin: http, exactly 127.0.0.1, [::1] or localhost, then optionally :port, 1-65535, no leading zero.
LOOPBACK_OK = ["http://127.0.0.1", "http://127.0.0.1:1", "http://127.0.0.1:80", "http://127.0.0.1:65535",
               "http://localhost", "http://localhost:8471", "http://[::1]", "http://[::1]:8471"]
LOOPBACK_BAD = [
    ("uppercase name", "http://LOCALHOST:8471"),
    ("capital L", "http://Localhost"),
    ("another loopback address", "http://127.0.0.2:8471"),
    ("short form", "http://127.1:8471"),
    ("any address", "http://0.0.0.0:8471"),
    ("long form of ::1", "http://[0:0:0:0:0:0:0:1]:8471"),
    ("port 0", "http://127.0.0.1:0"),
    ("port 65536", "http://127.0.0.1:65536"),
    ("port of six digits", "http://localhost:123456"),
    ("port with a leading zero", "http://localhost:08471"),
    ("empty port", "http://localhost:"),
    ("userinfo", "http://user@localhost:8471"),
    ("https on loopback", "https://127.0.0.1:8471"),
    ("trailing dot", "http://localhost.:8471"),
    ("another host over http", "http://example.org:8471"),
    ("a private address", "http://192.168.1.20:8471"),
    ("::1 without brackets", "http://::1:8471"),
]


def mesh_body(origin: str = ORIGIN, host: str = UNROOTED, edit: Any = None) -> str:
    doc = json.loads(MESH_BODY.replace(ORIGIN, origin))
    doc["host"] = host
    if edit:
        edit(doc)
    return json.dumps(doc)


def resolve(body: str, host: str = UNROOTED, keydoc: Optional[str] = None) -> Any:
    if keydoc is None:
        keydoc = json.dumps(dict(json.loads(KEYDOC_UNROOTED), host=host))
    return datumesh.resolve_mesh(host, (200, keydoc), (200, body))


class LoopbackMeshTest(unittest.TestCase):
    """9.6: an unrooted host's mesh document may use loopback http URLs, all on one origin."""

    def test_loopback_origins(self) -> None:
        for origin in LOOPBACK_OK:
            with self.subTest(origin):
                res = resolve(mesh_body(origin))
                self.assertTrue(res.ok, res)
                self.assertEqual(res.code, "OK")
                self.assertEqual(res.bindings, origin + "/bindings")
                self.assertEqual(res.endpoints["cell"], origin + "/cell/{cell}")
                self.assertEqual(res.endpoints["jobs"], origin + "/jobs/{job}")

    def test_not_loopback(self) -> None:
        for label, origin in LOOPBACK_BAD:
            with self.subTest(label):
                res = resolve(mesh_body(origin))
                self.assertEqual((res.ok, res.code), (False, "E_MESH_DOC"))
                self.assertEqual((res.bindings, res.endpoints, res.keys), (None, {}, None))

    def test_one_origin(self) -> None:
        def move(key: str, origin: str) -> Any:
            def edit(doc: Dict[str, Any]) -> None:
                if key == "bindings":
                    doc["bindings"] = doc["bindings"].replace(ORIGIN, origin)
                else:
                    doc["endpoints"][key] = doc["endpoints"][key].replace(ORIGIN, origin)
            return edit

        # every URL of one mesh document has the same origin: the same name and the same port
        for key in ("bindings", "cell", "jobs", "blob"):
            for other in ("http://127.0.0.1:8472", "http://localhost:8471", "http://[::1]:8471", "http://127.0.0.1"):
                with self.subTest(key=key, other=other):
                    self.assertEqual(resolve(mesh_body(edit=move(key, other))).code, "E_MESH_DOC")
        # one URL on the host itself (https) and the rest on loopback
        for key in ("bindings", "cell"):
            with self.subTest(key=key, other="https"):
                self.assertEqual(resolve(mesh_body(edit=move(key, "https://" + UNROOTED))).code, "E_MESH_DOC")
        # all on the host, as before spec-0.5.0
        self.assertTrue(resolve(mesh_body("https://" + UNROOTED)).ok)

    def test_rooted_host_stays_https_only(self) -> None:
        for origin in ("http://127.0.0.1:8471", "http://localhost", "http://[::1]:8471"):
            with self.subTest(origin):
                res = resolve(mesh_body(origin, "mesh.example"), "mesh.example")
                self.assertEqual((res.ok, res.code), (False, "E_MESH_DOC"))
        # a host that merely looks unrooted is rooted (2.5: the last label decides)
        for host in ("invalid.example.org", "local.invalid.example"):
            with self.subTest(host):
                self.assertEqual(resolve(mesh_body(ORIGIN, host), host).code, "E_MESH_DOC")
        self.assertTrue(resolve(mesh_body("https://invalid.example.org", "invalid.example.org"),
                                "invalid.example.org").ok)

    def test_url_rules_still_hold_on_loopback(self) -> None:
        cases = {
            "a URL of 513 characters": lambda d: d["endpoints"].update(blob=ORIGIN + "/blob/{sha256}/" + "x" * 480),
            "a template with a lone brace": lambda d: d["endpoints"].update(cell=ORIGIN + "/cell/}{cell}"),
            "an unlisted placeholder": lambda d: d["endpoints"].update(cell=ORIGIN + "/cell/{Cell}"),
            "a placeholder twice": lambda d: d["endpoints"].update(cell=ORIGIN + "/cell/{cell}/{cell}"),
            "a space in the URL": lambda d: d["endpoints"].update(find=ORIGIN + "/fi nd"),
            "an origin without a path": lambda d: d["endpoints"].update(find=ORIGIN),
            "bindings without a path": lambda d: d.update(bindings=ORIGIN),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.assertEqual(resolve(mesh_body(edit=edit)).code, "E_MESH_DOC")
        # at 512 characters it passes
        pad = 512 - len(ORIGIN + "/blob/{sha256}/")
        ok = resolve(mesh_body(edit=lambda d: d["endpoints"].update(blob=ORIGIN + "/blob/{sha256}/" + "x" * pad)))
        self.assertTrue(ok.ok, ok)

    def test_unknown_members_are_ignored(self) -> None:
        res = resolve(mesh_body(edit=lambda d: d.update(x_note=5)))
        self.assertTrue(res.ok)
        self.assertNotIn("x_note", res.endpoints)

    def test_documents_are_supplied(self) -> None:
        # 2.5, 9.6: neither document is fetched over loopback; resolve_mesh takes what it is given, and a
        # failed retrieval of either is what it was before
        self.assertEqual(datumesh.resolve_mesh(UNROOTED, None, (200, MESH_BODY)).code, "E_KEY_UNAVAILABLE")
        self.assertEqual(datumesh.resolve_mesh(UNROOTED, (200, KEYDOC_UNROOTED), None).code, "E_MESH_DOC")

    def test_describe_endpoint(self) -> None:
        # 9.6 table: describe, placeholder {id}, optional
        self.assertEqual(datumesh.MESH_ENDPOINTS["describe"], (("id",), False))
        doc = json.loads(MESH_BODY)
        doc["endpoints"]["describe"] = ORIGIN + "/describe/{id}"
        res = resolve(json.dumps(doc))
        self.assertEqual(res.endpoints["describe"], ORIGIN + "/describe/{id}")
        for template in ("/describe", "/describe/{cell}", "/describe/{id}/{id}"):
            with self.subTest(template):
                doc["endpoints"]["describe"] = ORIGIN + template
                self.assertEqual(resolve(json.dumps(doc)).code, "E_MESH_DOC")


JOB = "4f9c2a7e1b3d5f60817a9c2e4b6d8f01"
POLL_VECTOR = vector("envelope/pending-poll-loopback-unrooted")
NEXT_VECTOR = vector("envelope/slice-next-loopback-unrooted")


def poll_code(poll: str, mesh: Optional[str] = UNROOTED) -> str:
    body = json.loads(POLL_VECTOR["input"])
    body["poll"] = poll
    request = dict(POLL_VECTOR["request"])
    if mesh is None:
        request.pop("mesh", None)
    else:
        request["mesh"] = mesh
    return str(datumesh.check_envelope(202, json.dumps(body), [], request).code)


def next_code(nxt: str, mesh: Optional[str] = UNROOTED) -> str:
    body = json.loads(NEXT_VECTOR["input"])
    body["next"] = nxt
    request = dict(NEXT_VECTOR["request"])
    if mesh is None:
        request.pop("mesh", None)
    else:
        request["mesh"] = mesh
    return str(datumesh.check_envelope(200, json.dumps(body), env_keys(NEXT_VECTOR["keys"]), request).code)


class LoopbackEnvelopeTest(unittest.TestCase):
    """5.5 and 5.6: a loopback poll or next passes only when the request names the unrooted mesh asked."""

    def test_poll_loopback_forms(self) -> None:
        for origin in LOOPBACK_OK:
            with self.subTest(origin):
                self.assertEqual(poll_code(f"{origin}/jobs/{JOB}"), "OK")
        for label, origin in LOOPBACK_BAD:
            with self.subTest(label):
                self.assertEqual(poll_code(f"{origin}/jobs/{JOB}"), "E_ENVELOPE")

    def test_poll_needs_the_unrooted_mesh_named(self) -> None:
        poll = f"http://127.0.0.1:8471/jobs/{JOB}"
        self.assertEqual(poll_code(poll, UNROOTED), "OK")
        self.assertEqual(poll_code(poll, "agent-7.local.invalid"), "OK")
        self.assertEqual(poll_code(poll, None), "E_ENVELOPE")  # no mesh named: no loopback URL
        self.assertEqual(poll_code(poll, "mesh.example"), "E_ENVELOPE")  # a rooted mesh
        self.assertEqual(poll_code(poll, "example.org"), "E_ENVELOPE")

    def test_poll_still_ends_in_its_job(self) -> None:
        other = "5f9c2a7e1b3d5f60817a9c2e4b6d8f01"
        self.assertEqual(poll_code(f"http://127.0.0.1:8471/jobs/{other}"), "E_ENVELOPE")
        self.assertEqual(poll_code(f"http://127.0.0.1:8471/{JOB}"), "E_ENVELOPE")
        self.assertEqual(poll_code(f"http://127.0.0.1:8471/jobs/{JOB}?x=1"), "E_ENVELOPE")
        self.assertEqual(poll_code(f"http://127.0.0.1:8471/jobs/{JOB}/"), "E_ENVELOPE")

    def test_poll_on_the_unrooted_host_itself(self) -> None:
        # the https form of an unrooted mesh is as before: on the host asked
        self.assertEqual(poll_code(f"https://{UNROOTED}/jobs/{JOB}"), "OK")
        self.assertEqual(poll_code(f"https://other.example/jobs/{JOB}"), "E_ENVELOPE")
        self.assertEqual(poll_code(f"https://{UNROOTED}:443/jobs/{JOB}"), "E_ENVELOPE")

    def test_job_answer_is_bound_as_before(self) -> None:
        # a loopback poll in the answer to a job URL is checked on the same rule
        body = json.loads(POLL_VECTOR["input"])
        request = dict(POLL_VECTOR["request"], job=JOB)
        self.assertEqual(datumesh.check_envelope(202, json.dumps(body), [], request).code, "OK")
        request["mesh"] = "mesh.example"
        self.assertEqual(datumesh.check_envelope(202, json.dumps(body), [], request).code, "E_ENVELOPE")

    def test_next_loopback_forms(self) -> None:
        for origin in LOOPBACK_OK:
            with self.subTest(origin):
                self.assertEqual(next_code(f"{origin}/slice/rates.example.org/fx_rate?base=EUR&quote=*&after=JPY"),
                                 "OK")
        for label, origin in LOOPBACK_BAD:
            with self.subTest(label):
                self.assertEqual(next_code(f"{origin}/slice/rates.example.org/fx_rate?quote=*&after=JPY"),
                                 "E_ENVELOPE")

    def test_next_needs_the_unrooted_mesh_known(self) -> None:
        nxt = "http://localhost:8471/slice/rates.example.org/fx_rate?base=EUR&date=2024-03-15&quote=*&after=JPY"
        self.assertEqual(next_code(nxt, UNROOTED), "OK")
        self.assertEqual(next_code(nxt, None), "E_ENVELOPE")  # 5.6: "only when the host asked is known and unrooted"
        self.assertEqual(next_code(nxt, "mesh.example"), "E_ENVELOPE")
        # https on the host asked, as before
        self.assertEqual(next_code(f"https://{UNROOTED}/slice/x"), "OK")
        self.assertEqual(next_code("http://127.0.0.1"), "E_ENVELOPE")  # no path

    def test_batch_items_follow_the_same_rule(self) -> None:
        # 5.7: each item is an envelope checked against its own request description
        body = json.loads(POLL_VECTOR["input"])
        request = dict(POLL_VECTOR["request"])
        item = json.dumps([{"envelope": body, "status": 202}])
        res = datumesh.check_batch(200, item, [], [request])
        self.assertTrue(res.ok)
        self.assertEqual([i.code for i in res.items], ["OK"])
        res = datumesh.check_batch(200, item, [], [dict(request, mesh="mesh.example")])
        self.assertEqual([i.code for i in res.items], ["E_ENVELOPE"])


# ---------------------------------------------------------------------------------------------------------------
# 2. The codes of 10.2

#: The fourteen codes spec-0.5.0 appends to 10.2's table, in its order.
NEW_CODES = ("E_UNROOTED_INPUT", "E_NAMESPACE_SUSPENDED", "E_CLASS_MEMBER", "E_CLASS_PARENT", "E_CLASS_INHERIT",
             "E_CLASS_OVERRIDE", "E_CLASS_FINAL", "E_CLASS_METHOD", "E_CLASS_INTERFACE", "E_CLASS_OWNER",
             "E_KEY_NORMALISATION", "E_KEY_ENCODING", "E_SHORT_ID_AMBIGUOUS", "E_DESCRIBE")


class CodesTest(unittest.TestCase):
    def test_new_codes_in_the_order_of_10_2(self) -> None:
        codes = datumesh.ERROR_CODES
        i = codes.index("E_FOREIGN_UNAVAILABLE")
        self.assertEqual(codes[i + 1:i + 1 + len(NEW_CODES)], NEW_CODES)  # spec-0.6.0 appends two (E_WHATIF_*)
        # spec-0.7.1 appends three after them (E_LISTED_ELSEWHERE, E_FILES_DOC, E_KEY_NOT_HELD)
        self.assertEqual(codes[i + 1 + len(NEW_CODES):i + 3 + len(NEW_CODES)],
                         ("E_WHATIF_UNSUPPORTED", "E_WHATIF_NO_SOLUTION"))
        self.assertEqual(len(codes), 68)
        self.assertEqual(len(set(codes)), 68)

    def test_codes_are_the_table_of_10_2(self) -> None:
        import re
        text = (ROOT / "spec" / "SPEC.md").read_text(encoding="utf-8")
        table = text[text.index("### 10.2 Error codes"):text.index("## 11.")]
        self.assertEqual(tuple(re.findall(r"^\| `(E_[A-Z_]+)` \|", table, re.M)), datumesh.ERROR_CODES)

    def test_errors_carry_them(self) -> None:
        for code in NEW_CODES:
            with self.subTest(code):
                e = datumesh.DatumeshError(code, "x", "$.p")
                self.assertEqual((e.code, e.path), (code, "$.p"))
                self.assertNotIn(code, datumesh.SUCCESS_CODES)

    def test_formula_faults_are_not_error_codes(self) -> None:
        self.assertEqual(datumesh.FAULT_CODES[-2:], ("E_FORMULA_KEY", "E_FORMULA_DISPATCH_KEY"))
        self.assertEqual(len(datumesh.FAULT_CODES), 8)
        for fault in datumesh.FAULT_CODES:
            self.assertNotIn(fault, datumesh.ERROR_CODES)
        with self.assertRaises(AssertionError):
            datumesh.DatumeshError("E_FORMULA_KEY")

    def test_none_is_a_verification_code(self) -> None:
        # 10.2: define's, write, class, describe and short-id codes are never a result of verify
        for v in vectors_of("receipt"):
            res = datumesh.verify(v["input"], env_keys(v["keys"]))
            self.assertNotIn(res.code, NEW_CODES, v["id"])

    def test_closed_lists(self) -> None:
        self.assertEqual(datumesh.KEY_NORMALISATIONS, ("none", "upper_ascii", "nfc_strict", "arabic_skeleton",
                                                       "hebrew_consonantal", "greek_unaccented", "label_fold"))  # label_fold: spec-0.7.0 (K8)
        self.assertEqual(datumesh.RESOLUTION_KINDS, ("alias", "default", "lookup", "method", "chain"))  # chain: spec-0.7.0 (16.7)
        self.assertIn("class", datumesh.KINDS)  # canonicalize(descriptor, "class")


# ---------------------------------------------------------------------------------------------------------------
# 3. Envelopes (5.5)

REQ = {"cell_id": "a" * 64}
CALL = 'rates.example.org/fx_rate(base: "EUR", date: 2026-03-16, quote: "GBP")'
RESOLVED: Dict[str, Any] = {
    "call": CALL + "?asof=2026-03-16T18:00:00.000000Z",
    "resolutions": [{"from": "fx_rate", "kind": "alias", "to": "rates.example.org/fx_rate"},
                    {"from": "date", "kind": "default", "to": "2026-03-16"}],
    "aliases_tx": "2026-05-01T00:00:00.000000Z",
}
LOOKUP = {"from": "cable", "kind": "lookup", "to": 'rates.example.org/fx_pair(base:"GBP",quote:"USD")',
          "asof": "2026-06-01T00:00:00.000000Z"}
METHOD = {"from": "rates.example.org/fx_pair(...).rate", "kind": "method", "to": "rates.example.org/fx_pair/rate"}
SHADOWS = {"class": "rates.example.org/fx_pair", "reference": "ab" * 32}
OK_VECTOR = vector("envelope/ok-primary")
DROP = object()


def env_code(body: Dict[str, Any], status: int, request: Optional[Dict[str, Any]] = None) -> str:
    return str(datumesh.check_envelope(status, json.dumps(body), [], request or REQ).code)


def env_err(body: Dict[str, Any], status: int = 404) -> Optional[str]:
    """None when the envelope passes, else its code."""
    code = env_code(body, status)
    return None if code == "OK" else code


def with_(obj: Dict[str, Any], **changes: Any) -> Dict[str, Any]:
    out = copy.deepcopy(obj)
    for k, v in changes.items():
        if v is DROP:
            out.pop(k, None)
        else:
            out[k] = v
    return out


def ok_envelope(**extra: Any) -> Tuple[Any, ...]:
    """The ok-primary vector's envelope with extra members: (status, body text, keys, request)."""
    body = json.loads(OK_VECTOR["input"])
    body.update(extra)
    return OK_VECTOR["status"], json.dumps(body), env_keys(OK_VECTOR["keys"]), OK_VECTOR["request"]


class EnvelopeMembersTest(unittest.TestCase):
    """5.5: resolved, shadows, not_covered with E_NAMESPACE_SUSPENDED, the new faults, E_SHORT_ID_AMBIGUOUS."""

    def test_resolved_is_exposed(self) -> None:
        res = datumesh.check_envelope(404, json.dumps({"outcome": "not_covered", "resolved": RESOLVED}), [], REQ)
        self.assertTrue(res.ok, res)
        self.assertEqual(res.resolved, RESOLVED)
        self.assertIsNone(res.shadows)
        res = datumesh.check_envelope(404, json.dumps({"outcome": "not_covered"}), [], REQ)
        self.assertEqual((res.resolved, res.shadows), (None, None))

    def test_shadows_is_exposed(self) -> None:
        res = datumesh.check_envelope(404, json.dumps({"outcome": "not_covered", "shadows": SHADOWS}), [], REQ)
        self.assertTrue(res.ok, res)
        self.assertEqual(res.shadows, SHADOWS)
        self.assertIsNone(res.resolved)

    def test_not_ok_has_neither(self) -> None:
        res = datumesh.check_envelope(404, json.dumps({"outcome": "not_covered", "shadows": {}}), [], REQ)
        self.assertEqual((res.ok, res.code, res.resolved, res.shadows), (False, "E_ENVELOPE", None, None))

    def test_resolved_shapes(self) -> None:
        nc = {"outcome": "not_covered"}

        def res_(**changes: Any) -> Dict[str, Any]:
            return dict(nc, resolved=with_(RESOLVED, **changes))

        def one(r: Dict[str, Any]) -> Dict[str, Any]:
            return res_(resolutions=[r])

        table: List[Tuple[Any, ...]] = [
            ("alias and default", dict(nc, resolved=RESOLVED), None),
            ("without aliases_tx", res_(aliases_tx=DROP), None),
            ("lookup and method", res_(resolutions=[LOOKUP, METHOD]), None),
            ("no resolutions", res_(resolutions=[]), None),
            ("not an object", dict(nc, resolved=[]), "E_ENVELOPE"),
            ("null", dict(nc, resolved=None), "E_ENVELOPE"),
            ("extra member", res_(note="x"), "E_ENVELOPE"),
            ("no call", res_(call=DROP), "E_ENVELOPE"),
            ("no resolutions member", res_(resolutions=DROP), "E_ENVELOPE"),
            ("empty call", res_(call=""), "E_ENVELOPE"),
            ("call not a string", res_(call=5), "E_ENVELOPE"),
            ("resolutions not an array", res_(resolutions={}), "E_ENVELOPE"),
            ("resolution not an object", res_(resolutions=["alias"]), "E_ENVELOPE"),
            ("aliases_tx not an instant", res_(aliases_tx="2026-05-01"), "E_ENVELOPE"),
            ("resolution without to", one({"from": "a", "kind": "alias"}), "E_ENVELOPE"),
            ("resolution without from", one({"kind": "alias", "to": "a"}), "E_ENVELOPE"),
            ("resolution with an extra member", one(dict(METHOD, note="x")), "E_ENVELOPE"),
            ("from not a string", one(dict(METHOD, **{"from": 1})), "E_ENVELOPE"),
            ("kind label (listed once, never produced)", one(dict(METHOD, kind="label")), "E_ENVELOPE"),
            ("unknown kind", one(dict(METHOD, kind="guess")), "E_ENVELOPE"),
            ("kind in capitals", one(dict(METHOD, kind="Alias")), "E_ENVELOPE"),
            ("lookup without asof", one(with_(LOOKUP, asof=DROP)), "E_ENVELOPE"),
            ("lookup asof not an instant", one(with_(LOOKUP, asof="2026-06-01")), "E_ENVELOPE"),
            ("asof on a method resolution", one(dict(METHOD, asof=LOOKUP["asof"])), "E_ENVELOPE"),
        ]
        check_table(self, table, env_err)

    def test_shadows_shapes(self) -> None:
        nc = {"outcome": "not_covered"}
        table: List[Tuple[Any, ...]] = [
            ("class and reference", dict(nc, shadows=SHADOWS), None),
            ("class with a path", dict(nc, shadows=with_(SHADOWS, **{"class": "a.example.org/x/y"})), None),
            ("not an object", dict(nc, shadows="x"), "E_ENVELOPE"),
            ("empty", dict(nc, shadows={}), "E_ENVELOPE"),
            ("extra member", dict(nc, shadows=with_(SHADOWS, note=1)), "E_ENVELOPE"),
            ("no reference", dict(nc, shadows={"class": SHADOWS["class"]}), "E_ENVELOPE"),
            ("no class", dict(nc, shadows={"reference": SHADOWS["reference"]}), "E_ENVELOPE"),
            ("class not a full name", dict(nc, shadows=with_(SHADOWS, **{"class": "fx_pair"})), "E_ENVELOPE"),
            ("class in capitals", dict(nc, shadows=with_(SHADOWS, **{"class": "Rates.example.org/fx_pair"})),
             "E_ENVELOPE"),
            ("reference in capitals", dict(nc, shadows=with_(SHADOWS, reference="AB" * 32)), "E_ENVELOPE"),
            ("reference too short", dict(nc, shadows=with_(SHADOWS, reference="ab" * 31)), "E_ENVELOPE"),
            ("reference not a string", dict(nc, shadows=with_(SHADOWS, reference=1)), "E_ENVELOPE"),
        ]
        check_table(self, table, env_err)

    def test_outcomes_that_may_carry_them(self) -> None:
        # 5.5 table: resolved and shadows are optional for ok, stale, not_covered, unlicensed, payment_required and
        # error, and not allowed for rate_limited, bad_request and pending
        extras = {"resolved": RESOLVED, "shadows": SHADOWS}
        quote = {"amount": "1", "currency": "EUR", "authorise": "https://mesh.example/pay"}
        allowed: List[Tuple[str, int, Dict[str, Any]]] = [
            ("not_covered", 404, {}), ("unlicensed", 403, {}), ("payment_required", 402, {"quote": quote}),
            ("error", 500, {"error": "E_INPUT_UNAVAILABLE"}),
        ]
        for outcome, status, base in allowed:
            for name, value in extras.items():
                with self.subTest(outcome=outcome, member=name):
                    res = datumesh.check_envelope(status, json.dumps(dict(base, outcome=outcome, **{name: value})),
                                                  [], REQ)
                    self.assertTrue(res.ok, res)
        refused: List[Tuple[str, int, Dict[str, Any]]] = [
            ("rate_limited", 429, {"retry_after_seconds": 3}),
            ("bad_request", 400, {"error": "E_PARSE_URI"}),
        ]
        for outcome, status, base in refused:
            for name, value in extras.items():
                with self.subTest(outcome=outcome, member=name):
                    self.assertEqual(env_code(dict(base, outcome=outcome, **{name: value}), status), "E_ENVELOPE")
        pending = json.loads(vector("envelope/pending")["input"])
        pending_request = vector("envelope/pending")["request"]
        for name, value in extras.items():
            with self.subTest(outcome="pending", member=name):
                self.assertEqual(env_code(dict(pending, **{name: value}), 202, pending_request), "E_ENVELOPE")

    def test_with_a_receipt(self) -> None:
        for extra in ({"resolved": RESOLVED}, {"shadows": SHADOWS}, {"resolved": RESOLVED, "shadows": SHADOWS}):
            with self.subTest(sorted(extra)):
                res = datumesh.check_envelope(*ok_envelope(**extra))
                self.assertTrue(res.ok, res)
                self.assertEqual((res.outcome, res.trust, res.receipt_hash),
                                 (OK_VECTOR["outcome"], OK_VECTOR["trust"], OK_VECTOR["receipt_hash"]))
                self.assertEqual(res.resolved, extra.get("resolved"))
                self.assertEqual(res.shadows, extra.get("shadows"))
        # stale
        stale = vector("envelope/stale")
        body = dict(json.loads(stale["input"]), resolved=RESOLVED, shadows=SHADOWS)
        res = datumesh.check_envelope(stale["status"], json.dumps(body), env_keys(stale["keys"]), stale["request"])
        self.assertTrue(res.ok, res)
        self.assertEqual((res.outcome, res.resolved, res.shadows), ("stale", RESOLVED, SHADOWS))
        # a bad member fails the envelope before the receipt is looked at (step 2)
        self.assertEqual(datumesh.check_envelope(*ok_envelope(resolved={"call": ""})).code, "E_ENVELOPE")

    def test_slice_members(self) -> None:
        # a member envelope of a slice page is an ok or stale envelope of 5.5, so it may carry them
        v = vector("envelope/slice-page")
        page = json.loads(v["input"])
        page["members"][0]["resolved"] = RESOLVED
        page["members"][0]["shadows"] = SHADOWS
        res = datumesh.check_envelope(v["status"], json.dumps(page), env_keys(v["keys"]), v["request"])
        self.assertTrue(res.ok, res)
        page["members"][0]["resolved"] = {"call": ""}
        res = datumesh.check_envelope(v["status"], json.dumps(page), env_keys(v["keys"]), v["request"])
        self.assertEqual((res.ok, res.code), (False, "E_ENVELOPE"))

    def test_namespace_suspended_is_a_not_covered_error(self) -> None:
        res = datumesh.check_envelope(404, '{"outcome":"not_covered","error":"E_NAMESPACE_SUSPENDED"}', [], REQ)
        self.assertTrue(res.ok, res)
        self.assertEqual((res.outcome, res.error, res.fault), ("not_covered", "E_NAMESPACE_SUSPENDED", None))
        suspended = {"outcome": "not_covered", "error": "E_NAMESPACE_SUSPENDED"}
        table: List[Tuple[Any, ...]] = [
            ("not_covered with E_NAME_UNBOUND, as before", {"outcome": "not_covered", "error": "E_NAME_UNBOUND"}, 404,
             None),
            ("never together with a fault", dict(suspended, fault="E_FORMULA_DIV_ZERO"), 404, "E_ENVELOPE"),
            ("not in an error envelope", {"outcome": "error", "error": "E_NAMESPACE_SUSPENDED"}, 500, "E_ENVELOPE"),
            ("not in a bad_request", {"outcome": "bad_request", "error": "E_NAMESPACE_SUSPENDED"}, 400, "E_ENVELOPE"),
            ("status 404 only", suspended, 200, "E_ENVELOPE"),
            ("no other not_covered error", {"outcome": "not_covered", "error": "E_PARSE_URI"}, 404, "E_ENVELOPE"),
            ("the define code is no read answer", {"outcome": "not_covered", "error": "E_UNROOTED_INPUT"}, 404,
             "E_ENVELOPE"),
        ]
        check_table(self, table, env_err)

    def test_define_and_write_codes_never_appear_in_a_read_envelope(self) -> None:
        # 5.5: E_UNROOTED_INPUT and E_NAMESPACE_SUSPENDED are carried by no error envelope
        for code in ("E_UNROOTED_INPUT", "E_NAMESPACE_SUSPENDED"):
            for outcome, status in (("error", 500), ("error", 502), ("bad_request", 400), ("not_covered", 404)):
                if (outcome, code) == ("not_covered", "E_NAMESPACE_SUSPENDED"):
                    continue
                with self.subTest(code=code, outcome=outcome, status=status):
                    self.assertEqual(env_code({"outcome": outcome, "error": code}, status), "E_ENVELOPE")

    def test_new_faults(self) -> None:
        for fault in ("E_FORMULA_KEY", "E_FORMULA_DISPATCH_KEY"):
            with self.subTest(fault):
                res = datumesh.check_envelope(404, json.dumps({"outcome": "not_covered", "fault": fault}), [], REQ)
                self.assertTrue(res.ok, res)
                self.assertEqual((res.outcome, res.fault, res.error), ("not_covered", fault, None))
        # the list stays closed: other formula codes are define-time or the mesh's failures
        for fault in ("E_FORMULA_DISPATCH", "E_FORMULA_METHOD", "E_FORMULA_TYPE", "E_FORMULA_PLACEMENT",
                      "E_FORMULA_RESERVED", "E_FORMULA_KEY_", "e_formula_key", "E_KEY_NORMALISATION"):
            with self.subTest(fault):
                self.assertEqual(env_code({"outcome": "not_covered", "fault": fault}, 404), "E_ENVELOPE")
        # a fault is for not_covered only
        self.assertEqual(env_code({"outcome": "error", "fault": "E_FORMULA_KEY"}, 500), "E_ENVELOPE")
        self.assertEqual(env_code({"outcome": "bad_request", "fault": "E_FORMULA_KEY", "error": "E_PARSE_URI"}, 400),
                         "E_ENVELOPE")

    def test_short_id_ambiguous_is_a_bad_request_code(self) -> None:
        res = datumesh.check_envelope(400, '{"outcome":"bad_request","error":"E_SHORT_ID_AMBIGUOUS"}', [], REQ)
        self.assertTrue(res.ok, res)
        self.assertEqual((res.outcome, res.error), ("bad_request", "E_SHORT_ID_AMBIGUOUS"))
        self.assertEqual(env_code({"outcome": "bad_request", "error": "E_SHORT_ID_AMBIGUOUS"}, 500), "E_ENVELOPE")
        self.assertEqual(env_code({"outcome": "error", "error": "E_SHORT_ID_AMBIGUOUS"}, 500), "E_ENVELOPE")
        self.assertEqual(env_code({"outcome": "not_covered", "error": "E_SHORT_ID_AMBIGUOUS"}, 404), "E_ENVELOPE")

    def test_other_codes_in_an_error_envelope(self) -> None:
        # 5.5: an error envelope carries any code of 10.2 but the request codes and the define and write codes
        for code in ("E_INPUT_UNAVAILABLE", "E_EVAL_UNAVAILABLE"):
            with self.subTest(code):
                self.assertEqual(env_code({"outcome": "error", "error": code}, 500), "OK")

    def test_lookup_resolution_in_the_vector(self) -> None:
        v = vector("envelope/resolved-lookup")
        res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
        self.assertTrue(res.ok, res)
        assert res.resolved is not None
        self.assertEqual([r["kind"] for r in res.resolved["resolutions"]], ["lookup", "method"])
        self.assertEqual(res.resolved["resolutions"][0]["asof"], "2026-06-01T00:00:00.000000Z")


# ---------------------------------------------------------------------------------------------------------------
# 4. Function descriptors (7): classes, default, a returned key, key_normalisation

CLASS_A = "a.example.org/c"
CLASS_B = "b.example.org/c"


def fdesc(args: Dict[str, Any], returns: Any = "string") -> Dict[str, Any]:
    return {"code": {"body": "", "lang": "stored"}, "inputs": [], "signature": {"args": args, "returns": returns}}


def s_arg(**extra: Any) -> Dict[str, Any]:
    return dict({"type": "string", "valid": False}, **extra)


def fn_code(args: Dict[str, Any], returns: Any = "string") -> Optional[str]:
    return code_of(datumesh.canonicalize, fdesc(args, returns), "function")


UNIT1 = {"type": "number", "unit": "1", "valid": False}
D_VALID = {"type": "date", "valid": True}
RULES = ("upper_ascii", "nfc_strict", "arabic_skeleton", "hebrew_consonantal", "greek_unaccented")


class FunctionDescriptorTest(unittest.TestCase):
    """7: `classes`, `default` and `key_normalisation` on declarations, `classes` on returns."""

    def test_classes(self) -> None:
        table: List[Tuple[Any, ...]] = [
            ("one class", {"k": s_arg(classes=[CLASS_A])}, None),
            ("two classes, ascending", {"k": s_arg(classes=[CLASS_A, CLASS_B])}, None),
            ("a class with a path", {"k": s_arg(classes=["a.example.org/x/y"])}, None),
            ("descending", {"k": s_arg(classes=[CLASS_B, CLASS_A])}, "E_CANON_SET"),
            ("repeated", {"k": s_arg(classes=[CLASS_A, CLASS_A])}, "E_CANON_SET"),
            ("not a full class name", {"k": s_arg(classes=["a.example.org"])}, "E_CANON_NAME"),
            ("capitals", {"k": s_arg(classes=["A.example.org/c"])}, "E_CANON_NAME"),
            ("a name error comes before a set error", {"k": s_arg(classes=[CLASS_B, "bad"])}, "E_CANON_NAME"),
            ("not an array", {"k": s_arg(classes=CLASS_A)}, "E_SCHEMA"),
            ("not strings", {"k": s_arg(classes=[1])}, "E_SCHEMA"),
            ("null", {"k": s_arg(classes=None)}, "E_SCHEMA"),
            ("on a date", {"k": dict(D_VALID, classes=[CLASS_A])}, "E_CANON_TYPE"),
            ("on a number", {"k": dict(UNIT1, classes=[CLASS_A])}, "E_CANON_TYPE"),
            ("on a boolean", {"k": {"type": "boolean", "valid": False, "classes": [CLASS_A]}}, "E_CANON_TYPE"),
            ("on an instant", {"k": {"type": "instant", "valid": False, "classes": [CLASS_A]}}, "E_CANON_TYPE"),
        ]
        check_table(self, table, fn_code)

    def test_classes_with_other_members(self) -> None:
        table: List[Tuple[Any, ...]] = [
            ("with a key normalisation", {"k": s_arg(classes=[CLASS_A], key_normalisation="upper_ascii")},
             "E_CANON_TYPE"),
            ("as a valid-time string", {"k": {"type": "string", "valid": True, "classes": [CLASS_A]}}, None),
            ("with an extent", {"k": s_arg(classes=[CLASS_A], extent=["x"])}, None),
        ]
        check_table(self, table, fn_code)

    def test_returned_key(self) -> None:
        table: List[Tuple[Any, ...]] = [
            ("a returned key", {}, {"type": "string", "classes": [CLASS_A]}, None),
            ("two classes", {}, {"type": "string", "classes": [CLASS_A, CLASS_B]}, None),
            ("descending", {}, {"type": "string", "classes": [CLASS_B, CLASS_A]}, "E_CANON_SET"),
            ("not a class name", {}, {"type": "string", "classes": ["x"]}, "E_CANON_NAME"),
            ("a number with classes", {}, {"type": "number", "unit": "1", "classes": [CLASS_A]}, "E_CANON_TYPE"),
            ("a date with classes", {}, {"type": "date", "classes": [CLASS_A]}, "E_CANON_TYPE"),
            ("a boolean with classes", {}, {"type": "boolean", "classes": [CLASS_A]}, "E_CANON_TYPE"),
            ("classes and a unit", {}, {"type": "string", "classes": [CLASS_A], "unit": "1"}, "E_CANON_UNIT"),
            ("classes not an array", {}, {"type": "string", "classes": CLASS_A}, "E_SCHEMA"),
            ("a string and a unit, as before", {}, {"type": "string", "unit": "1"}, "E_CANON_UNIT"),
        ]
        check_table(self, table, fn_code)

    def test_default(self) -> None:
        table: List[Tuple[Any, ...]] = [
            ("a valid-time date", {"d": dict(D_VALID, default="asof")}, None),
            ("a valid-time instant", {"i": {"type": "instant", "valid": True, "default": "asof"}}, None),
            ("any other value", {"d": dict(D_VALID, default="now")}, "E_SCHEMA"),
            ("in capitals", {"d": dict(D_VALID, default="ASOF")}, "E_SCHEMA"),
            ("true", {"d": dict(D_VALID, default=True)}, "E_SCHEMA"),
            ("null", {"d": dict(D_VALID, default=None)}, "E_SCHEMA"),
            ("a date that is not valid-time", {"d": {"type": "date", "valid": False, "default": "asof"}},
             "E_CANON_TYPE"),
            ("a valid-time string", {"s": s_arg(valid=True, default="asof")}, "E_CANON_TYPE"),
            ("a string", {"s": s_arg(default="asof")}, "E_CANON_TYPE"),
            ("a number", {"n": dict(UNIT1, default="asof")}, "E_CANON_TYPE"),
            ("a boolean", {"b": {"type": "boolean", "valid": False, "default": "asof"}}, "E_CANON_TYPE"),
            ("the structure is checked first: not a string", {"s": s_arg(default=1)}, "E_SCHEMA"),
        ]
        check_table(self, table, fn_code)

    def test_key_normalisation(self) -> None:
        table: List[Tuple[Any, ...]] = [(rule, {"k": s_arg(key_normalisation=rule)}, None) for rule in RULES]
        table += [
            ("none is written by absence", {"k": s_arg(key_normalisation="none")}, "E_SCHEMA"),
            ("not a rule", {"k": s_arg(key_normalisation="lower_ascii")}, "E_SCHEMA"),
            ("a rule in capitals", {"k": s_arg(key_normalisation="UPPER_ASCII")}, "E_SCHEMA"),
            ("empty", {"k": s_arg(key_normalisation="")}, "E_SCHEMA"),
            ("not a string", {"k": s_arg(key_normalisation=1)}, "E_SCHEMA"),
            ("null", {"k": s_arg(key_normalisation=None)}, "E_SCHEMA"),
            ("on a date", {"k": dict(D_VALID, key_normalisation="upper_ascii")}, "E_CANON_TYPE"),
            ("on a number", {"k": dict(UNIT1, key_normalisation="upper_ascii")}, "E_CANON_TYPE"),
            ("on a boolean", {"k": {"type": "boolean", "valid": False, "key_normalisation": "upper_ascii"}},
             "E_CANON_TYPE"),
            ("on a valid-time string", {"k": s_arg(valid=True, key_normalisation="upper_ascii")}, None),
            ("none on a date is a structure error first", {"k": dict(D_VALID, key_normalisation="none")}, "E_SCHEMA"),
        ]
        check_table(self, table, fn_code)

    def test_check_order_within_a_declaration(self) -> None:
        # 7: type, unit, valid, then classes, default, key_normalisation, then extent
        table: List[Tuple[Any, ...]] = [
            ("a unit error comes before key_normalisation",
             {"k": {"type": "number", "valid": False, "key_normalisation": "upper_ascii"}}, "E_CANON_UNIT"),
            ("key_normalisation before the extent's order",
             {"k": dict(D_VALID, key_normalisation="upper_ascii", extent=["2024-01-02", "2024-01-01"])},
             "E_CANON_TYPE"),
            ("classes before the extent's order",
             {"k": s_arg(classes=[CLASS_A], key_normalisation="upper_ascii", extent=["b", "a"])}, "E_CANON_TYPE"),
            ("default before the extent's order",
             {"k": {"type": "date", "valid": False, "default": "asof", "extent": ["2024-01-02", "2024-01-01"]}},
             "E_CANON_TYPE"),
            ("the extent is still checked after them", {"k": s_arg(key_normalisation="upper_ascii", extent=["b", "a"])},
             "E_CANON_SET"),
            ("a type error comes first", {"k": {"type": "text", "valid": False, "classes": [CLASS_A]}},
             "E_CANON_TYPE"),
        ]
        check_table(self, table, fn_code)

    def test_arguments_are_checked_in_the_order_of_their_names(self) -> None:
        # 7: each argument in JCS order of names: "a" before "b"
        self.assertEqual(fn_code({"b": s_arg(classes=[CLASS_A], key_normalisation="x"),
                                  "a": dict(D_VALID, key_normalisation="upper_ascii")}), "E_SCHEMA")
        args = {"b": dict(D_VALID, key_normalisation="upper_ascii"), "a": s_arg(classes=[CLASS_B, CLASS_A])}
        self.assertEqual(fn_code(args), "E_CANON_SET")

    def test_hash_and_older_descriptors(self) -> None:
        # the member is part of the descriptor: a new hash; the descriptor without it keeps its own
        plain = fdesc({"k": s_arg()})
        ruled = fdesc({"k": s_arg(key_normalisation="upper_ascii")})
        self.assertNotEqual(datumesh.function_hash(plain), datumesh.function_hash(ruled))
        canonical = json.dumps(ruled, sort_keys=True, separators=(",", ":"))
        self.assertEqual(datumesh.canonicalize(ruled, "function").decode(), canonical)
        self.assertEqual(datumesh.function_hash(ruled), sha(canonical.encode()))
        self.assertEqual(datumesh.function_hash(fdesc({"k": s_arg(classes=[CLASS_A])})),
                         sha(datumesh.canonicalize(fdesc({"k": s_arg(classes=[CLASS_A])}), "function")))
        # kind inference accepts a descriptor with the new members, as it does any descriptor
        self.assertEqual(datumesh.canonicalize(ruled), datumesh.canonicalize(ruled, "function"))
        # no hash of an existing function vector changes
        for v in vectors_of("function", True):
            self.assertEqual(datumesh.function_hash(v["input"]), v["sha256"], v["id"])

    def test_the_vectors(self) -> None:
        ok = vector("function/argument-key-normalisation")
        self.assertEqual(datumesh.canonicalize(ok["input"], "function").decode(), ok["canonical"])
        for vid, code in (("invalid/function-key-normalisation-none", "E_SCHEMA"),
                          ("invalid/function-key-normalisation-number", "E_CANON_TYPE")):
            with self.subTest(vid):
                self.assertEqual(code_of(datumesh.canonicalize, vector(vid)["input"], "function"), code)

    def test_resolved_unit_still_works_with_the_members(self) -> None:
        # a function with a rule on a string argument that a unit refers to: units are unchanged
        d = {"code": {"body": "", "lang": "stored"}, "inputs": [],
             "signature": {"args": {"quote": s_arg(key_normalisation="upper_ascii")},
                           "returns": {"type": "number", "unit": {"arg": "quote"}}}}
        cell = {"ns": "rates.example.org", "fn": "f", "fn_hash": datumesh.function_hash(d),
                "args": {"quote": {"type": "string", "value": "EUR"}}}
        self.assertEqual(datumesh.resolved_unit(d, cell), "EUR")


# ---------------------------------------------------------------------------------------------------------------
# 5. Classes (16.1, 16.2)

UP = {"type": "string", "valid": False, "key_normalisation": "upper_ascii"}
DATE = {"type": "date", "valid": True}
NUM1 = {"type": "number", "unit": "1"}
STEWARD = {"namespace": "rates.example.org", "process": "https://rates.example.org/classes/change"}
FX = "rates.example.org/fx_pair"


def mfn(args: Dict[str, Any], order: List[str], returns: Any = NUM1) -> Dict[str, Any]:
    """A method function: ``order`` names the arguments in order (the class keys first)."""
    d = fdesc(args, returns)
    d["signature"]["order"] = order
    return d


def fhash(d: Dict[str, Any]) -> str:
    return sha(datumesh.jcs(d))


RATE = mfn({"base": UP, "quote": UP, "date": DATE}, ["base", "quote", "date"])
RATE2 = mfn({"base": UP, "quote": UP, "date": DATE}, ["base", "quote", "date"], {"type": "number", "unit": "EUR"})
H_RATE = fhash(RATE)
FX_KEYS = {"base": {"key_normalisation": "upper_ascii", "type": "string"},
           "quote": {"key_normalisation": "upper_ascii", "type": "string"}}


def cdesc(keys: Optional[Dict[str, Any]] = None, order: Optional[List[str]] = None,
          methods: Optional[Dict[str, str]] = None, **extra: Any) -> Dict[str, Any]:
    keys = FX_KEYS if keys is None else keys
    d: Dict[str, Any] = {"keys": keys, "methods": {"rate": H_RATE} if methods is None else methods,
                         "order": sorted(keys) if order is None else order, "steward": STEWARD}
    d.update(extra)
    return d


def class_code(d: Dict[str, Any]) -> Optional[str]:
    return code_of(datumesh.canonicalize, d, "class")


def jcs_text(d: Any) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def many_keys(n: int) -> Dict[str, Any]:
    return {f"k{i:02d}": {"type": "boolean"} for i in range(n)}


class ClassDescriptorTest(unittest.TestCase):
    """16.1: parse and check a class descriptor, in the order of 16.1, and its hash."""

    def test_canonical_form_and_hash(self) -> None:
        d = cdesc()
        text = jcs_text(d)
        self.assertEqual(datumesh.canonicalize(d, "class").decode(), text)
        self.assertEqual(datumesh.canonicalize(json.dumps(d, indent=2), "class").decode(), text)
        self.assertEqual(datumesh.canonicalize(json.dumps(d).encode(), "class").decode(), text)
        self.assertEqual(datumesh.class_hash(d), sha(text.encode()))
        self.assertEqual(datumesh.class_hash(json.dumps(d)), sha(text.encode()))
        # the class name is not part of it; it is in no member
        self.assertNotIn("rates.example.org/fx_pair\"", text)

    def test_all_key_types_and_members(self) -> None:
        keys = {"b": {"type": "boolean"}, "c": {"class": "iso.example.org/currency"}, "d": {"type": "date"},
                "i": {"type": "instant"}, "n": {"type": "number", "unit": "EUR"},
                "s": {"type": "string", "key_normalisation": "none"}}
        methods = {"by_c": "11" * 32, "extra": "22" * 32, "keys": "33" * 32, "rate": "44" * 32, "exists": "55" * 32}
        d = cdesc(keys, ["s", "n", "i", "d", "c", "b"], methods, final=True, open=["extra", "rate"],
                  maps=["https://example.org/a", "urn:isbn:1"],
                  inverse=["c"], lookup="rate", extent={"exists": "66" * 32, "keys": "77" * 32},
                  implements=["88" * 32, "99" * 32], parent="aa" * 32)
        self.assertEqual(datumesh.canonicalize(d, "class").decode(), jcs_text(d))

    def test_shape_errors(self) -> None:
        base = cdesc()
        table: List[Tuple[Any, ...]] = [
            ("the descriptor", base, None),
            ("no steward", with_(base, steward=DROP), "E_SCHEMA"),
            ("no keys", with_(base, keys=DROP), "E_SCHEMA"),
            ("no order", with_(base, order=DROP), "E_SCHEMA"),
            ("no methods", with_(base, methods=DROP), "E_SCHEMA"),
            ("another member", with_(base, note="x"), "E_SCHEMA"),
            ("not an object", [], "E_SCHEMA"),
            ("final false", with_(base, final=False), "E_SCHEMA"),
            ("final as a string", with_(base, final="true"), "E_SCHEMA"),
            ("an empty open", with_(base, final=True, open=[]), "E_SCHEMA"),
            ("an empty maps", with_(base, maps=[]), "E_SCHEMA"),
            ("an empty inverse", with_(base, inverse=[]), "E_SCHEMA"),
            ("an empty implements", with_(base, implements=[]), "E_SCHEMA"),
            ("an empty extent", with_(base, extent={}), "E_SCHEMA"),
            ("a steward with another member", with_(base, steward=dict(STEWARD, note="x")), "E_SCHEMA"),
            ("a steward without a process", with_(base, steward={"namespace": STEWARD["namespace"]}), "E_SCHEMA"),
            ("keys not an object", with_(base, keys=[]), "E_SCHEMA"),
            ("a key declaration with another member",
             with_(base, keys=dict(FX_KEYS, base={"type": "string", "key_normalisation": "none", "x": 1})), "E_SCHEMA"),
            ("a key declaration without a type", with_(base, keys=dict(FX_KEYS, base={})), "E_SCHEMA"),
            ("order not an array", with_(base, order="base"), "E_SCHEMA"),
            ("a method hash that is not a string", with_(base, methods={"rate": 5}), "E_SCHEMA"),
            ("open not an array", with_(base, final=True, open="rate"), "E_SCHEMA"),
            ("null parent", with_(base, parent=None), "E_SCHEMA"),
        ]
        check_table(self, table, class_code)

    def test_keys(self) -> None:
        def keyed(**keys: Any) -> Dict[str, Any]:
            return cdesc(keys, sorted(keys))

        table: List[Tuple[Any, ...]] = [
            ("32 keys", cdesc(many_keys(32)), None),
            ("33 keys", cdesc(many_keys(33)), "E_CANON_LIMIT"),
            ("the count comes before a key's errors", cdesc(dict(many_keys(33), k00={"type": "blob"})),
             "E_CANON_LIMIT"),
            ("a name that is not an argument name", keyed(Base={"type": "boolean"}), "E_CANON_ARG_NAME"),
            ("a reserved name", keyed(asof={"type": "boolean"}), "E_CANON_ARG_NAME"),
            ("a name with a dash", keyed(**{"a-b": {"type": "boolean"}}), "E_CANON_ARG_NAME"),
            ("a blob key", keyed(b={"type": "blob"}), "E_CANON_TYPE"),
            ("an unknown type", keyed(b={"type": "text"}), "E_CANON_TYPE"),
            ("a number key without a unit", keyed(n={"type": "number"}), "E_CANON_UNIT"),
            ("a number key with a bad unit", keyed(n={"type": "number", "unit": "furlongs"}), "E_CANON_UNIT"),
            ("a unit on a date key", keyed(d={"type": "date", "unit": "1"}), "E_CANON_UNIT"),
            ("a unit on a string key", keyed(s={"type": "string", "unit": "1", "key_normalisation": "none"}),
             "E_CANON_UNIT"),
            ("a string key without a normalisation", keyed(s={"type": "string"}), "E_CLASS_MEMBER"),
            ("a string key with an unknown rule", keyed(s={"type": "string", "key_normalisation": "UPPER"}),
             "E_CLASS_MEMBER"),
            ("a normalisation on a number key",
             keyed(n={"type": "number", "unit": "1", "key_normalisation": "none"}), "E_CLASS_MEMBER"),
            ("a normalisation on a date key", keyed(d={"type": "date", "key_normalisation": "none"}),
             "E_CLASS_MEMBER"),
            ("a normalisation on a boolean key", keyed(b={"type": "boolean", "key_normalisation": "none"}),
             "E_CLASS_MEMBER"),
            ("a class-typed key", keyed(c={"class": "iso.example.org/currency"}), None),
            ("a class-typed key with a bad class name", keyed(c={"class": "currency"}), "E_CANON_NAME"),
            ("keys in JCS order: a's type error first",
             keyed(a={"type": "blob"}, b={"type": "string"}), "E_CANON_TYPE"),
            ("keys in JCS order: a's missing rule first",
             keyed(a={"type": "string"}, b={"type": "blob"}), "E_CLASS_MEMBER"),
            ("a key's name before its declaration", keyed(A={"type": "blob"}), "E_CANON_ARG_NAME"),
        ]
        check_table(self, table, class_code)

    def test_order_methods_steward(self) -> None:
        table: List[Tuple[Any, ...]] = [
            ("order misses a key", cdesc(order=["base"]), "E_CANON_SET"),
            ("order repeats a key", cdesc(order=["base", "base", "quote"]), "E_CANON_SET"),
            ("order has a stranger", cdesc(order=["base", "quote", "date"]), "E_CANON_SET"),
            ("order in another order", cdesc(order=["quote", "base"]), None),
            ("a method name in capitals", cdesc(methods={"Rate": H_RATE}), "E_CANON_NAME"),
            ("a method name with a dash", cdesc(methods={"a-b": H_RATE}), "E_CANON_NAME"),
            ("a method hash in capitals", cdesc(methods={"rate": H_RATE.upper()}), "E_CANON_HEX"),
            ("a method hash too short", cdesc(methods={"rate": H_RATE[:-1]}), "E_CANON_HEX"),
            ("methods in JCS order: a name error first", cdesc(methods={"Bad": H_RATE, "good": "zz"}),
             "E_CANON_NAME"),
            ("methods in JCS order: a hash error first", cdesc(methods={"a1": "zz", "aA": H_RATE}), "E_CANON_HEX"),
            ("no methods at all", cdesc(methods={}), None),
            ("a steward namespace that is not a namespace",
             cdesc(steward={"namespace": "Rates.example.org", "process": STEWARD["process"]}), "E_CANON_NAME"),
            ("a steward namespace with a path", cdesc(steward={"namespace": "rates.example.org/classes",
                                                               "process": STEWARD["process"]}), None),
            ("a steward process over http", cdesc(steward={"namespace": STEWARD["namespace"],
                                                           "process": "http://rates.example.org/c"}), "E_CLASS_MEMBER"),
            ("a steward process with a space", cdesc(steward={"namespace": STEWARD["namespace"],
                                                              "process": "https://rates.example.org/a b"}),
             "E_CLASS_MEMBER"),
            ("a steward process of 513 characters",
             cdesc(steward={"namespace": STEWARD["namespace"], "process": "https://example.org/" + "x" * 493}),
             "E_CLASS_MEMBER"),
            ("a steward process of 512 characters",
             cdesc(steward={"namespace": STEWARD["namespace"], "process": "https://example.org/" + "x" * 492}), None),
        ]
        check_table(self, table, class_code)

    def test_optional_members(self) -> None:
        base = cdesc(methods={"rate": H_RATE, "by_base": "11" * 32, "fixing": "22" * 32})
        table: List[Tuple[Any, ...]] = [
            ("a parent", with_(base, parent="ab" * 32), None),
            ("a parent in capitals", with_(base, parent="AB" * 32), "E_CANON_HEX"),
            ("a parent too short", with_(base, parent="ab" * 31), "E_CANON_HEX"),
            ("final and open", with_(base, final=True, open=["fixing", "rate"]), None),
            ("final without open", with_(base, final=True), None),
            ("open without final", with_(base, open=["rate"]), "E_CLASS_MEMBER"),
            ("open naming no method", with_(base, final=True, open=["nothing"]), "E_CLASS_MEMBER"),
            ("open unsorted", with_(base, final=True, open=["rate", "fixing"]), "E_CANON_SET"),
            ("open repeated", with_(base, final=True, open=["rate", "rate"]), "E_CANON_SET"),
            ("maps", with_(base, maps=["https://example.org/a", "urn:isbn:1"]), None),
            ("maps without a scheme", with_(base, maps=["example.org/a"]), "E_CLASS_MEMBER"),
            ("maps with a space", with_(base, maps=["https://example.org/a b"]), "E_CLASS_MEMBER"),
            ("maps unsorted", with_(base, maps=["urn:isbn:1", "https://example.org/a"]), "E_CANON_SET"),
            ("maps repeated", with_(base, maps=["urn:isbn:1", "urn:isbn:1"]), "E_CANON_SET"),
            ("maps of 513 characters", with_(base, maps=["https://example.org/" + "x" * 493]), "E_CLASS_MEMBER"),
            ("an inverse with its method", with_(base, inverse=["base"]), None),
            ("an inverse without its method", with_(base, inverse=["quote"]), "E_CLASS_MEMBER"),
            ("an inverse unsorted", with_(base, inverse=["quote", "base"]), "E_CANON_SET"),
            ("a lookup", with_(base, lookup="fixing"), None),
            ("a lookup naming no method", with_(base, lookup="nothing"), "E_CLASS_MEMBER"),
            ("an extent with exists and keys", with_(base, extent={"exists": "33" * 32, "keys": "44" * 32}), None),
            ("an extent with exists only", with_(base, extent={"exists": "33" * 32}), None),
            ("an extent hash in capitals", with_(base, extent={"exists": "AB" * 32}), "E_CANON_HEX"),
            ("an extent with another member", with_(base, extent={"other": "33" * 32}), "E_SCHEMA"),
            ("implements", with_(base, implements=["11" * 32, "22" * 32]), None),
            ("implements unsorted", with_(base, implements=["22" * 32, "11" * 32]), "E_CANON_SET"),
            ("implements repeated", with_(base, implements=["11" * 32, "11" * 32]), "E_CANON_SET"),
            ("implements with a bad hash", with_(base, implements=["zz"]), "E_CANON_HEX"),
        ]
        check_table(self, table, class_code)

    def test_check_order(self) -> None:
        # 16.1: keys, order, methods, steward, parent, open, maps, inverse, lookup, extent, implements
        base = cdesc(methods={"rate": H_RATE, "by_base": "11" * 32})
        bad_key = dict(FX_KEYS, base={"type": "blob"})
        bad_steward = {"namespace": STEWARD["namespace"], "process": "http://x.example.org/c"}
        table: List[Tuple[Any, ...]] = [
            ("keys before order", with_(base, keys=bad_key, order=["base"]), "E_CANON_TYPE"),
            ("order before methods", with_(base, order=["base"], methods={"Rate": H_RATE}), "E_CANON_SET"),
            ("methods before the steward", with_(base, methods={"Rate": H_RATE}, steward=bad_steward), "E_CANON_NAME"),
            ("the steward before the parent", with_(base, steward=bad_steward, parent="zz"), "E_CLASS_MEMBER"),
            ("the parent before open", with_(base, parent="zz", open=["rate"]), "E_CANON_HEX"),
            ("open before maps", with_(base, final=True, open=["rate", "by_base"], maps=["no scheme"]), "E_CANON_SET"),
            ("maps before inverse", with_(base, maps=["no scheme"], inverse=["quote", "base"]), "E_CLASS_MEMBER"),
            ("inverse before lookup", with_(base, inverse=["quote", "base"], lookup="nothing"), "E_CANON_SET"),
            ("lookup before extent", with_(base, lookup="nothing", extent={"exists": "zz"}), "E_CLASS_MEMBER"),
            ("extent before implements", with_(base, extent={"exists": "zz"}, implements=["22" * 32, "11" * 32]),
             "E_CANON_HEX"),
            ("the structure before everything", with_(base, keys=bad_key, implements=[]), "E_SCHEMA"),
        ]
        check_table(self, table, class_code)

    def test_vectors_of_flattened_descriptors(self) -> None:
        # a class vector's `flattened` is a class descriptor (parent included) in its canonical form
        for v in vectors_of("class", True):
            with self.subTest(v["id"]):
                self.assertEqual(datumesh.canonicalize(v["flattened"], "class").decode(), v["flattened"])
                self.assertEqual(datumesh.class_hash(v["flattened"]), v["class_hash"])
                self.assertEqual(sha(v["flattened"].encode()), v["class_hash"])


def define(name: str, desc: Any, functions: Any = (), classes: Any = (), definer: str = "rates.example.org") -> Any:
    return datumesh.define_class(name, desc, functions=list(functions), classes=list(classes), definer=definer)


def define_code(*args: Any, **kwargs: Any) -> Optional[str]:
    return code_of(define, *args, **kwargs)


def lookup_fn(returns: Any = None, args: Optional[Dict[str, Any]] = None, order: Any = None) -> Dict[str, Any]:
    returns = {"type": "string", "classes": [FX]} if returns is None else returns
    return mfn({"label": s_arg()} if args is None else args, ["label"] if order is None else order, returns)


FIXING = mfn({"base": UP, "quote": UP, "fixing": s_arg()}, ["base", "quote", "fixing"], "date")
FIXING_STR = mfn({"base": UP, "quote": UP, "fixing": s_arg()}, ["base", "quote", "fixing"], "string")
RATE_B = mfn({"base": UP, "quote": UP, "date": DATE}, ["base", "quote", "date"])
RATE_B["code"]["body"] = "another stored table"  # the same signature, another function
P_PLAIN = cdesc()
P_FINAL = cdesc(final=True)
P_OPEN = cdesc(final=True, open=["rate"])
CALC = {"namespace": "calc.example.net", "process": "https://calc.example.net/classes"}
NDF = "calc.example.net/fx_ndf"


def child(of: Dict[str, Any], **extra: Any) -> Dict[str, Any]:
    """A subclass of ``of`` by calc.example.net: one key `fixing` and one method `fixing_date`."""
    d: Dict[str, Any] = {"keys": {"fixing": {"key_normalisation": "none", "type": "string"}}, "order": ["fixing"],
                         "methods": {"fixing_date": fhash(FIXING)}, "parent": datumesh.class_hash(of),
                         "steward": CALC}
    d.update(extra)
    return d


def define_child(parent: Dict[str, Any], **extra: Any) -> Optional[str]:
    return define_code(NDF, child(parent, **extra), [RATE, RATE2, RATE_B, FIXING], [parent], "calc.example.net")


class DefineClassTest(unittest.TestCase):
    """16.2: define with flattening, the class hash and the codes, in the order of 16.2."""

    def test_a_class_without_a_parent_is_its_own_flattened_descriptor(self) -> None:
        res = define(FX, P_PLAIN, [RATE])
        self.assertEqual(res.flattened, P_PLAIN)
        self.assertEqual(res.canonical.decode(), jcs_text(P_PLAIN))
        self.assertEqual(res.class_hash, sha(res.canonical))
        self.assertEqual(res.class_hash, datumesh.class_hash(P_PLAIN))

    def test_the_name_is_not_part_of_the_hash(self) -> None:
        a = define(FX, P_PLAIN, [RATE])
        b = define("rates.example.org/other/name", P_PLAIN, [RATE])
        self.assertEqual((a.class_hash, a.canonical), (b.class_hash, b.canonical))

    def test_input_forms_and_no_side_effects(self) -> None:
        functions, classes = [RATE, FIXING], [P_PLAIN]
        before = copy.deepcopy((P_PLAIN, functions, classes))
        a = define(NDF, child(P_PLAIN), functions, classes, "calc.example.net")
        self.assertEqual((P_PLAIN, functions, classes), before)
        # JSON text everywhere is the same as parsed values
        b = define(NDF, json.dumps(child(P_PLAIN), indent=1), [json.dumps(RATE), json.dumps(FIXING)],
                   [json.dumps(P_PLAIN)], "calc.example.net")
        self.assertEqual((a.class_hash, a.canonical), (b.class_hash, b.canonical))
        # the supplied functions and classes are found by their hash, in any order, with others among them
        c = define(NDF, child(P_PLAIN), [FIXING, RATE2, RATE], [P_FINAL, P_PLAIN], "calc.example.net")
        self.assertEqual(c.class_hash, a.class_hash)

    def test_flattening(self) -> None:
        # 16.2 step 3: keys of the parent and then the class's own; order the parent's followed by the class's own;
        # methods the parent's overlaid by the class's own; parent stays; the other members are the class's own
        res = define(NDF, child(P_PLAIN), [RATE, FIXING], [P_PLAIN], "calc.example.net")
        expected = {
            "keys": {"base": FX_KEYS["base"], "fixing": {"key_normalisation": "none", "type": "string"},
                     "quote": FX_KEYS["quote"]},
            "methods": {"fixing_date": fhash(FIXING), "rate": H_RATE},
            "order": ["base", "quote", "fixing"],
            "parent": datumesh.class_hash(P_PLAIN),
            "steward": CALC,
        }
        self.assertEqual(res.flattened, expected)
        self.assertEqual(res.canonical.decode(), jcs_text(expected))
        self.assertEqual(res.class_hash, sha(jcs_text(expected).encode()))
        # the flattened descriptor is itself a class descriptor
        self.assertEqual(datumesh.canonicalize(res.flattened, "class"), res.canonical)

    def test_flattening_the_other_members(self) -> None:
        # final, open, maps, inverse, lookup and extent are the class's own: the parent's are not inherited;
        # implements is the union of the parent's and the class's own, ascending
        area0, perimeter0 = mfn({}, [], NUM1), mfn({}, [], {"type": "number", "unit": "EUR"})
        area_fx = mfn({"base": UP, "quote": UP}, ["base", "quote"], NUM1)
        perimeter_fx = mfn({"base": UP, "quote": UP}, ["base", "quote"], {"type": "number", "unit": "EUR"})
        i1, i2 = cdesc({}, [], {"area": fhash(area0)}), cdesc({}, [], {"perimeter": fhash(perimeter0)})
        h1, h2 = datumesh.class_hash(i1), datumesh.class_hash(i2)
        parent = cdesc(methods={"rate": H_RATE, "area": fhash(area_fx), "perimeter": fhash(perimeter_fx)},
                       final=True, open=["rate"], maps=["urn:isbn:1"], implements=[h1])
        own = child(parent, maps=["https://example.org/a"], implements=[h2])
        own["methods"] = {}
        res = define(NDF, own, [RATE, area0, area_fx, perimeter0, perimeter_fx], [parent, i1, i2], "calc.example.net")
        self.assertNotIn("final", res.flattened)
        self.assertNotIn("open", res.flattened)
        self.assertEqual(res.flattened["maps"], ["https://example.org/a"])
        self.assertEqual(res.flattened["implements"], sorted([h1, h2]))
        self.assertEqual(res.flattened["parent"], datumesh.class_hash(parent))
        self.assertEqual(sorted(res.flattened["methods"]), ["area", "perimeter", "rate"])

    def test_override(self) -> None:
        # same signature, another function: the child's hash overlays the parent's
        own = child(P_PLAIN)
        own["methods"] = {"rate": fhash(RATE_B)}
        res = define(NDF, own, [RATE, RATE_B], [P_PLAIN], "calc.example.net")
        self.assertEqual(res.flattened["methods"], {"rate": fhash(RATE_B)})
        plain = define(NDF, child(P_PLAIN), [RATE, FIXING], [P_PLAIN], "calc.example.net")
        self.assertNotEqual(res.class_hash, plain.class_hash)

    def test_override_must_keep_the_signature(self) -> None:
        other_unit = RATE2
        other_arg = mfn({"base": UP, "quote": UP, "date": {"type": "instant", "valid": True}},
                        ["base", "quote", "date"])
        other_return = mfn({"base": UP, "quote": UP, "date": DATE}, ["base", "quote", "date"], "string")
        extra_arg = mfn({"base": UP, "quote": UP, "date": DATE, "x": s_arg()}, ["base", "quote", "date", "x"])
        for label, fn in (("a unit", other_unit), ("an argument type", other_arg), ("the return type", other_return),
                          ("another argument", extra_arg)):
            with self.subTest(label):
                own = child(P_PLAIN)
                own["methods"] = {"rate": fhash(fn)}
                self.assertEqual(define_code(NDF, own, [RATE, fn], [P_PLAIN], "calc.example.net"), "E_CLASS_OVERRIDE")

    def test_final_and_open(self) -> None:
        def own(parent: Dict[str, Any], fn: Dict[str, Any]) -> Optional[str]:
            d = child(parent)
            d["methods"] = {"rate": fhash(fn)}
            return define_code(NDF, d, [RATE, fn], [parent], "calc.example.net")

        self.assertEqual(own(P_FINAL, RATE_B), "E_CLASS_FINAL")  # not open
        self.assertIsNone(own(P_OPEN, RATE_B))  # open
        self.assertEqual(own(P_OPEN, RATE2), "E_CLASS_OVERRIDE")  # open, but the signature is kept
        self.assertEqual(own(P_FINAL, RATE2), "E_CLASS_FINAL")  # final is checked before the signature
        self.assertIsNone(define_child(P_FINAL))  # a subclass of a final class adds methods
        self.assertIsNone(define_child(P_PLAIN))

    def test_error_codes_in_order(self) -> None:
        funcs = [RATE, RATE2, FIXING]
        bad = child(P_PLAIN, note="x")  # E_SCHEMA by 16.1
        table: List[Tuple[Any, ...]] = [
            ("the class name", "Calc.example.net/fx", child(P_PLAIN), funcs, [P_PLAIN], "evil.example.com",
             "E_CANON_NAME"),
            ("the name before the owner", "bad", bad, funcs, [P_PLAIN], "evil.example.com", "E_CANON_NAME"),
            ("another namespace defines", NDF, child(P_PLAIN), funcs, [P_PLAIN], "evil.example.com", "E_CLASS_OWNER"),
            ("the owner before the descriptor", NDF, bad, funcs, [P_PLAIN], "evil.example.com", "E_CLASS_OWNER"),
            ("a namespace with a path owns what is under it", "calc.example.net/sub/fx", child(P_PLAIN), funcs,
             [P_PLAIN], "calc.example.net", None),
            ("a namespace owns not what is beside it", "calc.example.net/fx", child(P_PLAIN), funcs, [P_PLAIN],
             "calc.example.net/sub", "E_CLASS_OWNER"),
            ("the descriptor before the parent", NDF, child(P_PLAIN, note="x", parent="ab" * 32), funcs, [],
             "calc.example.net", "E_SCHEMA"),
            ("an unknown parent", NDF, child(P_PLAIN, parent="ab" * 32), funcs, [P_PLAIN], "calc.example.net",
             "E_CLASS_PARENT"),
            ("a parent that is not given", NDF, child(P_PLAIN), funcs, [], "calc.example.net", "E_CLASS_PARENT"),
            ("a key declared again", NDF,
             child(P_PLAIN, keys={"base": FX_KEYS["base"]}, order=["base"]), funcs, [P_PLAIN], "calc.example.net",
             "E_CLASS_INHERIT"),
            ("the parent before inheritance", NDF,
             child(P_PLAIN, keys={"base": FX_KEYS["base"]}, order=["base"], parent="ab" * 32), funcs, [P_PLAIN],
             "calc.example.net", "E_CLASS_PARENT"),
            ("inheritance before the methods", NDF,
             child(P_PLAIN, keys={"base": FX_KEYS["base"]}, order=["base"], methods={"x": "ab" * 32}), funcs,
             [P_PLAIN], "calc.example.net", "E_CLASS_INHERIT"),
            ("overrides before the methods", NDF, child(P_PLAIN, methods={"rate": "ab" * 32}), funcs, [P_PLAIN],
             "calc.example.net", "E_CLASS_METHOD"),
            ("the flattened descriptor before the methods", NDF,
             child(P_PLAIN, keys=many_keys(31), order=sorted(many_keys(31)), methods={"x": "ab" * 32}), funcs,
             [P_PLAIN], "calc.example.net", "E_CANON_LIMIT"),
        ]
        for row in table:
            label, name, desc, functions, classes, definer, expected = row
            with self.subTest(label):
                self.assertEqual(define_code(name, desc, functions, classes, definer), expected)

    def test_a_class_name_is_a_full_name(self) -> None:
        for name in ("fx_pair", "rates.example.org", "rates.example.org/", "rates.example.org/Fx", ""):
            with self.subTest(name):
                self.assertEqual(define_code(name, P_PLAIN, [RATE]), "E_CANON_NAME")

    def test_methods(self) -> None:
        # 16.2 step 6: each method hash has a descriptor with `order`, whose first arguments are the class keys in
        # class order, each declaring its key; for a string key exactly the key's key_normalisation
        d_ = {"type": "date", "valid": True}
        table: List[Tuple[Any, ...]] = [
            ("the keys first", mfn({"base": UP, "quote": UP, "date": d_}, ["base", "quote", "date"]), None),
            ("only the keys", mfn({"base": UP, "quote": UP}, ["base", "quote"]), None),
            ("more arguments after", mfn({"base": UP, "quote": UP, "a": s_arg(), "b": d_}, ["base", "quote", "a", "b"]),
             None),
            ("without order", fdesc({"base": UP, "quote": UP}, NUM1), "E_CLASS_METHOD"),
            ("the keys in another order", mfn({"base": UP, "quote": UP}, ["quote", "base"]), "E_CLASS_METHOD"),
            ("a key not first", mfn({"base": UP, "quote": UP, "date": d_}, ["date", "base", "quote"]),
             "E_CLASS_METHOD"),
            ("a key missing", mfn({"base": UP}, ["base"]), "E_CLASS_METHOD"),
            ("a key of another type", mfn({"base": d_, "quote": UP}, ["base", "quote"]), "E_CLASS_METHOD"),
            ("a key without its rule", mfn({"base": s_arg(), "quote": UP}, ["base", "quote"]), "E_CLASS_METHOD"),
            ("a key under another rule",
             mfn({"base": s_arg(key_normalisation="nfc_strict"), "quote": UP}, ["base", "quote"]), "E_CLASS_METHOD"),
        ]
        for label, fn, expected in table:
            with self.subTest(label):
                self.assertEqual(define_code(FX, cdesc(methods={"rate": fhash(fn)}), [fn]), expected)
        with self.subTest("a function that is not given"):
            self.assertEqual(define_code(FX, P_PLAIN, []), "E_CLASS_METHOD")

    def test_method_normalisation_matches_the_key(self) -> None:
        # 16.2 step 6 (D92): exactly the key's key_normalisation, an absent member meaning none
        keys_none = {"k": {"key_normalisation": "none", "type": "string"}}
        keys_nfc = {"k": {"key_normalisation": "nfc_strict", "type": "string"}}
        cases = [
            ("none key, ruleless argument", keys_none, s_arg(), None),
            ("none key, an argument with a rule", keys_none, s_arg(key_normalisation="upper_ascii"), "E_CLASS_METHOD"),
            ("nfc key, ruleless argument", keys_nfc, s_arg(), "E_CLASS_METHOD"),
            ("nfc key, the same rule", keys_nfc, s_arg(key_normalisation="nfc_strict"), None),
            ("nfc key, another rule", keys_nfc, s_arg(key_normalisation="upper_ascii"), "E_CLASS_METHOD"),
        ]
        for label, keys, arg, expected in cases:
            with self.subTest(label):
                fn = mfn({"k": arg}, ["k"])
                desc = cdesc(keys, ["k"], {"m": fhash(fn)})
                self.assertEqual(define_code(FX, desc, [fn]), expected)

    def test_numbers_and_class_typed_keys(self) -> None:
        eur = {"type": "number", "unit": "EUR"}
        cases = [
            ("a number key", {"n": eur}, {"n": {"type": "number", "unit": "EUR", "valid": False}}, None),
            ("a number key with another unit", {"n": eur}, {"n": {"type": "number", "unit": "USD", "valid": False}},
             "E_CLASS_METHOD"),
            ("a number key given as a string", {"n": eur}, {"n": s_arg()}, "E_CLASS_METHOD"),
            ("a date key", {"d": {"type": "date"}}, {"d": {"type": "date", "valid": False}}, None),
            ("a date key given as an instant", {"d": {"type": "date"}}, {"d": {"type": "instant", "valid": False}},
             "E_CLASS_METHOD"),
            ("a class-typed key", {"c": {"class": CLASS_A}}, {"c": s_arg(classes=[CLASS_A])}, None),
            ("a class-typed key given as a plain string", {"c": {"class": CLASS_A}}, {"c": s_arg()}, "E_CLASS_METHOD"),
            ("a class-typed key of another class", {"c": {"class": CLASS_A}}, {"c": s_arg(classes=[CLASS_B])},
             "E_CLASS_METHOD"),
            ("a class-typed key of two classes", {"c": {"class": CLASS_A}}, {"c": s_arg(classes=[CLASS_A, CLASS_B])},
             "E_CLASS_METHOD"),
        ]
        for label, keys, args, expected in cases:
            with self.subTest(label):
                fn = mfn(args, ["n" if "n" in keys else sorted(keys)[0]])
                desc = cdesc(keys, sorted(keys), {"m": fhash(fn)})
                self.assertEqual(define_code(FX, desc, [fn]), expected)

    def test_a_subclass_methods_take_the_keys_the_parent_had(self) -> None:
        # 16.2 step 6: a method that a parent declared takes the keys the parent had, a prefix of the class order
        res = define(NDF, child(P_PLAIN), [RATE, FIXING], [P_PLAIN], "calc.example.net")
        self.assertEqual(res.flattened["order"], ["base", "quote", "fixing"])
        # but a method the child declares takes all of the keys
        two_keys = mfn({"base": UP, "quote": UP}, ["base", "quote"], {"type": "date"})
        own = child(P_PLAIN)
        own["methods"] = {"fixing_date": fhash(two_keys)}
        self.assertEqual(define_code(NDF, own, [RATE, two_keys], [P_PLAIN], "calc.example.net"), "E_CLASS_METHOD")

    def test_methods_in_order_of_their_names(self) -> None:
        # a lookup method breaks E_CLASS_MEMBER, a missing function E_CLASS_METHOD; the first in JCS order of names
        bad_lookup = lookup_fn({"type": "string", "classes": [CLASS_A]})
        for lookup_name, other_name, expected in (("aa", "zz", "E_CLASS_MEMBER"), ("zz", "aa", "E_CLASS_METHOD")):
            with self.subTest(lookup_name):
                desc = cdesc(methods={lookup_name: fhash(bad_lookup), other_name: "ab" * 32}, lookup=lookup_name)
                self.assertEqual(define_code(FX, desc, [bad_lookup]), expected)

    def test_lookup(self) -> None:
        # 16.1, 16.2 step 6 (D93): one string argument `label`, order ["label"], returns a key of this class;
        # exempt from taking the class keys first
        good = lookup_fn()
        res = define(FX, cdesc(methods={"named": fhash(good), "rate": H_RATE}, lookup="named"), [good, RATE])
        self.assertEqual(res.flattened["lookup"], "named")
        cases = [
            ("a key of another class", lookup_fn({"type": "string", "classes": [CLASS_A]})),
            ("a key of two classes", lookup_fn({"type": "string", "classes": [FX, CLASS_A]})),
            ("a plain string", lookup_fn("string")),
            ("a number", lookup_fn(NUM1)),
            ("two arguments", lookup_fn(args={"label": s_arg(), "x": s_arg()}, order=["label", "x"])),
            ("another argument name", lookup_fn(args={"name": s_arg()}, order=["name"])),
            ("a number argument", lookup_fn(args={"label": UNIT1})),
            ("a valid-time argument", lookup_fn(args={"label": s_arg(valid=True)})),
            ("an argument of classes", lookup_fn(args={"label": s_arg(classes=[FX])})),
            ("no order", fdesc({"label": s_arg()}, {"type": "string", "classes": [FX]})),
            ("the class keys first", mfn({"base": UP, "quote": UP, "label": s_arg()}, ["base", "quote", "label"],
                                         {"type": "string", "classes": [FX]})),
        ]
        for label, fn in cases:
            with self.subTest(label):
                desc = cdesc(methods={"named": fhash(fn)}, lookup="named")
                self.assertEqual(define_code(FX, desc, [fn]), "E_CLASS_MEMBER")
        # the label may carry a key normalisation
        ruled = lookup_fn(args={"label": s_arg(key_normalisation="nfc_strict")})
        self.assertIsNotNone(define(FX, cdesc(methods={"named": fhash(ruled)}, lookup="named"), [ruled]))

    def test_same_as_and_inverse(self) -> None:
        # 16.2 step 6: same_as returns a key of another class; a by_<attribute> method returns a key of this class
        other = mfn({"base": UP, "quote": UP}, ["base", "quote"], {"type": "string", "classes": [CLASS_A]})
        same = mfn({"base": UP, "quote": UP}, ["base", "quote"], {"type": "string", "classes": [FX]})
        number = mfn({"base": UP, "quote": UP}, ["base", "quote"])
        self.assertIsNotNone(define(FX, cdesc(methods={"same_as": fhash(other)}), [other]))
        self.assertEqual(define_code(FX, cdesc(methods={"same_as": fhash(same)}), [same]), "E_CLASS_METHOD")
        self.assertEqual(define_code(FX, cdesc(methods={"same_as": fhash(number)}), [number]), "E_CLASS_METHOD")
        self.assertIsNotNone(define(FX, cdesc(methods={"by_isin": fhash(same)}, inverse=["isin"]), [same]))
        self.assertEqual(define_code(FX, cdesc(methods={"by_isin": fhash(other)}, inverse=["isin"]), [other]),
                         "E_CLASS_METHOD")
        self.assertEqual(define_code(FX, cdesc(methods={"by_isin": fhash(number)}, inverse=["isin"]), [number]),
                         "E_CLASS_METHOD")

    def test_extent(self) -> None:
        # 16.1, 16.2 step 7: exists and keys take exactly the class keys, in order, and return a boolean
        exists = mfn({"base": UP, "quote": UP}, ["base", "quote"], "boolean")
        wrong_return = mfn({"base": UP, "quote": UP}, ["base", "quote"], NUM1)
        wrong_args = mfn({"base": UP}, ["base"], "boolean")
        extra_arg = mfn({"base": UP, "quote": UP, "date": DATE}, ["base", "quote", "date"], "boolean")
        for key in ("exists", "keys"):
            with self.subTest(key):
                self.assertIsNotNone(define(FX, cdesc(extent={key: fhash(exists)}), [RATE, exists]))
        self.assertIsNotNone(define(FX, cdesc(extent={"exists": fhash(exists), "keys": fhash(exists)}), [RATE, exists]))
        for label, fn in (("a return that is not boolean", wrong_return), ("fewer arguments", wrong_args),
                          ("more arguments", extra_arg)):
            with self.subTest(label):
                self.assertEqual(define_code(FX, cdesc(extent={"exists": fhash(fn)}), [RATE, fn]), "E_CLASS_MEMBER")
        with self.subTest("a function not given"):
            self.assertEqual(define_code(FX, cdesc(extent={"exists": "ab" * 32}), [RATE]), "E_CLASS_MEMBER")

    def test_interfaces(self) -> None:
        # 16.2 step 8: an interface is a keyless class; the class has each of its methods with that signature
        # once the class keys are taken away. Define needs the interface's method functions too.
        area = mfn({}, [], NUM1)
        area_fx = mfn({"base": UP, "quote": UP}, ["base", "quote"], NUM1)
        area_string = mfn({"base": UP, "quote": UP}, ["base", "quote"], "string")
        area_arg = mfn({"base": UP, "quote": UP, "x": s_arg()}, ["base", "quote", "x"], NUM1)
        iface = cdesc({}, [], {"area": fhash(area)})
        ih = datumesh.class_hash(iface)
        self.assertEqual(define("rates.example.org/shape", iface, [area]).flattened, iface)
        ok = define(FX, cdesc(methods={"area": fhash(area_fx)}, implements=[ih]), [area, area_fx], [iface])
        self.assertEqual(ok.flattened["implements"], [ih])
        keyed = datumesh.class_hash(P_PLAIN)
        table: List[Tuple[Any, ...]] = [
            ("a missing method", cdesc(implements=[ih]), [area, RATE], [iface], "E_CLASS_INTERFACE"),
            ("another return", cdesc(methods={"area": fhash(area_string)}, implements=[ih]), [area, area_string],
             [iface], "E_CLASS_INTERFACE"),
            ("another remaining argument", cdesc(methods={"area": fhash(area_arg)}, implements=[ih]),
             [area, area_arg], [iface], "E_CLASS_INTERFACE"),
            ("an interface that is not known", cdesc(methods={"area": fhash(area_fx)}, implements=[ih]),
             [area, area_fx], [], "E_CLASS_INTERFACE"),
            ("a keyed class is no interface", cdesc(methods={"area": fhash(area_fx)}, implements=[keyed]),
             [area, area_fx], [P_PLAIN], "E_CLASS_INTERFACE"),
            ("a method error comes before the interface check", cdesc(methods={"area": "ab" * 32}, implements=[ih]),
             [area], [iface], "E_CLASS_METHOD"),
        ]
        for label, desc, functions, classes, expected in table:
            with self.subTest(label):
                self.assertEqual(define_code(FX, desc, functions, classes), expected)

    def test_the_vectors_through_define_class(self) -> None:
        for v in vectors_of("class"):
            with self.subTest(v["id"]):
                env = v["env"]
                args = (v["name"], v["input"])
                kwargs = dict(functions=env["functions"], classes=env["classes"], definer=env["definer"])
                if v["valid"]:
                    res = datumesh.define_class(*args, **kwargs)
                    self.assertEqual(res.canonical.decode(), v["flattened"])
                    self.assertEqual(res.class_hash, v["class_hash"])
                    self.assertEqual(json.loads(v["flattened"]), res.flattened)
                else:
                    self.assertEqual(code_of(datumesh.define_class, *args, **kwargs), v["error"])


# ---------------------------------------------------------------------------------------------------------------
# 6. Key normalisation (16.4)

#: (rule, text, canonical?). Every rule but `none` rejects the empty string and a value that is not NFC.
NORMALISATION: List[Tuple[str, str, bool]] = [
    ("none", "anything at all", True), ("none", "", True), ("none", "ä", True),
    # upper_ascii: printable ASCII U+0021 to U+007E and no lowercase a-z
    ("upper_ascii", "EUR", True), ("upper_ascii", "1M", True), ("upper_ascii", "XAMS:ASML", True),
    ("upper_ascii", "E.R", True), ("upper_ascii", "!~`{", True), ("upper_ascii", "A", True),
    ("upper_ascii", "eur", False), ("upper_ascii", "Eur", False), ("upper_ascii", "EUr", False),
    ("upper_ascii", "E R", False), ("upper_ascii", " EUR", False), ("upper_ascii", "", False),
    ("upper_ascii", "É", False), ("upper_ascii", "E\tR", False), ("upper_ascii", "E\x7fR", False),
    ("upper_ascii", "Ë", False), ("upper_ascii", "E R", False),
    # nfc_strict: no format character, line or paragraph separator, space other than U+0020, no leading,
    # trailing or repeated U+0020
    ("nfc_strict", "a b", True), ("nfc_strict", "x", True), ("nfc_strict", "Ünï", True),
    ("nfc_strict", "a b c", True),
    ("nfc_strict", "", False), ("nfc_strict", "a  b", False), ("nfc_strict", " a", False),
    ("nfc_strict", "a ", False), ("nfc_strict", " ", False), ("nfc_strict", "a b", False),
    ("nfc_strict", "a　b", False), ("nfc_strict", "a b", False), ("nfc_strict", "a‍b", False),
    ("nfc_strict", "a​b", False), ("nfc_strict", "a﻿b", False), ("nfc_strict", "a­b", False),
    ("nfc_strict", "a b", False), ("nfc_strict", "a b", False), ("nfc_strict", "a\tb", False),
    ("nfc_strict", "a\nb", False), ("nfc_strict", "é", False),
    # arabic_skeleton: no Arabic mark U+0610-U+061A, U+064B-U+065F, U+0670, U+06D6-U+06DC, U+06DF-U+06E8,
    # U+06EA-U+06ED, and no tatweel U+0640
    ("arabic_skeleton", "بسم ٱلله", True),
    ("arabic_skeleton", "ي", True), ("arabic_skeleton", "٠", True), ("arabic_skeleton", "؛", True),
    ("arabic_skeleton", "؏", True), ("arabic_skeleton", "۝۞", True),
    ("arabic_skeleton", "۩", True), ("arabic_skeleton", "ۮ", True), ("arabic_skeleton", "abc", True),
    ("arabic_skeleton", "", False), ("arabic_skeleton", "ä", False),
    ("arabic_skeleton", "ـ", False), ("arabic_skeleton", "بـ", False),
    ("arabic_skeleton", "ؐ", False), ("arabic_skeleton", "ؚ", False),
    ("arabic_skeleton", "ً", False), ("arabic_skeleton", "ْ", False), ("arabic_skeleton", "ٟ", False),
    ("arabic_skeleton", "ٰ", False), ("arabic_skeleton", "ۖ", False), ("arabic_skeleton", "ۜ", False),
    ("arabic_skeleton", "۟", False), ("arabic_skeleton", "ۨ", False), ("arabic_skeleton", "۪", False),
    ("arabic_skeleton", "ۭ", False),
    # hebrew_consonantal: no point or accent U+0591-U+05C7 except maqaf U+05BE, paseq U+05C0, sof pasuq
    # U+05C3 and nun hafukha U+05C6
    ("hebrew_consonantal", "בראשית", True),
    ("hebrew_consonantal", "א־ב", True), ("hebrew_consonantal", "א׀", True),
    ("hebrew_consonantal", "א׃", True), ("hebrew_consonantal", "א׆", True),
    ("hebrew_consonantal", "", False), ("hebrew_consonantal", "ä", False),
    ("hebrew_consonantal", "בְ", False), ("hebrew_consonantal", "בּ", False),
    ("hebrew_consonantal", "בׁ", False), ("hebrew_consonantal", "בׂ", False),
    ("hebrew_consonantal", "בׇ", False), ("hebrew_consonantal", "ב֑", False),
    ("hebrew_consonantal", "ב֯", False), ("hebrew_consonantal", "בֿ", False),
    ("hebrew_consonantal", "בׄ", False), ("hebrew_consonantal", "בׅ", False),
    # greek_unaccented: no combining mark U+0300-U+036F in its NFD form
    ("greek_unaccented", "λογος", True), ("greek_unaccented", "Ω", True),
    ("greek_unaccented", "abc", True),
    ("greek_unaccented", "", False), ("greek_unaccented", "λόγος", False),
    ("greek_unaccented", "ά", False), ("greek_unaccented", "ϊ", False),
    ("greek_unaccented", "ὁ", False), ("greek_unaccented", "ᾳ", False),
    # label_fold (spec-0.7.0, K8): a value is its own folding
    ("label_fold", "apple", True), ("label_fold", "green apple", True), ("label_fold", "strasse", True),
    ("label_fold", "Apple", False), ("label_fold", "green  apple", False), ("label_fold", " apple", False),
    ("label_fold", "stra\u00dfe", False), ("label_fold", "", False),
    ("greek_unaccented", "é", False), ("greek_unaccented", "ά", False),
    ("greek_unaccented", "ä", False), ("greek_unaccented", "ᾳ", False),
]

# 6d5633e (16.4, JS-2 RS-d PY-5): a key value is first a string value by 3.5, under every rule, so a control
# character or a value that is not NFC is E_CANON_STRING, never E_KEY_NORMALISATION. These twelve rows of the
# table above expected E_KEY_NORMALISATION (or, for `none`, success) and are now in CANON_STRING_ROWS.
_NOT_STRINGS = {("none", "ä"), ("upper_ascii", "E\tR"), ("upper_ascii", "E\x7fR"), ("upper_ascii", "Ë"),
                ("nfc_strict", "a\tb"), ("nfc_strict", "a\nb"), ("nfc_strict", "é"),
                ("arabic_skeleton", "ä"), ("hebrew_consonantal", "ä"),
                ("greek_unaccented", "ά"), ("greek_unaccented", "ä"),
                ("greek_unaccented", "ᾳ")}
CANON_STRING_ROWS = [r for r in NORMALISATION if (r[0], r[1]) in _NOT_STRINGS]
NORMALISATION = [r for r in NORMALISATION if (r[0], r[1]) not in _NOT_STRINGS]
assert len(CANON_STRING_ROWS) == 12


class KeyNormalisationTest(unittest.TestCase):
    """16.4: a pure check of a value under each rule of the closed list; rejected, never repaired."""

    def test_rules(self) -> None:
        for rule, text, canonical in NORMALISATION:
            with self.subTest(rule=rule, text=text, canonical=canonical):
                if canonical:
                    self.assertIsNone(datumesh.check_key_normalisation(rule, text))
                else:
                    with self.assertRaises(datumesh.DatumeshError) as cm:
                        datumesh.check_key_normalisation(rule, text)
                    self.assertEqual(cm.exception.code, "E_KEY_NORMALISATION")

    def test_every_rule_but_none_rejects_the_empty_string_and_non_nfc(self) -> None:
        # 6d5633e: the empty string is canonical under `none` and E_KEY_NORMALISATION under every other rule; a
        # value that is not NFC is E_CANON_STRING under every rule, `none` included (3.5 comes first)
        for rule in datumesh.KEY_NORMALISATIONS:
            with self.subTest(rule=rule, text=""):
                self.assertEqual(code_of(datumesh.check_key_normalisation, rule, ""),
                                 None if rule == "none" else "E_KEY_NORMALISATION")
            with self.subTest(rule=rule, text="NFD"):
                self.assertEqual(code_of(datumesh.check_key_normalisation, rule, "a\u0308"), "E_CANON_STRING")

    def test_the_rules_are_covered(self) -> None:
        self.assertEqual({r for r, _, _ in NORMALISATION}, set(datumesh.KEY_NORMALISATIONS))

    def test_not_repaired(self) -> None:
        # the check returns nothing to use: a value is canonical or it is rejected
        self.assertIsNone(datumesh.check_key_normalisation("upper_ascii", "EUR"))
        with self.assertRaises(datumesh.DatumeshError) as cm:
            datumesh.check_key_normalisation("upper_ascii", "eur")
        self.assertIsInstance(cm.exception, ValueError)

    def test_the_caller_errors(self) -> None:
        # an unknown rule, and arguments of the wrong type, are misuse of the function, not E_* codes
        for rule in ("lower_ascii", "UPPER_ASCII", "", "upper-ascii"):
            with self.subTest(rule):
                with self.assertRaises(ValueError) as cm:
                    datumesh.check_key_normalisation(rule, "EUR")
                self.assertNotIsInstance(cm.exception, datumesh.DatumeshError)
        with self.assertRaises(TypeError):
            datumesh.check_key_normalisation("upper_ascii", b"EUR")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            datumesh.check_key_normalisation(None, "EUR")  # type: ignore[arg-type]

    def test_the_vectors(self) -> None:
        for v in vectors_of("normalisation"):
            with self.subTest(v["id"]):
                self.assertEqual(code_of(datumesh.check_key_normalisation, v["rule"], v["text"]),
                                 None if v["valid"] else v["error"])


# ---------------------------------------------------------------------------------------------------------------
# 7. Object keys (16.5)

KEY_VERSE = 'scripture.example.org/verse(book:"Gen",chapter:1,corpus:"tanakh",verse:1)'
VERSE_HASH = "da35ace3d0349fedaf8d749bd6c372a9ad95bdb8b918b91f08e91d5721a2a2e6"
J = "a.example.org/k"

#: (label, key encoding, expected code or None)
KEY_CASES: List[Tuple[str, str, Optional[str]]] = [
    ("no keys", J + "()", None),
    ("a class with a path", "a.example.org/x/y(a:1)", None),
    ("names in code point order, not numeric", J + "(a10:1,a2:2)", None),
    ("an empty string", J + '(s:"")', None),
    ("a string that looks like a number", J + '(a:"1")', None),
    ("a quote doubled", J + '(s:"say ""hi""")', None),
    ("a nested object", J + "(b:a.example.org/j(x:1))", None),
    ("a nested object and a boolean", J + "(b:a.example.org/j(x:1),c:true)", None),
    ("a quoted encoding is a string", J + '(b:"a.example.org/j(x:1)")', None),
    ("a fraction", J + "(a:0.5)", None),
    ("a negative number", J + "(a:-1)", None),
    # spec-0.5.0 6d5633e (16.5): the encoding is at most 1024 bytes as a whole
    ("an encoding of exactly 1024 bytes", J + '(s:"' + "x" * (1024 - len(J + '(s:"")')) + '")', None),
    ("a string of 1024 bytes: the encoding is longer", J + '(s:"' + "x" * 1024 + '")', "E_KEY_ENCODING"),
    ("a string of 1024 bytes in two-byte characters", J + '(s:"' + "é" * 512 + '")', "E_KEY_ENCODING"),
    ("names descending", J + "(z:1,a:2)", "E_KEY_ENCODING"),
    ("names not numeric", J + "(a2:1,a10:2)", "E_KEY_ENCODING"),
    ("a name twice", J + "(a:1,a:1)", "E_KEY_ENCODING"),
    ("an unquoted string", J + "(s:EUR)", "E_KEY_ENCODING"),
    ("a bare class name", 'currency(code:"EUR")', "E_KEY_ENCODING"),
    ("a host without a class", 'a.example.org(a:1)', "E_KEY_ENCODING"),
    ("a class in capitals", "a.example.org/K(a:1)", "E_KEY_ENCODING"),
    ("a host in capitals", "A.example.org/k(a:1)", "E_KEY_ENCODING"),
    ("a name in capitals", J + "(A:1)", "E_KEY_ENCODING"),
    ("a name with a dash", J + "(a-b:1)", "E_KEY_ENCODING"),
    ("a space after the colon", J + "(a: 1)", "E_KEY_ENCODING"),
    ("a space after the comma", J + "(a:1, b:2)", "E_KEY_ENCODING"),
    ("a trailing comma", J + "(a:1,)", "E_KEY_ENCODING"),
    ("a trailing space", J + "(a:1) ", "E_KEY_ENCODING"),
    ("text after it", J + "(a:1)x", "E_KEY_ENCODING"),
    ("no parentheses", J, "E_KEY_ENCODING"),
    ("unclosed", J + "(a:1", "E_KEY_ENCODING"),
    ("empty", "", "E_KEY_ENCODING"),
    ("a number with a leading zero", J + "(a:01)", "E_KEY_ENCODING"),
    ("a number with a trailing zero", J + "(a:1.50)", "E_KEY_ENCODING"),
    ("a number as 1.0", J + "(a:1.0)", "E_KEY_ENCODING"),
    ("minus zero", J + "(a:-0)", "E_KEY_ENCODING"),
    ("an exponent", J + "(a:1e3)", "E_KEY_ENCODING"),
    ("a plus sign", J + "(a:+1)", "E_KEY_ENCODING"),
    ("a boolean in capitals", J + "(a:True)", "E_KEY_ENCODING"),
    ("a date that is not a day", J + "(d:2024-02-30)", "E_KEY_ENCODING"),
    ("an instant without fractions", J + "(i:2024-03-15T16:00:00Z)", "E_KEY_ENCODING"),
    ("a string that is not NFC", J + '(s:"é")', "E_KEY_ENCODING"),
    ("a string with a control character", J + '(s:"a\tb")', "E_KEY_ENCODING"),
    ("a lone quote in a string", J + '(s:"a"b")', "E_KEY_ENCODING"),
    ("an unterminated string", J + '(s:"ab)', "E_KEY_ENCODING"),
    ("single quotes", J + "(s:'ab')", "E_KEY_ENCODING"),
    ("a string of 1025 bytes", J + '(s:"' + "x" * 1025 + '")', "E_KEY_ENCODING"),
]


def number_key(n: str) -> Dict[str, Any]:
    return {"type": "number", "value": n}


class ObjectKeyTest(unittest.TestCase):
    """16.5: parse and format the key encoding, the object JSON, the object id and the short id."""

    def test_parse(self) -> None:
        self.assertEqual(datumesh.parse_key(J + "()"), {"class": J, "keys": {}})
        decoded = datumesh.parse_key('a.example.org/k(b:true,d:2024-03-15,i:2024-03-15T16:00:00.000000Z,n:-1.5,'
                                     's:"say ""hi""")')
        self.assertEqual(decoded, {"class": J, "keys": {
            "b": {"type": "boolean", "value": True}, "d": {"type": "date", "value": "2024-03-15"},
            "i": {"type": "instant", "value": "2024-03-15T16:00:00.000000Z"}, "n": number_key("-1.5"),
            "s": {"type": "string", "value": 'say "hi"'}}})
        nested = datumesh.parse_key('rates.example.org/fx_pair(base:iso.example.org/currency(code:"EUR"),quote:'
                                    'iso.example.org/currency(code:"USD"))')
        self.assertEqual(nested["keys"]["base"], {"class": "iso.example.org/currency",
                                                  "keys": {"code": {"type": "string", "value": "EUR"}}})
        self.assertEqual(list(nested["keys"]), ["base", "quote"])

    def test_cases(self) -> None:
        check_table(self, [(label, text, expected) for label, text, expected in KEY_CASES],
                    lambda text: code_of(datumesh.parse_key, text))

    def test_the_key_text_is_a_string(self) -> None:
        with self.assertRaises(TypeError):
            datumesh.parse_key(b"a.example.org/k()")  # type: ignore[arg-type]

    def test_format_is_the_inverse(self) -> None:
        for label, text, expected in KEY_CASES:
            if expected is None:
                with self.subTest(label):
                    self.assertEqual(datumesh.format_key(datumesh.parse_key(text)), text)
        for v in vectors_of("key", True):
            with self.subTest(v["id"]):
                self.assertEqual(datumesh.format_key(v["decoded"]), v["input"])

    def test_format_orders_the_names(self) -> None:
        decoded = {"class": J, "keys": {"b": number_key("2"), "a": number_key("1")}}
        self.assertEqual(datumesh.format_key(decoded), J + "(a:1,b:2)")
        nested = {"class": J, "keys": {"z": {"class": "a.example.org/j",
                                              "keys": {"y": number_key("2"), "x": number_key("1")}},
                                       "a": {"type": "string", "value": 'q"q'}}}
        self.assertEqual(datumesh.format_key(nested), J + '(a:"q""q",z:a.example.org/j(x:1,y:2))')
        self.assertEqual(datumesh.format_key({"class": J, "keys": {}}), J + "()")

    def test_parse_does_not_share_state(self) -> None:
        a = datumesh.parse_key(J + "(a:1)")
        a["keys"]["a"]["value"] = "2"
        self.assertEqual(datumesh.parse_key(J + "(a:1)")["keys"]["a"]["value"], "1")

    def test_object_json_and_id(self) -> None:
        obj = json.loads(vector("describe/object")["input"])
        expected = jcs_text({"class": "scripture.example.org/verse", "class_hash": VERSE_HASH, "keys": {
            "book": {"type": "string", "value": "Gen"}, "chapter": number_key("1"),
            "corpus": {"type": "string", "value": "tanakh"}, "verse": number_key("1")}})
        self.assertEqual(datumesh.object_json(KEY_VERSE, VERSE_HASH).decode(), expected)
        self.assertEqual(datumesh.object_id(KEY_VERSE, VERSE_HASH), sha(expected.encode()))
        self.assertEqual(datumesh.object_id(KEY_VERSE, VERSE_HASH), obj["object_id"])
        # the same object given as its decoded key
        self.assertEqual(datumesh.object_json(datumesh.parse_key(KEY_VERSE), VERSE_HASH).decode(), expected)
        self.assertEqual(datumesh.object_id(datumesh.parse_key(KEY_VERSE), VERSE_HASH), obj["object_id"])
        self.assertEqual(json.loads(expected)["keys"], obj["object"]["keys"])

    def test_the_class_hash_is_part_of_the_object(self) -> None:
        other = "ab" * 32
        self.assertNotEqual(datumesh.object_id(KEY_VERSE, VERSE_HASH), datumesh.object_id(KEY_VERSE, other))
        for bad in (VERSE_HASH.upper(), VERSE_HASH[:-1], "", "x" * 64):
            with self.subTest(bad):
                self.assertEqual(code_of(datumesh.object_id, KEY_VERSE, bad), "E_CANON_HEX")
        self.assertEqual(code_of(datumesh.object_json, KEY_VERSE + "x", VERSE_HASH), "E_KEY_ENCODING")

    def test_short_id(self) -> None:
        oid = datumesh.object_id(KEY_VERSE, VERSE_HASH)
        self.assertEqual(datumesh.short_id(oid), "23185273656a")
        self.assertEqual(datumesh.short_id("0123456789abcdef" * 4), "0123456789ab")
        # the short id of a cell is the first 12 digits of its cell id
        cell_id = vector("envelope/ok-primary")["request"]["cell_id"]
        self.assertEqual(datumesh.short_id(cell_id), cell_id[:12])
        for bad in (oid.upper(), oid[:-1], oid + "0", "", "g" * 64, "23185273656a"):
            with self.subTest(bad):
                self.assertEqual(code_of(datumesh.short_id, bad), "E_CANON_HEX")
        with self.assertRaises(TypeError):
            datumesh.short_id(None)  # type: ignore[arg-type]

    def test_the_vectors(self) -> None:
        for v in vectors_of("key"):
            with self.subTest(v["id"]):
                if v["valid"]:
                    self.assertEqual(datumesh.parse_key(v["input"]), v["decoded"])
                else:
                    self.assertEqual(code_of(datumesh.parse_key, v["input"]), v["error"])


# ---------------------------------------------------------------------------------------------------------------
# 8. describe (16.8)

DESCRIBE_CLASS = vector("describe/class")
DESCRIBE_OBJECT = vector("describe/object")
HELD: Dict[str, Any] = DESCRIBE_CLASS["classes"]  # the class descriptors the caller holds, by name
VERSE = "scripture.example.org/verse"


def describe_code(answer: Any, held: Any = None) -> str:
    text = answer if isinstance(answer, (str, bytes)) else json.dumps(answer)
    res = datumesh.check_describe(text, HELD if held is None else held)
    return str(res.code)


def class_answer() -> Dict[str, Any]:
    out: Dict[str, Any] = json.loads(DESCRIBE_CLASS["input"])
    return out


def object_answer() -> Dict[str, Any]:
    out: Dict[str, Any] = json.loads(DESCRIBE_OBJECT["input"])
    return out


def mutated(answer: Dict[str, Any], path: Tuple[Any, ...], value: Any = DROP) -> Dict[str, Any]:
    out = copy.deepcopy(answer)
    node: Any = out
    for p in path[:-1]:
        node = node[p]
    if value is DROP:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return out


def refresh(answer: Dict[str, Any]) -> Dict[str, Any]:
    """An object answer whose ids and call form follow from its `object` member again (so that a change to the
    object is the only fault in it)."""
    out = copy.deepcopy(answer)
    obj = out["object"]
    if isinstance(obj, dict) and isinstance(obj.get("keys"), dict) and isinstance(obj.get("class"), str):
        out["object_id"] = sha(jcs_text(obj).encode())
        out["short_id"] = out["object_id"][:12]
        keys = obj["keys"]

        def literal(v: Any) -> str:
            if not isinstance(v, dict):
                return json.dumps(v)
            return json.dumps(v["value"]) if v.get("type") == "string" else str(v.get("value"))

        out["call"] = obj["class"] + "(" + ", ".join(f"{k}: {literal(v)}" for k, v in sorted(keys.items())) + ")"
    return out


class DescribeTest(unittest.TestCase):
    """16.8: check a describe answer for a class and for an object against what the caller holds."""

    def test_a_class_answer(self) -> None:
        res = datumesh.check_describe(DESCRIBE_CLASS["input"], HELD)
        self.assertIsInstance(res, datumesh.DescribeResult)
        self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "class"))
        ans = class_answer()
        self.assertEqual(ans["class_hash"], datumesh.class_hash(HELD[ans["class"]]))
        self.assertEqual(sorted(ans["methods"]), sorted(HELD[ans["class"]]["methods"]))

    def test_an_object_answer(self) -> None:
        res = datumesh.check_describe(DESCRIBE_OBJECT["input"], HELD)
        self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "object"))

    def test_input_forms(self) -> None:
        for v in (DESCRIBE_CLASS, DESCRIBE_OBJECT):
            for form in (v["input"], v["input"].encode(), json.loads(v["input"])):
                self.assertTrue(datumesh.check_describe(form, HELD).ok)
        # the held descriptors may be JSON text
        held = {name: json.dumps(d) for name, d in HELD.items()}
        self.assertTrue(datumesh.check_describe(DESCRIBE_CLASS["input"], held).ok)

    def test_a_failure_reports_e_describe(self) -> None:
        res = datumesh.check_describe(json.dumps(mutated(class_answer(), ("kind",), "klass")), HELD)
        self.assertEqual((res.ok, res.code, res.kind), (False, "E_DESCRIBE", None))
        self.assertTrue(res.detail)

    def test_the_shape_of_an_answer(self) -> None:
        table: List[Tuple[Any, ...]] = [
            ("not JSON", "{", "E_PARSE_JSON"),
            ("duplicate members", '{"kind":"class","kind":"class"}', "E_PARSE_DUPLICATE_KEY"),
            ("an array", "[]", "E_DESCRIBE"),
            ("null", "null", "E_DESCRIBE"),
            ("an empty object", "{}", "E_DESCRIBE"),
            ("another kind", mutated(class_answer(), ("kind",), "klass"), "E_DESCRIBE"),
            ("kind object with a class answer's members", mutated(class_answer(), ("kind",), "object"), "E_DESCRIBE"),
            ("no kind", mutated(class_answer(), ("kind",)), "E_DESCRIBE"),
            ("a kind that is not a string", mutated(class_answer(), ("kind",), 1), "E_DESCRIBE"),
        ]
        check_table(self, table, describe_code)

    def test_a_class_answer_exactly(self) -> None:
        a = class_answer()
        method = next(iter(a["methods"]))
        table: List[Tuple[Any, ...]] = [
            ("another member", dict(a, note="x"), "E_DESCRIBE"),
            ("no class", mutated(a, ("class",)), "E_DESCRIBE"),
            ("no class_hash", mutated(a, ("class_hash",)), "E_DESCRIBE"),
            ("no descriptor", mutated(a, ("descriptor",)), "E_DESCRIBE"),
            ("no methods", mutated(a, ("methods",)), "E_DESCRIBE"),
            ("a class that is not a name", mutated(a, ("class",), "fx_pair"), "E_DESCRIBE"),
            ("a class hash that is not the descriptor's", mutated(a, ("class_hash",), "ab" * 32), "E_DESCRIBE"),
            ("a class hash in capitals", mutated(a, ("class_hash",), a["class_hash"].upper()), "E_DESCRIBE"),
            ("a class hash of another class", mutated(a, ("class_hash",), datumesh.class_hash(HELD[VERSE])),
             "E_DESCRIBE"),
            ("a descriptor that is not the class's", mutated(a, ("descriptor", "order"), ["quote", "base"]),
             "E_DESCRIBE"),
            ("a descriptor that is not a descriptor", mutated(a, ("descriptor",), {}), "E_DESCRIBE"),
            ("a method more than the descriptor's", mutated(a, ("methods", "extra"), a["methods"][method]),
             "E_DESCRIBE"),
            ("a method fewer than the descriptor's", mutated(a, ("methods", method)), "E_DESCRIBE"),
            ("a method with no fn", mutated(a, ("methods", method, "fn")), "E_DESCRIBE"),
            ("a method with no fn_hash", mutated(a, ("methods", method, "fn_hash")), "E_DESCRIBE"),
            ("a method with no args", mutated(a, ("methods", method, "args")), "E_DESCRIBE"),
            ("a method with no returns", mutated(a, ("methods", method, "returns")), "E_DESCRIBE"),
            ("a method with another member", mutated(a, ("methods", method, "note"), "x"), "E_DESCRIBE"),
            ("a method fn that is not <class>/<method>",
             mutated(a, ("methods", method, "fn"), "rates.example.org/fx_pair/other"), "E_DESCRIBE"),
            ("a method fn_hash that is not the descriptor's", mutated(a, ("methods", method, "fn_hash"), "ab" * 32),
             "E_DESCRIBE"),
            ("a method fn_hash in capitals",
             mutated(a, ("methods", method, "fn_hash"), a["methods"][method]["fn_hash"].upper()), "E_DESCRIBE"),
            ("a description that is not a string", mutated(a, ("methods", method, "description"), 5), "E_DESCRIBE"),
            ("a description of 1025 bytes", mutated(a, ("methods", method, "description"), "x" * 1025), "E_DESCRIBE"),
            ("a description of 1024 bytes", mutated(a, ("methods", method, "description"), "x" * 1024), None),
            ("a description of 1025 bytes in 513 letters",
             mutated(a, ("methods", method, "description"), "é" * 513), "E_DESCRIBE"),
            ("methods not an object", mutated(a, ("methods",), []), "E_DESCRIBE"),
        ]
        check_table(self, table, lambda ans: None if describe_code(ans) == "OK" else describe_code(ans))

    def test_a_class_held_is_found_by_its_hash(self) -> None:
        # a caller that holds nothing for the class checks what the answer says by itself
        a, o = class_answer(), object_answer()
        self.assertEqual(describe_code(a, {}), "OK")
        self.assertEqual(describe_code(mutated(a, ("class_hash",), "ab" * 32), {}), "E_DESCRIBE")
        self.assertEqual(describe_code(o, {}), "OK")
        self.assertEqual(describe_code(mutated(o, ("object_id",), "ab" * 32), {}), "E_DESCRIBE")
        # classes of other names and hashes do no harm
        other = {"x.example.org/y": HELD[VERSE]}
        self.assertEqual(describe_code(a, other), "OK")

    def test_an_object_answer_exactly(self) -> None:
        a = object_answer()
        table: List[Tuple[Any, ...]] = [
            ("another member", dict(a, note="x"), "E_DESCRIBE"),
            ("no object", mutated(a, ("object",)), "E_DESCRIBE"),
            ("no object_id", mutated(a, ("object_id",)), "E_DESCRIBE"),
            ("no short_id", mutated(a, ("short_id",)), "E_DESCRIBE"),
            ("no call", mutated(a, ("call",)), "E_DESCRIBE"),
            ("no methods", mutated(a, ("methods",)), "E_DESCRIBE"),
            ("no same_as", mutated(a, ("same_as",)), None),
            ("a short id of 11 digits", mutated(a, ("short_id",), a["object_id"][:11]), "E_DESCRIBE"),
            ("a short id of 13 digits", mutated(a, ("short_id",), a["object_id"][:13]), "E_DESCRIBE"),
            ("a short id that is not the id's", mutated(a, ("short_id",), "0" * 12), "E_DESCRIBE"),
            ("a short id in capitals", mutated(a, ("short_id",), a["short_id"].upper()), "E_DESCRIBE"),
            ("an object id that is not the object's", mutated(a, ("object_id",), "ab" * 32), "E_DESCRIBE"),
            ("an object id that is not hex", mutated(a, ("object_id",), "x" * 64), "E_DESCRIBE"),
            ("an object id and its short id changed together",
             dict(a, object_id="ab" * 32, short_id="ab" * 6), "E_DESCRIBE"),
            ("an object that is not an object", mutated(a, ("object",), "x"), "E_DESCRIBE"),
            ("an object with another member", refresh(mutated(a, ("object", "note"), "x")), "E_DESCRIBE"),
            ("an object with no class_hash", refresh(mutated(a, ("object", "class_hash"))), "E_DESCRIBE"),
            ("an object with a class_hash that is not hex", refresh(mutated(a, ("object", "class_hash"), "x")),
             "E_DESCRIBE"),
            ("an object with a key fewer", refresh(mutated(a, ("object", "keys", "verse"))), "E_DESCRIBE"),
            ("an object with a key more",
             refresh(mutated(a, ("object", "keys", "extra"), {"type": "string", "value": "x"})), "E_DESCRIBE"),
            ("an object with a key that is not a typed scalar",
             refresh(mutated(a, ("object", "keys", "verse"), "1")), "E_DESCRIBE"),
            ("an object that is the answer's own, refreshed", refresh(a), None),
            ("a call that is not the object's", mutated(
                a, ("call",), 'scripture.example.org/verse(book: "Gen", chapter: 1, corpus: "tanakh", verse: 2)'),
             "E_DESCRIBE"),
            ("a call with its keys in another order", mutated(
                a, ("call",), 'scripture.example.org/verse(corpus: "tanakh", book: "Gen", chapter: 1, verse: 1)'),
             "E_DESCRIBE"),
            ("a call as the key encoding", mutated(a, ("call",), KEY_VERSE), "E_DESCRIBE"),
            ("methods unsorted", mutated(a, ("methods",), ["next", "consonantal", "text"]), "E_DESCRIBE"),
            ("a method fewer", mutated(a, ("methods",), ["consonantal", "text"]), "E_DESCRIBE"),
            ("a method that is not the class's", mutated(a, ("methods",), ["consonantal", "next", "other", "text"]),
             "E_DESCRIBE"),
            ("methods repeated", mutated(a, ("methods",), ["consonantal", "next", "next", "text"]), "E_DESCRIBE"),
            ("same_as that is not an object key", mutated(a, ("same_as",), ["not a key"]), "E_DESCRIBE"),
            ("same_as not an array", mutated(a, ("same_as",), "bible.example.org/passage(osis:\"Gen.1.1\")"),
             "E_DESCRIBE"),
            ("same_as empty", mutated(a, ("same_as",), []), "E_DESCRIBE"),
        ]
        check_table(self, table, lambda ans: None if describe_code(ans) == "OK" else describe_code(ans))

    def test_objects_against_the_class_held(self) -> None:
        # 16.8: with the class descriptor at hand, the keys and methods are the class's
        name, h = "rates.example.org/fx_pair", datumesh.class_hash(HELD["rates.example.org/fx_pair"])
        methods = sorted(HELD[name]["methods"])

        def literal(v: Dict[str, Any]) -> str:
            return json.dumps(v["value"]) if v["type"] == "string" else str(v["value"])

        def answer(key: str, class_hash: str = h, **changes: Any) -> Dict[str, Any]:
            """A describe answer for the object, consistent in itself: its ids and its call form follow."""
            oid = datumesh.object_id(key, class_hash)
            keys = datumesh.parse_key(key)["keys"]
            call = name + "(" + ", ".join(f"{k}: {literal(keys[k])}" for k in sorted(keys)) + ")"
            ans = {"kind": "object", "object": json.loads(datumesh.object_json(key, class_hash)), "object_id": oid,
                   "short_id": oid[:12], "call": call, "methods": methods}
            ans.update(changes)
            return ans

        self.assertEqual(describe_code(answer(name + '(base:"EUR",quote:"USD")')), "OK")
        table: List[Tuple[Any, ...]] = [
            ("a key fewer", answer(name + '(base:"EUR")'), "E_DESCRIBE"),
            ("a key more", answer(name + '(base:"EUR",extra:1,quote:"USD")'), "E_DESCRIBE"),
            ("a key of another name", answer(name + '(base:"EUR",quot:"USD")'), "E_DESCRIBE"),
            ("methods of another class", answer(name + '(base:"EUR",quote:"USD")', methods=["next", "text"]),
             "E_DESCRIBE"),
        ]
        check_table(self, table, describe_code)
        # nothing to compare with when the class is not held
        self.assertEqual(describe_code(answer(name + '(base:"EUR")'), {}), "OK")

    def test_the_vectors(self) -> None:
        for v in vectors_of("describe"):
            with self.subTest(v["id"]):
                res = datumesh.check_describe(v["input"], v.get("classes") or {}, v.get("functions"))  # functions: 6d5633e
                if v["valid"]:
                    self.assertEqual((res.ok, res.code), (True, "OK"))
                else:
                    self.assertEqual((res.ok, res.code, res.kind), (False, v["error"], None))


# ---------------------------------------------------------------------------------------------------------------
# 9. define (2.5): E_UNROOTED_INPUT

def dfn(inputs: List[str]) -> Dict[str, Any]:
    return {"code": {"body": "", "lang": "expr"}, "inputs": inputs,
            "signature": {"args": {}, "returns": {"type": "number", "unit": "1"}}}


def define_fn_code(name: str, desc: Any) -> Optional[str]:
    return code_of(datumesh.check_define, name, desc)


class DefineFunctionTest(unittest.TestCase):
    """2.5: a rooted function may not read an unrooted one; define's code, never a verification result."""

    def test_the_result(self) -> None:
        d = dfn(["rates.example.org/fx_rate"])
        res = datumesh.check_define("calc.example.net/convert", d)
        self.assertIsInstance(res, datumesh.FunctionDefinition)
        self.assertEqual(res.canonical, datumesh.canonicalize(d, "function"))
        self.assertEqual(res.fn_hash, datumesh.function_hash(d))
        self.assertEqual(res.fn_hash, sha(res.canonical))
        # JSON text is parsed strictly
        self.assertEqual(datumesh.check_define("calc.example.net/convert", json.dumps(d)).fn_hash, res.fn_hash)
        self.assertEqual(code_of(datumesh.check_define, "calc.example.net/convert", '{"a":1,"a":2}'),
                         "E_PARSE_DUPLICATE_KEY")

    def test_rooted_and_unrooted(self) -> None:
        rooted, unrooted = "calc.example.net/total", "local.invalid/total"
        table: List[Tuple[Any, ...]] = [
            ("rooted reads rooted", rooted, ["rates.example.org/fx_rate"], None),
            ("rooted reads nothing", rooted, [], None),
            ("rooted reads unrooted", rooted, ["local.invalid/fx"], "E_UNROOTED_INPUT"),
            ("rooted reads unrooted, by a path", rooted, ["local.invalid/notes/fx"], "E_UNROOTED_INPUT"),
            ("rooted reads unrooted, by a subdomain", rooted, ["agent-7.local.invalid/notes/fx"], "E_UNROOTED_INPUT"),
            ("rooted reads a deep unrooted host", rooted, ["a.b.c.local.invalid/f"], "E_UNROOTED_INPUT"),
            ("the first of several", rooted, ["agent-7.local.invalid/notes/fx", "rates.example.org/fx_rate"],
             "E_UNROOTED_INPUT"),
            ("the last of several", rooted, ["rates.example.org/fx_rate", "zz.local.invalid/f"], "E_UNROOTED_INPUT"),
            ("unrooted reads rooted", unrooted, ["rates.example.org/fx_rate"], None),
            ("unrooted reads unrooted", unrooted, ["local.invalid/notes/fx"], None),
            ("unrooted reads both", unrooted, ["local.invalid/notes/fx", "rates.example.org/fx_rate"], None),
            ("unrooted by a subdomain reads both", "agent-7.local.invalid/total",
             ["local.invalid/f", "rates.example.org/f"], None),
            ("a name that merely contains invalid", "invalid.example.org/total", ["rates.example.org/f"], None),
            ("an input that merely contains invalid", rooted, ["invalid.example.org/f"], None),
            ("an input function named invalid", rooted, ["rates.example.org/invalid"], None),
            ("an input host ending in invalid.org", rooted, ["local.invalid.org/f"], None),
            ("a path segment called invalid", rooted, ["rates.example.org/invalid/f"], None),
        ]
        check_table(self, table, lambda name, inputs: define_fn_code(name, dfn(inputs)))

    def test_checks_in_order(self) -> None:
        # the vectors' order: the name (2.3), the descriptor (section 7), then 2.5's rule
        table: List[Tuple[Any, ...]] = [
            ("a name that is not a full name", "total", dfn(["local.invalid/f"]), "E_CANON_NAME"),
            ("a name in capitals", "Calc.example.net/total", dfn(["local.invalid/f"]), "E_CANON_NAME"),
            ("a name with no host", "/total", dfn([]), "E_CANON_NAME"),
            ("unrooted: invalid alone is no name", "invalid/total", dfn([]), "E_CANON_NAME"),
            ("unrooted: LOCAL.INVALID is no name", "LOCAL.INVALID/total", dfn([]), "E_CANON_NAME"),
            ("the name before the descriptor", "total", dfn(["z.example/b", "a.example/b"]), "E_CANON_NAME"),
            ("unsorted inputs before the rule", "calc.example.net/total", dfn(["z.example/b", "local.invalid/a"]),
             "E_CANON_SET"),
            ("repeated inputs before the rule", "calc.example.net/total", dfn(["local.invalid/a", "local.invalid/a"]),
             "E_CANON_SET"),
            ("an alias is no name", "calc.example.net/total", dfn(["@fx"]), "E_CANON_NAME"),
            ("an input that is no name", "calc.example.net/total", dfn(["LOCAL.INVALID/f"]), "E_CANON_NAME"),
            ("a descriptor of another shape", "calc.example.net/total", {"inputs": []}, "E_SCHEMA"),
            ("a unit error before the rule", "calc.example.net/total",
             dict(dfn(["local.invalid/f"]), signature={"args": {}, "returns": "number"}), "E_CANON_UNIT"),
            ("the rule last", "calc.example.net/total", dfn(["local.invalid/f"]), "E_UNROOTED_INPUT"),
        ]
        check_table(self, table, define_fn_code)

    def test_an_input_the_function_is_itself(self) -> None:
        # a name under an unrooted namespace reading itself is allowed as far as 2.5 goes
        self.assertIsNone(define_fn_code("local.invalid/total", dfn(["local.invalid/total"])))

    def test_the_vectors(self) -> None:
        for v in vectors_of("define"):
            with self.subTest(v["id"]):
                if v["valid"]:
                    res = datumesh.check_define(v["name"], v["input"])
                    self.assertEqual(res.canonical.decode(), v["canonical"])
                    self.assertEqual(res.fn_hash, v["sha256"])
                else:
                    self.assertEqual(define_fn_code(v["name"], v["input"]), v["error"])

    def test_unrooted_input_is_not_a_verification_or_read_code(self) -> None:
        self.assertIn("E_UNROOTED_INPUT", datumesh.ERROR_CODES)
        self.assertEqual(env_code({"outcome": "error", "error": "E_UNROOTED_INPUT"}, 500), "E_ENVELOPE")


# ---------------------------------------------------------------------------------------------------------------
# The new vector kinds through the API, and the public names

class VectorsThroughTheApiTest(unittest.TestCase):
    def test_counts(self) -> None:
        # every vector of the five new kinds is in a test above; the totals of the library's kinds, spec-0.6.1 included
        for kind, n in (("class", 52), ("normalisation", 41), ("key", 17), ("describe", 156), ("define", 35)):  # describe: 24 + 22 of spec-0.6.0 + 19 of spec-0.6.1 + 78 of the classes round and the 0.7 round (8ca67ea) + 13 of spec-0.7.1 (0edfd28); class + 2, normalisation + 17
            self.assertEqual(len(vectors_of(kind)), n, kind)

    def test_loopback_mesh_vectors(self) -> None:
        for v in vectors_of("mesh"):
            if "unrooted" in v["id"] or "rooted-http" in v["id"] or "describe" in v["id"]:
                with self.subTest(v["id"]):
                    env = v["env"]
                    res = datumesh.resolve_mesh(v["host"], (200, env["keys"]["https"]["body"]),
                                                (200, env["mesh"]["https"]["body"]))
                    self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))

    def test_new_envelope_vectors(self) -> None:
        n = 0
        for v in vectors_of("envelope"):
            if "spec-0.5.0" in v["description"]:
                n += 1
                with self.subTest(v["id"]):
                    res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
                    self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))
        self.assertEqual(n, 25)


class ApiSurfaceTest(unittest.TestCase):
    def test_version(self) -> None:
        self.assertEqual(datumesh.__version__, "0.7.0")  # spec-0.6.2 bumped it (0.6.1 before)
        self.assertEqual(datumesh.SPEC_VERSION, "spec-0.7.0")

    def test_public_names(self) -> None:
        names = ("DescribeResult", "FunctionDefinition", "ClassDefinition", "KEY_NORMALISATIONS", "RESOLUTION_KINDS",
                 "check_define", "check_describe", "check_key_normalisation", "class_hash", "define_class",
                 "format_key", "object_id", "object_json", "parse_key", "short_id")
        for name in names:
            with self.subTest(name):
                self.assertIn(name, datumesh.__all__)
                self.assertTrue(hasattr(datumesh, name))

    def test_old_names_are_kept(self) -> None:
        for name in ("canonicalize", "verify", "check_envelope", "check_batch", "resolve_mesh", "is_unrooted",
                     "inherit_licence", "check_entitlement", "function_hash", "keys_from_response"):
            self.assertIn(name, datumesh.__all__)

    def test_licence_vectors_new_in_0_5_0(self) -> None:
        # 8.5 arguments are checked (the invalid licence vectors), and R and its inputs verified (entitlement)
        for vid, code in (("invalid/licence-bad-fn", "E_CANON_NAME"), ("invalid/licence-bad-issued", "E_CANON_INSTANT"),
                          ("invalid/licence-malformed-licence", "E_CANON_LICENCE")):
            v = vector(vid)
            with self.subTest(vid):
                self.assertEqual(v["error"], code)
                self.assertEqual(code_of(datumesh.inherit_licence, v["licences"], v.get("declarations"), v["fn"],
                                         v["issued"], v["mesh_licence"]), code)


if __name__ == "__main__":
    unittest.main()
