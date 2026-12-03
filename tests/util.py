"""Shared helpers for the test suite."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
from typing import Any, Dict, List

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec"
VECTORS = SPEC / "vectors"
FIXTURES = ROOT / "tests" / "fixtures"

try:
    import datumesh  # noqa: F401
except ImportError:  # source checkout without installation
    sys.path.insert(0, str(ROOT / "src"))
    import datumesh  # noqa: F401


def load_vectors() -> List[Dict[str, Any]]:
    files = sorted(VECTORS.glob("*/*.json"))
    if not files:
        raise RuntimeError("no vectors found: check out the spec submodule (git submodule update --init)")
    return [json.loads(f.read_text(encoding="utf-8")) for f in files]


#: Vector kinds for formula evaluators, not for verifier libraries (CONTRACT-0.4.0-libs item 9, SPEC 11 and
#: 15): the runner skips them.
FORMULA_KINDS = ("formula", "formula-eval", "excel", "decimal", "call")  # call: spec-0.4.2

#: spec-0.7.1 (SPEC 11, 9.10; CONTRACT-spec-0.7.1 S7, F2.6): the kinds of a host of plain files are checked by the
#: reference checker tools/files.py, not by verifier libraries: a verifier verifies given receipts and resolves no
#: names (every receipt in these vectors is still verified by this library: test_spec_0_7_1.NewVectorReceiptsTest).
FILES_KINDS = ("files", "files-bindings", "files-versions", "files-members", "catalog", "asof-pick")
#: spec-0.7.1 (S8, 5.6): the body of the reference mesh's convenience routes (E_KEY_NOT_HELD), checked by
#: tools/files.py; carried by no protocol envelope, so not a verifier library's check.
CONVENIENCE_KINDS = ("key-not-held",)
#: Every kind the runner skips, each with its reason in the runner's SKIP_REASONS.
SKIPPED_KINDS = FORMULA_KINDS + FILES_KINDS + CONVENIENCE_KINDS


def verifier_vectors() -> List[Dict[str, Any]]:
    """Every vector a verifier library runs: all but the skipped kinds (formula evaluator, files host and
    convenience-route kinds)."""
    return [v for v in load_vectors() if v["kind"] not in SKIPPED_KINDS]


def vectors_of(kind: str, valid: Any = None) -> List[Dict[str, Any]]:
    return [v for v in load_vectors() if v["kind"] == kind and (valid is None or v["valid"] == valid)]


def runner():
    """The conformance runner module, tools/run_vectors.py."""
    spec = importlib.util.spec_from_file_location("run_vectors", ROOT / "tools" / "run_vectors.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def env_keys(keys: Dict[str, Any]) -> list:
    """A receipt vector's ``keys`` (an env per host) as KeysResults."""
    out = []
    for host, env in keys.items():
        https = env.get("https") or {}
        status = https.get("status")
        out.append(datumesh.keys_from_response(host, None if status == "error" else status, https.get("body")))
    return out


#: Output fields per vector kind (SPEC.md section 11).
OUTPUTS = {
    "jcs": ["canonical", "sha256"],
    "scalar": ["canonical", "sha256"],
    "cell": ["canonical", "sha256"],
    "ref": ["canonical", "sha256"],
    "function": ["canonical", "sha256"],
    "uri": ["object", "canonical", "sha256", "https"],
    "keyid": ["key_id"],
    # keys: declarations (spec-0.4.3) only when the document has them
    "keys": ["key_ids", "declarations"],
    "receipt": ["canonical", "sha256", "sig", "level"],
    "unit": ["unit"],
    # envelope: outcome, and trust and receipt_hash only when the envelope carries a receipt
    # envelope: trust and receipt_hash when there is a receipt; results for a slice page (spec-0.4.2)
    "envelope": ["outcome", "trust", "receipt_hash", "results"],
    # batch (spec-0.4.2): results for a 200 batch, outcome for a refusal
    "batch": ["results", "outcome"],
    # slice (spec-0.4.0): members_hash and entry only for a manifest
    "slice": ["canonical", "sha256", "slice_id", "members_hash", "entry"],
    # mesh (spec-0.4.1): bindings and endpoints, carried by the valid vectors since 3f79313 (DEF-48); the
    # derivation from the mesh document by SPEC 9.6's rule is checked against them
    "mesh": ["bindings", "endpoints"],
    # licence and entitlement (spec-0.4.3): every vector is valid; licence may be null (a refusal)
    "licence": ["licence", "reason"],
    "entitlement": ["entitled", "reason"],
    # spec-0.5.0 (SPEC 11): class: the flattened descriptor's canonical text and its hash; normalisation and
    # describe: no output (a valid vector passes, an invalid one has the code); key: the decoded object key;
    # define: the descriptor's canonical text and function hash
    "class": ["flattened", "class_hash"],
    "normalisation": [],
    "key": ["decoded", "object", "object_id", "class_hash"],  # object and object_id when the vector has a class_hash (6d5633e); class_hash echoed, as the reference's output form has it
    "describe": [],
    "find-result": [],  # the classes round (C2): no output
    "define": ["canonical", "sha256"],
}

#: The known endpoints of SPEC 9.6.
MESH_ENDPOINTS = ("blob", "cell", "cells", "descriptor", "explain", "find", "jobs", "manifest", "receipt", "slice",
                  "verify", "versions", "describe", "whatif")  # versions: spec-0.4.2; describe: spec-0.5.0; whatif: 0.6.0


def mesh_outputs(v: Dict[str, Any]) -> Dict[str, Any]:
    doc = json.loads(v["env"]["mesh"]["https"]["body"])
    derived = {"bindings": doc["bindings"],
               "endpoints": {k: x for k, x in doc["endpoints"].items() if k in MESH_ENDPOINTS}}
    if v["valid"]:
        assert {"bindings": v["bindings"], "endpoints": v["endpoints"]} == derived, v["id"]
    return derived


def expected_output(v: Dict[str, Any]) -> Dict[str, Any]:
    exp: Dict[str, Any] = {"id": v["id"], "error": v.get("error")}
    if v["valid"] and v["kind"] == "mesh":
        exp.update(mesh_outputs(v))
        return exp
    if v["valid"]:
        for k in OUTPUTS[v["kind"]]:
            if v["kind"] == "envelope" and k != "outcome" and k not in v:
                continue
            if v["kind"] in ("batch", "keys", "key") and k not in v:
                continue
            if v["kind"] == "slice" and k in ("members_hash", "entry") and k not in v:
                continue
            exp[k] = v[k]
        if v["kind"] == "receipt" and "blob_hex" in v:
            # SPEC 11: "blob_checked (true) when blob_hex is given". The vector files carry it since
            # spec commit 1400247 (DEFECTS.md DEF-35); the rule is the fallback.
            exp["blob_checked"] = v.get("blob_checked", True)
        if v["kind"] == "receipt" and "code" in v:
            # SPEC 11: a code reported with success, E_EVAL_UNAVAILABLE (spec-0.3.0) or
            # E_INPUT_SUPERSEDED (spec-0.4.0).
            exp["code"] = v["code"]
    return exp


def runner_output(v: Dict[str, Any]) -> Dict[str, Any]:
    """What the runner writes for a vector: the expected output, or for a skipped kind (formula evaluator kinds,
    and since spec-0.7.1 the files host and convenience-route kinds) the skip line (the kind is not for verifier
    libraries)."""
    if v["kind"] in SKIPPED_KINDS:
        return {"id": v["id"], "error": None, "skipped": v["kind"]}
    return expected_output(v)


def recompute_of(v: Dict[str, Any]) -> Any:
    """A receipt vector's ``recompute`` as ``verify`` takes it, or None.

    In a vector, ``descriptor`` is always a JSON value (SPEC 11, spec-0.3.0): a JSON string is a
    string value, never text to parse. ``verify`` parses a str as JSON text, so a string value is
    passed as its JSON text. Every other value (``null`` included) is passed as it is; an absent
    member stays absent (the descriptor is unavailable), and so does an absent ``value``
    (evaluation is unavailable).
    """
    rc = v.get("recompute")
    if rc is None:
        return None
    rc = dict(rc)
    if isinstance(rc.get("descriptor"), str):
        rc["descriptor"] = json.dumps(rc["descriptor"])
    return rc


def blob_of(v: Dict[str, Any]) -> Any:
    """A receipt vector's blob content (``blob_hex``) as bytes, or None."""
    return bytes.fromhex(v["blob_hex"]) if "blob_hex" in v else None
