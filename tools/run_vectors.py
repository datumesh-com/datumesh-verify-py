#!/usr/bin/env python3
"""Datumesh conformance runner.

Reads JSON lines on stdin, each a test vector in the format of SPEC.md section
11, and writes one JSON line per input to stdout (ASCII only: non-ASCII is \\u-escaped, so
no output line contains U+2028 or other line separators):

    {"id": ..., "error": <code or null>, ...outputs}

where the outputs (only when error is null) are exactly the section 11 output
fields for the vector's kind: canonical, sha256, object, https (on mesh
"mesh.example"), key_id, key_ids, sig, level, code (only for a valid receipt
reported with E_EVAL_UNAVAILABLE or E_INPUT_SUPERSEDED), unit (may be null),
outcome, and for an envelope with a receipt trust and receipt_hash; for a slice
vector slice_id, and for a manifest members_hash and entry. Key environments (``env``
of a keys vector, each host of a receipt or envelope vector's ``keys``) are
converted with ``keys_from_response``; a status of "error" means a failed
retrieval. A receipt vector's ``recompute`` is passed to ``verify``: its
``descriptor`` is a JSON value (a string is a string, not text to parse), and
an absent ``value`` means evaluation is unavailable; its ``manifests`` (slice
entry to manifest text) and ``lineage`` (spec-0.4.0) are passed as they are. A
receipt vector's ``blob_hex`` is passed to ``verify`` as the blob content (step
7.7), and the output then has ``blob_checked``; an envelope vector's ``request``
(with ``job`` since spec-0.4.1) is passed to ``check_envelope``. A ``mesh`` vector
(spec-0.4.1) runs through ``resolve_mesh`` with its ``env.keys`` and ``env.mesh``
(absent: a failed retrieval) and outputs ``bindings`` and ``endpoints``. A slice vector's input is a manifest exactly when
it is an object with a ``members`` member, else a slice object (SPEC 11).

A ``batch`` vector (spec-0.4.2) runs through ``check_batch`` and outputs ``results``
(per item ``{outcome, receipt_hash?, trust?}`` or ``{error}``) for a 200, ``outcome``
for a refusal; a slice page outputs ``results`` for its members.

Since spec-0.4.3: a ``keys`` vector outputs ``declarations`` when the document has them; a ``licence`` vector
runs through ``inherit_licence`` and outputs ``licence`` (null for a refusal) and ``reason``; an
``entitlement`` vector verifies its receipt and the input receipts with its ``keys`` (as the reference does),
follows the receipt's ``inputs`` through ``receipts`` and ``manifests`` with ``input_licences``, takes K
from the ``env`` of the host of ``cell.ns``, and outputs ``entitled`` and ``reason`` from
``check_entitlement``.

Since spec-0.5.0: a ``class`` vector runs through ``define_class`` (its ``env``: ``functions``, ``classes``,
``definer``) and outputs ``flattened`` and ``class_hash``; a ``normalisation`` vector through
``check_key_normalisation``; a ``key`` vector through ``parse_key`` (output ``decoded``); a ``describe`` vector
through ``check_describe`` (its ``classes``; an invalid one's ``error`` is the code); a ``define`` vector through
``check_define`` (output ``canonical`` and ``sha256``, the function hash). A ``key`` vector with a ``class_hash``
also outputs ``object`` and ``object_id`` (6d5633e); a ``describe`` vector passes its ``functions`` (6d5633e). A ``mesh`` vector's ``describe`` endpoint and
its loopback URLs run through ``resolve_mesh`` as before.
The kinds ``formula``, ``formula-eval``, ``excel``, ``decimal`` (spec-0.4.0) and
``call`` (spec-0.4.2) are for implementations of the formula dialect, not verifier
libraries: this library evaluates no
function. Since spec-0.7.1 the kinds ``files``, ``files-bindings``, ``files-versions``,
``files-members``, ``catalog`` and ``asof-pick`` (the hosts of plain files, 9.10) and
``key-not-held`` (the convenience routes' body, 5.6) are checked by the reference checker
tools/files.py, not by a verifier library. All of them are skipped, with the line
``{"id": ..., "error": null, "skipped": <kind>}``; ``SKIP_REASONS`` gives each kind's reason.

    jq -c . spec/vectors/*/*.json | python tools/run_vectors.py
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
from typing import Any, Dict, List

try:
    import datumesh
except ImportError:  # running from a source checkout
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))
    import datumesh

MESH = "mesh.example"
#: Vector kinds for formula evaluators (SPEC 11, 15): skipped.
FORMULA_KINDS = ("formula", "formula-eval", "excel", "decimal", "call")  # call: spec-0.4.2
#: spec-0.7.1 (SPEC 11, 9.10): the kinds of a host of plain files, checked by the reference checker tools/files.py
#: (that library verifies their receipts, as any receipt; it resolves no names): skipped.
FILES_KINDS = ("files", "files-bindings", "files-versions", "files-members", "catalog", "asof-pick")
#: spec-0.7.1 (S8, 5.6): the body of the reference mesh's convenience routes (E_KEY_NOT_HELD), checked by
#: tools/files.py; carried by no protocol envelope: skipped.
CONVENIENCE_KINDS = ("key-not-held",)
#: The class layer (16.3, provisional): a subclass whose methods are formulas, rebuilt for the class; the reference
#: tool tools/subclass.py checks it, as formulas are evaluated there: skipped.
CLASS_LAYER_KINDS = ("subclass",)
#: Every kind this runner skips, with the reason it is skipped (the line written for it says the kind).
SKIP_REASONS = {
    **{k: "a formula evaluator's kind (SPEC 11, 15): this library evaluates no function" for k in FORMULA_KINDS},
    **{k: "a host of plain files' kind (SPEC 9.10, 11): checked by the reference checker tools/files.py, not by a "
          "verifier library" for k in FILES_KINDS},
    **{k: "a convenience route's body (SPEC 5.6, D132): checked by the reference checker tools/files.py; carried by "
          "no protocol envelope" for k in CONVENIENCE_KINDS},
    **{k: "a subclass with formula methods (SPEC 16.3, the class layer): checked by the reference tool "
          "tools/subclass.py; this library evaluates no formula" for k in CLASS_LAYER_KINDS},
}


def _env_keys(host: str, env: Dict[str, Any]) -> datumesh.KeysResult:
    https = env.get("https") or {}
    status = https.get("status", "error")
    return datumesh.keys_from_response(host, None if status == "error" else status, https.get("body"))


def _response(env: Any) -> Any:
    """An ``env`` as the ``(status, body)`` pair ``resolve_mesh`` takes; ``"error"`` or no status: a failed
    retrieval (status None)."""
    https = (env or {}).get("https") or {}
    status = https.get("status", "error")
    return (None if status == "error" else status), https.get("body")


def _recompute(rc: Any) -> Any:
    """A vector's ``recompute`` as ``verify`` takes it. ``descriptor`` is a JSON value (SPEC 11):
    ``verify`` would parse a str as JSON text, so a string value is passed as its JSON text. Absent
    members stay absent: no descriptor (E_FN_UNAVAILABLE), no value (E_EVAL_UNAVAILABLE)."""
    if isinstance(rc, dict) and isinstance(rc.get("descriptor"), str):
        rc = dict(rc, descriptor=json.dumps(rc["descriptor"]))
    return rc


def _input(v: Dict[str, Any]) -> Any:
    if "input_hex" in v:
        return bytes.fromhex(v["input_hex"])
    return v["input"]


def run_vector(v: Dict[str, Any]) -> Dict[str, Any]:
    """Run one vector; return the output object (id, error, and outputs when valid)."""
    kind = v.get("kind")
    out: Dict[str, Any] = {"id": v.get("id"), "error": None}
    if kind in SKIP_REASONS:
        out["skipped"] = kind
        return out
    try:
        if kind == "jcs":
            b = datumesh.jcs(_input(v))
            out.update(canonical=b.decode("utf-8"), sha256=hashlib.sha256(b).hexdigest())
        elif kind in ("scalar", "cell", "ref", "function"):
            b = datumesh.canonicalize(_input(v), kind)
            out.update(canonical=b.decode("utf-8"), sha256=hashlib.sha256(b).hexdigest())
        elif kind == "uri":
            ref = datumesh.parse_uri(v["input"], v["signature"])
            b = datumesh.canonicalize(ref, "ref")
            out.update(object=ref, canonical=b.decode("utf-8"), sha256=hashlib.sha256(b).hexdigest(),
                       https=datumesh.uri_to_https(v["input"], MESH))
        elif kind == "keyid":
            out.update(key_id=datumesh.key_id(v["input"]))
        elif kind == "keys":
            r = _env_keys(v["host"], v.get("env") or {})
            if not r.ok:
                out["error"] = r.code
            else:
                out.update(key_ids=list(r.key_ids))
                if r.declarations is not None:  # spec-0.4.3
                    out["declarations"] = r.declarations_json()
        elif kind == "receipt":
            keys: List[datumesh.KeysResult] = [_env_keys(h, e) for h, e in (v.get("keys") or {}).items()]
            blob = bytes.fromhex(v["blob_hex"]) if "blob_hex" in v else None
            res = datumesh.verify(_input(v), keys, _recompute(v.get("recompute")), blob)
            if not res.ok:
                out["error"] = res.code
            else:
                payload = datumesh.receipt_payload(_input(v))
                parsed = json.loads(_input(v))
                out.update(canonical=payload.decode("utf-8"), sha256=res.hash, sig=parsed["sig"], level=res.level)
                if blob is not None:
                    out["blob_checked"] = res.blob_checked
                if res.code != "OK":  # a code reported with success: E_EVAL_UNAVAILABLE, E_INPUT_SUPERSEDED (SPEC 11)
                    out["code"] = res.code
        elif kind == "unit":
            # input: JSON text of {"cell", "descriptor"}, parsed strictly
            obj = datumesh.parse_json(_input(v))
            if not isinstance(obj, dict) or set(obj) != {"cell", "descriptor"}:
                raise datumesh.DatumeshError("E_SCHEMA", "a unit vector input has exactly cell and descriptor", "$")
            # Members are parsed JSON values: pass them as JSON text, so that a JSON string member is a
            # string value (resolved_unit would otherwise parse a str as JSON text).
            out["unit"] = datumesh.resolved_unit(json.dumps(obj["descriptor"]), json.dumps(obj["cell"]))
        elif kind == "mesh":
            # spec-0.4.1: env {"keys", "mesh"}, each an env as for keys; an absent member is a failed retrieval
            env = v.get("env") or {}
            res = datumesh.resolve_mesh(v["host"], _response(env.get("keys")), _response(env.get("mesh")))
            if not res.ok:
                out["error"] = res.code
            else:
                out.update(bindings=res.bindings, endpoints=dict(res.endpoints))
        elif kind == "slice":
            obj = datumesh.parse_json(_input(v))
            if isinstance(obj, dict) and "members" in obj:  # SPEC 11: a manifest exactly when it has members
                b = datumesh.canonicalize(obj, "manifest")
                entry = datumesh.slice_entry(obj)
                _, sid, members = entry.split(":")
                out.update(canonical=b.decode("utf-8"), sha256=hashlib.sha256(b).hexdigest(), slice_id=sid,
                           members_hash=members, entry=entry)
            else:
                b = datumesh.canonicalize(obj, "slice")
                out.update(canonical=b.decode("utf-8"), sha256=hashlib.sha256(b).hexdigest(),
                           slice_id=hashlib.sha256(b).hexdigest())
        elif kind == "envelope":
            keys = [_env_keys(h, e) for h, e in (v.get("keys") or {}).items()]
            env = datumesh.check_envelope(v["status"], _input(v), keys, v["request"])
            if not env.ok:
                out["error"] = env.code
            else:
                out["outcome"] = env.outcome
                if env.receipt_hash is not None:
                    out.update(trust=env.trust, receipt_hash=env.receipt_hash)
                if "slice_id" in v["request"] and env.outcome == "ok":  # a slice page (spec-0.4.2)
                    out["results"] = [{"outcome": m.outcome, "receipt_hash": m.receipt_hash, "trust": m.trust}
                                      for m in env.members]
        elif kind == "batch":  # spec-0.4.2
            keys = [_env_keys(h, e) for h, e in (v.get("keys") or {}).items()]
            res = datumesh.check_batch(v["status"], _input(v), keys, v["requests"])
            if not res.ok:
                out["error"] = res.code
            elif res.outcome is not None:
                out["outcome"] = res.outcome
            else:
                results = []
                for item in res.items:
                    if not item.ok:
                        results.append({"error": item.code})
                    else:
                        r: Dict[str, Any] = {"outcome": item.outcome}
                        if item.receipt_hash is not None:
                            r.update(receipt_hash=item.receipt_hash, trust=item.trust)
                        results.append(r)
                out["results"] = results
        elif kind == "class":  # spec-0.5.0: define with flattening (16.2); input the descriptor as written
            env = v.get("env") or {}
            res = datumesh.define_class(v["name"], v["input"], functions=env.get("functions") or [],
                                        classes=env.get("classes") or [], definer=env.get("definer"),
                                        generated=env.get("generated") or [])
            out.update(flattened=res.canonical.decode("utf-8"), class_hash=res.class_hash)
        elif kind == "normalisation":  # spec-0.5.0 (16.4): no output, an error when not canonical
            datumesh.check_key_normalisation(v["rule"], v["text"])
        elif kind == "key":  # spec-0.5.0 (16.5): decoded; with a class_hash also object and object_id
            out.update(decoded=datumesh.parse_key(v["input"]))
            if "class_hash" in v:
                out.update(object=json.loads(datumesh.object_json(v["input"], v["class_hash"])),
                           object_id=datumesh.object_id(v["input"], v["class_hash"]),
                           class_hash=v["class_hash"])  # echoed, as the reference's output form has it
        elif kind == "describe":  # spec-0.5.0 (16.8): no output; the code of a failure
            res = datumesh.check_describe(v["input"], v.get("classes") or {}, v.get("functions"))
            if not res.ok:
                out["error"] = res.code
        elif kind == "find-result":  # the classes round (C2, 16.8): no output; E_DESCRIBE for a failure
            res = datumesh.check_find_result(v["input"])
            if not res.ok:
                out["error"] = res.code
        elif kind == "define":  # spec-0.5.0 (2.5): the function hash of a valid descriptor
            res = datumesh.check_define(v["name"], v["input"])
            out.update(canonical=res.canonical.decode("utf-8"), sha256=res.fn_hash)
        elif kind == "licence":  # spec-0.4.3
            res = datumesh.inherit_licence(v["licences"], v.get("declarations"), v["fn"], v["issued"],
                                           v["mesh_licence"])
            out.update(licence=res.licence, reason=res.reason)
        elif kind == "entitlement":  # spec-0.4.3
            envs = v.get("keys") or {}
            keys = [_env_keys(h, e) for h, e in envs.items()]
            res = datumesh.verify(_input(v), keys)
            if not res.ok:
                out["error"] = res.code
            else:
                licences = datumesh.input_licences(_input(v), v.get("receipts") or {}, v.get("manifests"), keys)
                host = json.loads(_input(v))["cell"]["ns"].split("/")[0]
                k = _env_keys(host, envs.get(host) or {})
                ent = datumesh.check_entitlement(_input(v), licences, k)
                out.update(entitled=ent.entitled, reason=ent.reason)
        else:
            out["error"] = f"UNSUPPORTED_KIND:{kind}"
    except datumesh.DatumeshError as e:
        out = {"id": v.get("id"), "error": e.code}
    return out


def main() -> int:
    for raw in sys.stdin.buffer:
        line = raw.strip()
        if not line:
            continue
        v: Any = None
        try:
            v = json.loads(line)
            result = run_vector(v)
        except Exception as e:  # keep the stream aligned: one output line per input line
            vid = v.get("id") if isinstance(v, dict) else None
            result = {"id": vid, "error": f"INTERNAL:{type(e).__name__}: {e}"}
        sys.stdout.buffer.write(json.dumps(result, ensure_ascii=True).encode("ascii") + b"\n")
        sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
