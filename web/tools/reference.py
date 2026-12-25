"""The Python reference verdicts for web/test/crosscheck.test.ts.

Runs ``checks.verify_inference_instance`` on every recorded case of ``tests/assets/inference``
and every one-input change of ``tests/unit/test_inference_evidence_checks.py`` (its
``MUTATIONS`` and the changes its tests make), plus changes to the DCAP collateral, the quote's
signed parts and NVIDIA's answer. Each scenario records the exact inputs the verifier was called
with (bytes as base64) and the verdict, so the TypeScript verifier runs on the same bytes and the
two verdicts can be compared field by field.

    python web/tools/reference.py OUT.json      (with the repository's test venv)

Byte inputs are written once, as ``blobs`` (sha256 -> base64), and named by their sha256.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from chutes_attest.inference_evidence import checks, chute_evidence, common  # noqa: E402
from tests.unit import inference_vectors as vec  # noqa: E402
from tests.unit import test_inference_evidence_checks as T  # noqa: E402


BLOBS: dict = {}


def b64(data: bytes | None) -> str | None:
    """A reference to ``data`` in the output's ``blobs`` (sha256 -> base64), stored once."""
    if data is None:
        return None
    digest = hashlib.sha256(bytes(data)).hexdigest()
    BLOBS.setdefault(digest, base64.b64encode(bytes(data)).decode())
    return digest


def when(moment: dt.datetime | None) -> str | None:
    return None if moment is None else moment.astimezone(dt.timezone.utc).isoformat()


class Capture:
    """Records the inputs of the next ``verify_inference_instance`` call and its verdict."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.body: tuple[bytes, str] | None = None
        self.inputs: dict | None = None
        self.may_ask: bool | None = None
        original_parse = chute_evidence.parse_chute_evidence
        original_verify = checks.verify_inference_instance

        def parse(body, chute_id):
            self.body = (bytes(body), chute_id)
            return original_parse(body, chute_id)

        def verify(evidence, **kwargs):
            self.inputs = self.serialize(evidence, kwargs)
            # Whether a caller asking NVIDIA itself would ask, from the verdict without an answer
            # (``checks.nvidia_may_be_asked``).
            self.may_ask = checks.nvidia_may_be_asked(
                original_verify(evidence, **dict(kwargs, gpu=None))
            )
            return original_verify(evidence, **kwargs)

        monkeypatch.setattr(chute_evidence, "parse_chute_evidence", parse)
        monkeypatch.setattr(checks, "verify_inference_instance", verify)

    def serialize(self, evidence, kwargs: dict) -> dict:
        if isinstance(evidence, (bytes, bytearray)):
            source = {"document": b64(evidence)}
        else:
            body, chute_id = self.body
            source = {"chute_body": b64(body), "chute_parsed_for": chute_id, "entry": evidence.instance_id}
        measurements = kwargs.get("measurements")
        gpu = kwargs.get("gpu")
        digests = kwargs.get("image_digests")
        unsupported = {"verify_quote", "gpu_policy"} & {k for k, v in kwargs.items() if v is not None}
        if unsupported:
            raise ValueError(f"not serialized: {sorted(unsupported)}")
        return {
            "evidence": source,
            "nonce": kwargs["nonce"],
            "requested_nonce": kwargs.get("requested_nonce"),
            "chute_id": kwargs["chute_id"],
            "instance_id": kwargs["instance_id"],
            "e2e_pubkey": kwargs["e2e_pubkey"],
            "config_id": kwargs.get("config_id"),
            "version": kwargs.get("version"),
            "chute_id_asked": kwargs.get("chute_id_asked"),
            "measurements": None
            if measurements is None
            else {"raw": b64(measurements.raw), "source": measurements.source},
            "image_digests": None
            if digests is None
            else [[c, v, d] for (c, v), d in sorted(digests.digests.items())],
            "collateral": kwargs.get("collateral"),
            "gpu": None
            if gpu is None
            else {
                "request": b64(gpu.request),
                "status": gpu.status,
                "body": b64(gpu.body),
                "answered_at": gpu.answered_at,
                "keys": None if gpu.keys is None else b64(gpu.keys.raw),
                "error": gpu.error,
            },
            "at": when(kwargs["at"]),
            "now": when(kwargs.get("now")),
            "require_workload_binding": kwargs.get("require_workload_binding", False),
            "max_age": kwargs.get("max_age", checks.DEFAULT_MAX_AGE),
            "check_gpus": kwargs.get("check_gpus", True),
            "binding": binding_of(checks.key_binding),
        }


CURRENT_CASE: vec.Case | None = None


def binding_of(function) -> dict | None:
    """The key binding override in force (a case recorded without its listing), or None."""
    if function is common.key_binding or CURRENT_CASE is None:
        return None
    case = CURRENT_CASE
    return {"key": vec.PLACEHOLDER_KEY, "nonce": case.nonce, "n": case.n.hex()}


def outcome(verdict) -> dict:
    record = verdict.record()
    record["check_codes"] = {id: verdict.checks[id].code for id in checks.CHECKS}
    return record


# ------------------------------------------------------------------------------ the scenarios


def entry_with(case: vec.Case, change) -> dict:
    entry = case.entry()
    change(entry)
    return entry


def collateral_with(case: vec.Case, change) -> str:
    value = json.loads(case.collateral)
    change(value)
    return json.dumps(value)


def flip_hex(text: str, at: int) -> str:
    raw = bytearray(bytes.fromhex(text))
    raw[at] ^= 0x01
    return raw.hex()


def flip_token(body: bytes, which: str) -> bytes:
    value = json.loads(body)
    if which == "overall":
        head, payload, signature = value[0][1].split(".")
        sig = bytearray(base64.urlsafe_b64decode(signature + "=="))
        sig[5] ^= 0x01
        value[0][1] = ".".join([head, payload, base64.urlsafe_b64encode(bytes(sig)).decode().rstrip("=")])
    else:
        key = sorted(value[1])[0]
        head, payload, signature = value[1][key].split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        claims["measres"] = "fail"
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        value[1][key] = ".".join([head, payload, signature])
    return json.dumps(value).encode()


def keys_with(case: vec.Case, change) -> bytes:
    value = json.loads(case.jwks)
    change(value)
    return json.dumps(value).encode()


def flip_x5c(value: dict) -> None:
    der = bytearray(base64.b64decode(value["keys"][0]["x5c"][1]))
    der[len(der) // 2] ^= 0x01
    value["keys"][0]["x5c"][1] = base64.b64encode(bytes(der)).decode()


def scenarios():
    """``(name, case name, call)``: ``call(case)`` runs the verification the scenario names."""
    out = []

    def add(name, cases, call):
        for case_name in cases:
            out.append((name, case_name, call))

    every = vec.CASES
    bound = ("h200-1.6.0",)
    unbound = ("h200-1.5.0",)
    add("as_recorded", every, lambda c: vec.verify(c))
    add(
        "per_instance_answer",
        every,
        lambda c: vec.verify(c, entry=entry_with(c, lambda e: e.pop("instance_id")), as_bytes=True),
    )
    for name, (change, _failing) in sorted(T.MUTATIONS.items()):
        cases = bound if name == "workload" else every
        add(f"mutation:{name}", cases, lambda c, change=change: vec.verify(c, entry=change(c.entry())))
    for form in ("truncated", "zeroed", "empty"):

        def quote_form(c, form=form):
            entry = c.entry()
            raw = base64.b64decode(entry["quote"])
            entry["quote"] = base64.b64encode(
                {"truncated": raw[: len(raw) // 2], "zeroed": bytes(len(raw)), "empty": b""}[form]
            ).decode()
            return entry

        add(f"quote_{form}_bytes", every, lambda c, f=quote_form: vec.verify(c, entry=f(c), as_bytes=True))
        add(f"quote_{form}_chute", every, lambda c, f=quote_form: vec.verify(c, entry=f(c)))
    add("other_listed_key", every, lambda c: vec.verify(c, e2e_pubkey=vec.OTHER_KEY))
    add("fresh_nonce", every, lambda c: vec.verify(c, nonce="ab" * 32))
    add("requested_other_nonce", every, lambda c: vec.verify(c, requested_nonce="cd" * 32))
    for nonce in ("AB" * 32, "ab" * 31, "zz" * 32):
        add(f"nonce_form:{nonce[:4]}", bound, lambda c, n=nonce: vec.verify(c, nonce=n, requested_nonce=n))
    other = "00000000-0000-0000-0000-000000000000"
    add("other_instance", every, lambda c: vec.verify(c, instance_id=other))
    add("chute_answer_for_other_chute", every, lambda c: vec.verify(c, chute_id_asked=other))
    for i, key in enumerate(["", "not base64", base64.b64encode(bytes(1183)).decode()]):
        add(f"listed_key_not_mlkem:{i}", bound, lambda c, k=key: vec.verify(c, e2e_pubkey=k))
    add("instance_of_other_chute", every, lambda c: vec.verify(c, chute_id=other, chute_id_asked=other))
    add(
        "bound_read_unbound",
        bound,
        lambda c: vec.verify(
            c, measurements=vec.measurement_list(T._relabel(c.meta["measurement"]["name"], version="1.5.9"))
        ),
    )
    add(
        "unbound_read_bound",
        unbound + ("pro6000-1.5.0-one-gpu",),
        lambda c: vec.verify(
            c,
            measurements=vec.measurement_list(
                T._relabel(c.meta["measurement"]["name"], version="1.6.0", nvswitch_count=0)
            ),
        ),
    )
    for count in (None, 0, 3, 5):
        add(
            f"nvswitch_count:{count}",
            bound,
            lambda c, n=count: vec.verify(
                c, measurements=vec.measurement_list(T._relabel(c.meta["measurement"]["name"], nvswitch_count=n))
            ),
        )
    add(
        "nvswitch_text_missing",
        bound,
        lambda c: vec.verify(c, entry=entry_with(c, lambda e: e.update(nvswitch_evidence_raw=None))),
    )
    add("no_measurement_list", every, lambda c: vec.verify(c, measurements=None))

    def drop_row(c):
        name = c.meta["measurement"]["name"]
        version = c.meta["measurement"]["version"]

        def drop(rows):
            rows[:] = [r for r in rows if r["name"] != name or r["version"] != version]

        return vec.verify(c, measurements=vec.measurement_list(drop))

    add("list_without_row", every, drop_row)
    add("pinned_list_source", bound, lambda c: vec.verify(c, measurements=vec.measurement_list(source="file:pinned.json")))
    add("no_collateral", every, lambda c: vec.verify(c, collateral=None))
    add("stale_collateral", every, lambda c: vec.verify(c, at=c.at + dt.timedelta(days=400)))
    add("collateral_not_yet_issued", every, lambda c: vec.verify(c, at=c.at - dt.timedelta(days=60)))
    add("malformed_collateral", every, lambda c: vec.verify(c, collateral="{}"))
    add("collateral_not_json", bound, lambda c: vec.verify(c, collateral="not json"))
    add(
        "collateral_tcb_info_changed",
        every,
        lambda c: vec.verify(c, collateral=collateral_with(c, lambda v: v.update(tcb_info=v["tcb_info"].replace('"tcbType":0', '"tcbType":1')))),
    )
    add(
        "collateral_tcb_signature_flipped",
        every,
        lambda c: vec.verify(c, collateral=collateral_with(c, lambda v: v.update(tcb_info_signature=flip_hex(v["tcb_info_signature"], 3)))),
    )
    add(
        "collateral_qe_signature_flipped",
        every,
        lambda c: vec.verify(c, collateral=collateral_with(c, lambda v: v.update(qe_identity_signature=flip_hex(v["qe_identity_signature"], 3)))),
    )
    add(
        "collateral_pck_crl_flipped",
        every,
        lambda c: vec.verify(c, collateral=collateral_with(c, lambda v: v.update(pck_crl=flip_hex(v["pck_crl"], 40)))),
    )
    add(
        "collateral_root_crl_flipped",
        every,
        lambda c: vec.verify(c, collateral=collateral_with(c, lambda v: v.update(root_ca_crl=flip_hex(v["root_ca_crl"], 40)))),
    )
    add(
        "collateral_without_pck_chain",
        every,
        lambda c: vec.verify(c, collateral=collateral_with(c, lambda v: v.pop("pck_certificate_chain", None))),
    )
    add(
        "collateral_signer_chain_swapped",
        every,
        lambda c: vec.verify(
            c, collateral=collateral_with(c, lambda v: v.update(tcb_info_issuer_chain=v["pck_crl_issuer_chain"]))
        ),
    )
    add(
        "collateral_of_another_case",
        every,
        lambda c: vec.verify(c, collateral=vec.load(next(n for n in vec.CASES if n != c.name)).collateral),
    )
    add("after_tcb_info_next_update", every, lambda c: vec.verify(c, at=c.at + dt.timedelta(days=29)))
    for offset in (48 + 584 + 4 + 10, 48 + 584 + 4 + 70, 48 + 584 + 4 + 128 + 6 + 100, -40):
        add(
            f"quote_signed_part_flipped:{offset}",
            every,
            lambda c, o=offset: vec.verify(
                c, entry=vec.flip_quote(c.entry(), o if o >= 0 else len(base64.b64decode(c.entry()["quote"])) + o)
            ),
        )
    add("no_nvidia_answer", every, lambda c: vec.verify(c, gpu=None))
    for i, changes in enumerate([{"status": 503}, {"status": None, "error": "timeout"}, {"keys": None}]):
        add(f"nvidia_no_verdict:{i}", every, lambda c, ch=changes: vec.verify(c, gpu=vec.gpu_answer(c, **ch)))
    add(
        "nvidia_answer_expired",
        every,
        lambda c: vec.verify(c, gpu=vec.gpu_answer(c, answered_at=vec.gpu_answer(c).answered_at + 2 * 3600)),
    )

    def other_keys(c):
        from chutes_attest.inference_evidence import nras

        other_case = vec.load(next(n for n in vec.CASES if n != c.name))
        return vec.verify(c, gpu=vec.gpu_answer(c, keys=nras.parse_gpu_keys(other_case.jwks)))

    add("nvidia_other_key_set", every, other_keys)
    add(
        "nvidia_other_instance_answer",
        every,
        lambda c: vec.verify(c, gpu=vec.gpu_answer(c, body=vec.load(next(n for n in vec.CASES if n != c.name)).nras_answer)),
    )
    add("nvidia_overall_signature_flipped", every, lambda c: vec.verify(c, gpu=vec.gpu_answer(c, body=flip_token(c.nras_answer, "overall"))))
    add("nvidia_gpu_claim_changed", every, lambda c: vec.verify(c, gpu=vec.gpu_answer(c, body=flip_token(c.nras_answer, "gpu"))))

    def keys_change(change):
        def call(c):
            from chutes_attest.inference_evidence import nras

            return vec.verify(c, gpu=vec.gpu_answer(c, keys=nras.parse_gpu_keys(keys_with(c, change))))

        return call

    add("nvidia_intermediate_flipped", every, keys_change(flip_x5c))
    add("nvidia_kid_renamed", every, keys_change(lambda v: v["keys"][0].update(kid="another")))
    add("nvidia_x5c_signer_only", every, keys_change(lambda v: v["keys"][0].update(x5c=v["keys"][0]["x5c"][:1])))
    add("nvidia_request_other_nonce", every, lambda c: vec.verify(c, gpu=vec.gpu_answer(c, request=b"{}")))
    add("gpus_over_row", bound, lambda c: vec.verify(c, measurements=vec.measurement_list(T._relabel(c.meta["measurement"]["name"], gpu_count=4))))
    add("gpu_type_not_row", every, lambda c: vec.verify(c, measurements=vec.measurement_list(T._relabel(c.meta["measurement"]["name"], expected_gpus=["b300"]))))
    # A row relabelled to another model of the same architecture (the one-GPU GB202 pod as B200).
    add("gpu_model_not_row", every, lambda c: vec.verify(c, measurements=vec.measurement_list(T._relabel(c.meta["measurement"]["name"], expected_gpus=["b200"]))))
    add("gpu_model_one_of_row", every, lambda c: vec.verify(c, measurements=vec.measurement_list(T._relabel(c.meta["measurement"]["name"], expected_gpus=["b200", "h200", "pro_6000"]))))
    add("gpu_report_nonce_flipped", every, lambda c: vec.verify(c, entry=T._report_nonce_flipped(c.entry())))
    add("gpu_report_nonce_flipped_no_answer", every, lambda c: vec.verify(c, entry=T._report_nonce_flipped(c.entry()), gpu=None))
    add(
        "nvidia_answer_before_its_tokens",
        every,
        lambda c: vec.verify(c, gpu=vec.gpu_answer(c, answered_at=vec.gpu_answer(c).answered_at - 180)),
    )
    add(
        "nvidia_answer_before_its_tokens_no_config",
        bound,
        lambda c: vec.verify(
            c, config_id=None, gpu=vec.gpu_answer(c, answered_at=vec.gpu_answer(c).answered_at - 180)
        ),
    )
    add(
        "nvidia_answer_within_the_skew",
        every,
        lambda c: vec.verify(c, gpu=vec.gpu_answer(c, answered_at=vec.gpu_answer(c).answered_at - 60)),
    )
    add("row_gpu_count_one", every, lambda c: vec.verify(c, measurements=vec.measurement_list(T._relabel(c.meta["measurement"]["name"], gpu_count=1))))
    add("gpus_off", every, lambda c: vec.verify(c, check_gpus=False))
    add("no_listed_config", bound, lambda c: vec.verify(c, config_id=None))
    add("other_listed_config", bound, lambda c: vec.verify(c, config_id=other))
    add("image_digest_pinned", every, lambda c: vec.verify(c, image_digests=vec.image_digests()))
    add("image_digest_unknown_version", bound, lambda c: vec.verify(c, image_digests=vec.image_digests(), version="no-such-version"))
    add("image_digest_no_version", bound, lambda c: vec.verify(c, image_digests=vec.image_digests(), version=None))

    def digest_mismatch(c):
        digests = vec.image_digests()
        digests.digests[(c.chute_id, c.meta["version"])] = "sha256:" + "0" * 64
        return vec.verify(c, image_digests=digests)

    add("image_digest_mismatch", bound, digest_mismatch)
    add("require_binding", every, lambda c: vec.verify(c, require_workload_binding=True))
    add("non_debug_attribute_bit", every, lambda c: vec.verify(c, entry=vec.flip_quote(c.entry(), vec.TD_ATTRIBUTES + 4)))
    add("max_age_ten_days", every, lambda c: vec.verify(c, max_age=10 * 86400))
    add("max_age_sixty", every, lambda c: vec.verify(c, max_age=60))
    add("record_now_later", every, lambda c: vec.verify(c, now=c.at + dt.timedelta(seconds=5), max_age=600))
    add(
        "workload_id_lone_surrogate_bytes",
        bound,
        lambda c: vec.verify(c, entry=entry_with(c, lambda e: e.update(workload=dict(e["workload"], chute_id="\ud800x"))), as_bytes=True),
    )
    add(
        "workload_id_lone_surrogate_chute",
        bound,
        lambda c: vec.verify(c, entry=entry_with(c, lambda e: e.update(workload=dict(e["workload"], chute_id="\ud800x")))),
    )
    add(
        "attested_body_unsigned_change",
        every,
        lambda c: vec.verify(c, entry=entry_with(c, lambda e: e.update(attested_body=base64.b64encode(base64.b64decode(e["attested_body"]) + b" ").decode()))),
    )
    add("evidence_certificate_x509_v2", every, lambda c: vec.verify(c, entry=T._certificate_v2(c.entry())))
    add("gpu_certificate_x509_v2", every, lambda c: vec.verify(c, entry=T._gpu_certificate_v2(c.entry())))

    def deep(depth):
        value = []
        for _ in range(depth - 1):
            value = [value]
        return value

    # A field no check reads, nested as deep as both JSON readers take (the chute-wide route and
    # the per-instance route).
    add("deep_unread_field_chute", every, lambda c: vec.verify(c, entry=entry_with(c, lambda e: e.update(note=deep(5000)))))
    add(
        "deep_unread_field_bytes",
        every,
        lambda c: vec.verify(c, entry=entry_with(c, lambda e: e.update(note=deep(5000))), as_bytes=True),
    )
    add(
        "gpu_evidence_raw_reordered",
        bound,
        lambda c: vec.verify(c, entry=entry_with(c, lambda e: e.update(gpu_evidence_raw=json.dumps(json.loads(e["gpu_evidence_raw"]))))),
    )
    return out


# ----------------------------------------------------- the DCAP layer and the TDX policy alone


def tdx_cases():
    """``offline.verify_tdx_quote_offline`` on every recorded quote (the inference cases and the
    GCP TDX quote of ``tests/assets/gcp_tdx_offline``) at its time, and with changed collateral
    and times: the TDX policy's verdict, or the refusal's class."""
    from chutes_attest import offline, tdx_verify

    gcp = ROOT / "tests" / "assets" / "gcp_tdx_offline"
    quotes = [
        (name, base64.b64decode(vec.load(name).entry()["quote"]), vec.load(name).collateral, vec.load(name).at)
        for name in vec.CASES
    ]
    fetched = json.loads((gcp / "collateral.json").read_text())["fetched_at"]
    quotes.append(
        (
            "gcp-tdx",
            (gcp / "quote.bin").read_bytes(),
            json.dumps(json.loads((gcp / "documents.json").read_text())["documents"]["dcap"]),
            dt.datetime.fromisoformat(fetched.replace("Z", "+00:00")),
        )
    )
    out = []
    for name, raw, collateral, at in quotes:
        base = json.loads(collateral)
        variants = [
            ("as_recorded", collateral, at),
            ("one_day_later", collateral, at + dt.timedelta(days=1)),
            ("before_issue", collateral, at - dt.timedelta(days=40)),
            ("without_pck_chain", json.dumps({k: v for k, v in base.items() if k != "pck_certificate_chain"}), at),
            ("pck_chain_of_signer", json.dumps(dict(base, pck_certificate_chain=base["tcb_info_issuer_chain"])), at),
            ("tcb_info_reordered", json.dumps(dict(base, tcb_info=json.dumps(json.loads(base["tcb_info"])))), at),
            ("signer_x509_v2", json.dumps(dict(base, tcb_info_issuer_chain=signer_v2(base["tcb_info_issuer_chain"]))), at),
        ]
        for variant, text, moment in variants:
            item = {"quote": name, "variant": variant, "raw": b64(raw), "collateral": text, "now": int(moment.timestamp())}
            try:
                verdict = offline.verify_tdx_quote_offline(raw, text, now=moment)
            except (tdx_verify.VerifierUnavailable, tdx_verify.TdxQuoteRejected) as exc:
                item["raises"] = type(exc).__name__
            else:
                item["status"] = verdict.status
                item["fallback"] = verdict.fallback
                item["checks"] = [[c.name, c.passed] for c in verdict.checks]
                item["td10"] = verdict.td10
                item["advisory_ids"] = verdict.advisory_ids
            out.append(item)
    return out


def signer_v2(chain: str) -> str:
    """The issuer chain with its signing certificate relabelled as X.509 v2."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    certificates = x509.load_pem_x509_certificates(chain.encode())
    blocks = [c.public_bytes(serialization.Encoding.DER) for c in certificates]
    blocks[0] = T._relabelled_v2(blocks[0])
    return "".join(
        "-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(b).decode() + "-----END CERTIFICATE-----\n"
        for b in blocks
    )


def policy_cases():
    """``tdx_policy``'s module-identity TCB resolution and verdict checks on the recorded TCB Info
    and QE Identity, with the quote's own SVNs and changed ones: the result or the refusal."""
    import dcap_qvl

    from chutes_attest import tdx_policy

    out = []
    for name in vec.CASES:
        case = vec.load(name)
        raw = base64.b64decode(case.entry()["quote"])
        collateral = json.loads(case.collateral)
        parsed = dcap_qvl.Quote.parse(raw)
        report = parsed.report
        pck = parsed.pck_extension()
        real = {
            "tee_tcb_svn": list(report.tee_tcb_svn),
            "cpu_svn": list(pck.cpu_svn),
            "pce_svn": pck.pce_svn,
            "mr_signer_seam": bytes(report.mr_signer_seam).hex(),
            "seam_attributes": bytes(report.seam_attributes).hex(),
        }
        qe_low = bytearray(raw)
        qe_low[636 + 128 + 6 + 258] = 0
        qe_low[636 + 128 + 6 + 259] = 0
        v5_header = (5).to_bytes(2, "little") + raw[2:48]
        v5_td10 = v5_header + (2).to_bytes(2, "little") + (584).to_bytes(4, "little") + raw[48:]
        v5_td15 = (
            v5_header
            + (3).to_bytes(2, "little")
            + (648).to_bytes(4, "little")
            + raw[48 : 48 + 584]
            + bytes(64)
            + raw[48 + 584 :]
        )
        v3 = (3).to_bytes(2, "little") + raw[2:]

        def with_(**changes):
            return dict(real, **changes)

        svn = real["tee_tcb_svn"]
        variants = [
            ("real", with_(), raw),
            ("module_minor_zero", with_(tee_tcb_svn=[0] + svn[1:]), raw),
            ("module_major_zero", with_(tee_tcb_svn=svn[:1] + [0] + svn[2:]), raw),
            ("module_major_unknown", with_(tee_tcb_svn=svn[:1] + [0x7F] + svn[2:]), raw),
            ("platform_svn_zero", with_(tee_tcb_svn=svn[:2] + [0] * (len(svn) - 2)), raw),
            ("cpu_svn_zero", with_(cpu_svn=[0] * 16), raw),
            ("cpu_svn_short", with_(cpu_svn=[0] * 15), raw),
            ("pce_svn_zero", with_(pce_svn=0), raw),
            ("mr_signer_changed", with_(mr_signer_seam="00" * 48), raw),
            ("seam_attributes_changed", with_(seam_attributes="ff" * 8), raw),
            ("seam_attributes_short", with_(seam_attributes="00" * 4), raw),
            ("qe_isvsvn_zero", with_(), bytes(qe_low)),
            ("quote_truncated", with_(), raw[:700]),
            ("quote_v5_td10", with_(), v5_td10),
            ("quote_v5_td15", with_(), v5_td15),
            ("quote_v3", with_(), v3),
        ]
        # Each TCB level of the TCB Info, and each TDX module identity level, as the platform's.
        tcb_info = json.loads(collateral["tcb_info"])
        for index, level in enumerate(tcb_info["tcbLevels"][:8]):
            tcb = level["tcb"]
            variants.append(
                (
                    f"tcb_level_{index}",
                    with_(
                        cpu_svn=[c["svn"] for c in tcb["sgxtcbcomponents"]],
                        pce_svn=tcb["pcesvn"],
                        tee_tcb_svn=svn[:2] + [c["svn"] for c in tcb["tdxtcbcomponents"]][2:],
                    ),
                    raw,
                )
            )
        for identity in tcb_info.get("tdxModuleIdentities", []):
            major = int(identity["id"].split("_")[1], 16)
            for index, level in enumerate(identity["tcbLevels"][:4]):
                minor = level["tcb"]["isvsvn"]
                variants.append(
                    (f"module_{identity['id']}_{index}", with_(tee_tcb_svn=[minor, major] + svn[2:]), raw)
                )
        for variant, args, quote in variants:
            item = {"case": name, "variant": variant, "args": args, "raw": b64(quote),
                    "tcb_info": collateral["tcb_info"], "qe_identity": collateral["qe_identity"]}
            try:
                status, advisories = tdx_policy.resolve_tcb_via_module_identity(
                    tcb_info_json=collateral["tcb_info"],
                    qe_identity_json=collateral["qe_identity"],
                    tee_tcb_svn=args["tee_tcb_svn"],
                    cpu_svn=args["cpu_svn"],
                    pce_svn=args["pce_svn"],
                    mr_signer_seam=bytes.fromhex(args["mr_signer_seam"]),
                    seam_attributes=bytes.fromhex(args["seam_attributes"]),
                    raw_quote=quote,
                )
            except tdx_policy.TdxPolicyError as exc:
                item["raises"] = type(exc).__name__
            else:
                item["result"] = [status, advisories]
            out.append(item)
    verdicts = []
    td10 = {"td_attributes": "0000001000000000"}
    for document, allow, accepted in [
        ({"status": "UpToDate", "advisory_ids": [], "report": {"TD10": td10}}, False, []),
        ({"status": "SWHardeningNeeded", "advisory_ids": ["INTEL-SA-00001"], "report": {"TD10": td10}}, False, []),
        ({"status": "SWHardeningNeeded", "advisory_ids": ["INTEL-SA-00001"], "report": {"TD10": td10}}, True, ["INTEL-SA-00001"]),
        ({"status": "OutOfDate", "advisory_ids": None, "report": {"TD10": td10}}, True, []),
        ({"status": "UpToDate", "advisory_ids": [1], "report": {"TD10": td10}}, False, []),
        ({"status": "UpToDate", "report": {"TD10": {"td_attributes": "0100001000000000"}}}, False, []),
        ({"status": "UpToDate", "report": {"TD10": {"td_attributes": "0000000000000000"}}}, False, []),
        ({"status": "UpToDate", "report": {"TD10": {"td_attributes": "00000010000000ff"}}}, False, []),
        ({"status": "UpToDate", "report": {"TD10": {"td_attributes": "0000005000000000"}}}, False, []),
        ({"status": "UpToDate", "report": {"TD10": {}}}, False, []),
        ({"status": "UpToDate", "report": {"TD15": td10}}, False, []),
        ({"report": {"TD10": td10}}, False, []),
        ({"status": 1, "advisory_ids": "x", "report": []}, False, []),
    ]:
        checks = tdx_policy.evaluate_tdx_verdict(document, allow_advisories=allow, accepted_advisory_ids=accepted)
        verdicts.append({"document": document, "allow": allow, "accepted": accepted,
                         "checks": [[c.name, c.passed] for c in checks]})
    return {"resolve": out, "verdicts": verdicts}


def hopper_cases():
    """I7 (``checks.check_gpu``) on Hopper evidence and NVIDIA answers signed by test keys, under the
    packaged policies with the test signer trusted: one GPU and other sets, in both layouts of the
    reports' opaque data, on rows of several counts."""
    from types import SimpleNamespace

    from chutes_attest.inference_evidence import checks, gpu_report, nras
    from chutes_attest.inference_evidence.nvattest import policy as rules

    from tests.fixtures import nvidia_synthetic as nv

    texts, policies = {}, {}
    for version in ("3.0", "4.0"):
        texts[version] = json.dumps(nv.trusting_test_signer(nras.load_policy(version)).document)
        policies[version] = rules.Policy(
            document=json.loads(texts[version]),
            sha256=hashlib.sha256(texts[version].encode()).hexdigest(),
        )

    def headed(board, header=nv.HEADER, units=slice(None)):
        for unit in board.gpus[units]:
            unit.header = header
        return board

    def with_opaque(edit):
        board = nv.Board(1, header=nv.HEADER)
        unit = board.gpus[0]
        data = nv.opaque_data(list(unit.fields.items()), unit.header)
        unit.opaque = edit(data)
        assert unit.opaque != data
        return board

    version_field = b"\x22\x00\x85\x00\x02\x00\x00\x02"

    boards = {
        "one": nv.Board(1),
        "one signing PPCIE": nv.Board(1, flag=nv.PPCIE),
        "one signing MPT": nv.Board(1, flag=nv.MPT),
        "two": nv.Board(2),
        "eight on their own": nv.Board(8),
        "a whole board": nv.Board(8, 4),
        "one with a header": headed(nv.Board(1)),
        "one of a later minor version": headed(nv.Board(1), nv.HEADER[:9] + b"\x07\x01\x00"),
        "one with a header signing PPCIE": headed(nv.Board(1, flag=nv.PPCIE)),
        "one with a header signing MPT": headed(nv.Board(1, flag=nv.MPT)),
        "a whole board with headers": headed(nv.Board(8, 4)),
        "a board of both layouts": headed(nv.Board(8, 4), units=slice(3, 4)),
        "one of an unknown major version": headed(nv.Board(1), b"NVDAOD" + bytes([0, 0, 3, 0, 0, 0])),
        "one of an older major version": headed(nv.Board(1), b"NVDAOD" + bytes([0, 0, 1, 0, 0, 0])),
        "one of an unknown profile": headed(nv.Board(1), b"NVDAOD" + bytes([1, 0, 2, 0, 0, 0])),
        "one with a header cut off": with_opaque(lambda data: data[:9]),
        "one with a byte after its fields": with_opaque(lambda data: data + b"\x00"),
        "one with its last field cut off": with_opaque(lambda data: data[:-1]),
        "one with a field twice": with_opaque(lambda data: data + data[-8:]),
        "one with the version field twice": with_opaque(
            lambda data: data + version_field
        ),
        "one whose version field differs": with_opaque(
            lambda data: data.replace(version_field, b"\x22\x00\x85\x00\x01\x00\x00")
        ),
        "one without the version field": with_opaque(
            lambda data: data.replace(version_field, b"")
        ),
    }
    # NVIDIA's answer in another claims version, and one claim of a GPU's token changed.
    chain = "x-nvidia-gpu-driver-rim-cert-chain"
    signed, fresh = "x-nvidia-cert-ocsp-response-valid", "x-nvidia-cert-ocsp-nonce-matches"
    answers = {
        "": (None, None),
        "3.0 answer": ("3.0", None),
        "4.0 answer": ("4.0", None),
        "a missed reference value": (None, lambda claims: claims.update(measres="fail")),
        "another version on the GPU": (
            None, lambda claims: claims.update({"x-nvidia-gpu-claims-version": "3.0"})
        ),
        "no version on the GPU": (
            None, lambda claims: claims.pop("x-nvidia-gpu-claims-version", None)
        ),
        "no signed revocation answer": (None, lambda claims: claims[chain].update({signed: False})),
        "no fresh revocation answer": (None, lambda claims: claims[chain].update({fresh: None})),
        "neither stated": (None, lambda claims: (claims[chain].pop(signed, 0), claims[chain].pop(fresh, 0))),
        "neither, and refused for it": (
            None, lambda claims: claims[chain].update({signed: False, fresh: False})
        ),
        "neither, and debug on": (
            None, lambda claims: (claims[chain].update({signed: False}), claims.update(dbgstat="enabled"))
        ),
        "neither, and no revocation status": (
            None, lambda claims: claims[chain].update({signed: False, "x-nvidia-cert-ocsp-status": None})
        ),
        "neither, and no chain": (None, lambda claims: claims.pop(chain)),
        "neither, and another device": (
            None, lambda claims: (claims[chain].update({signed: False}), claims.update(ueid="1"))
        ),
    }
    rows = [(1, 0, "[]"), (1, None, None), (1, 4, "[]"), (1, 0, "[{}]"), (1, 0, "{}"), (2, 0, "[]"), (8, 4, "[]")]
    out = []
    sets = [(name, board, "") for name, board in boards.items()] + [
        (name, boards[name], kind)
        for name in ("one", "one with a header", "a whole board with headers")
        for kind in answers
        if kind
    ]
    for name, board, kind in sets:
        service = nv.Nras(board)
        given, change = answers[kind]
        if change is not None:
            service.change["GPU-0"] = change
        if kind.startswith("neither, "):
            service.change["GPU-overall"] = lambda claims: claims.update(
                {"x-nvidia-overall-att-result": False}
            )
        gpus = [unit.item() for unit in board.gpus]
        try:
            request, asked_for = nras.gpu_request(gpus, nv.NONCE), nras.request_claims_version(gpus)
        except (gpu_report.UnknownLayout, nras.GpuVerdictError):
            request, asked_for = b"", "4.0"
        text, policy = texts[asked_for], policies[asked_for]
        body = json.dumps(service.answer(rules.GPU_LEG, board.gpus, given or asked_for)).encode()
        keys = json.dumps(service.keys()).encode()
        name = f"{name}, {kind}" if kind else name
        for count, nvswitch_count, raw in rows:
            for asked in (True, False):
                row = SimpleNamespace(
                    name="row", expected_gpus=("h200",), gpu_count=count, nvswitch_count=nvswitch_count
                )
                evidence = SimpleNamespace(gpu_evidence=gpus, nvswitch_evidence_raw=raw)
                answer = nras.GpuAnswer(request, 200, body, nv.NOW, nras.parse_gpu_keys(keys))
                check, verdict = checks.check_gpu(
                    evidence, row, bytes.fromhex(nv.NONCE), answer if asked else None, policy=policy
                )
                out.append(
                    {
                        "name": f"{name}, row of {count}, switches {nvswitch_count} {raw}, asked {asked}",
                        "policy": text,
                        "nonce": nv.NONCE,
                        "gpus": gpus,
                        "row": {"gpu_count": count, "nvswitch_count": nvswitch_count},
                        "nvswitch_raw": raw,
                        "answer": {"body": b64(body), "keys": b64(keys), "request": b64(request), "at": nv.NOW}
                        if asked
                        else None,
                        "result": check.result,
                        "detail": check.detail,
                        "mode": verdict.mode if verdict else None,
                        "attested": verdict.attested() if verdict else None,
                        "scope": verdict.scope_text if verdict else None,
                        "record": verdict.record() if verdict else None,
                    }
                )
    return out


def main() -> None:
    target = Path(sys.argv[1])
    global CURRENT_CASE
    results = []
    for name, case_name, call in scenarios():
        with pytest.MonkeyPatch.context() as monkeypatch:
            case = vec.load(case_name)
            CURRENT_CASE = case
            vec.patch_key_binding(monkeypatch, case)
            capture = Capture(monkeypatch)
            item = {"scenario": name, "case": case_name}
            try:
                verdict = call(case)
            except Exception as exc:  # the scenario's input is refused before a verdict
                item["raises"] = type(exc).__name__
                item["inputs"] = capture.inputs
                if capture.inputs is None and capture.body is not None:
                    body, chute_id = capture.body
                    item["refused_body"] = {"chute_body": b64(body), "chute_parsed_for": chute_id}
            else:
                item["inputs"] = capture.inputs
                item["verdict"] = outcome(verdict)
                item["verdict"]["nvidia_may_be_asked"] = capture.may_ask
            results.append(item)
    tdx = tdx_cases()
    policy = policy_cases()
    hopper = hopper_cases()
    target.write_text(
        json.dumps({"scenarios": results, "tdx": tdx, "policy": policy, "hopper": hopper, "blobs": BLOBS})
    )
    print(f"{len(results)} scenarios, {len(tdx)} quote verifications, {len(policy['resolve'])} TCB resolutions -> {target}")


if __name__ == "__main__":
    main()
