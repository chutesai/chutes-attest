"""The Python reference verdicts for web/test/vmcrosscheck.test.ts (the TDX VM endpoint check).

The reference is chutes-vm-sdk's ``chutes/endpoint/vm_verify.py`` for the listing, the ``/attest``
reader, REPORTDATA, the measurement documents and the match (``match`` with an admission that
admits exact entries only, ``[None]``), and this repository's inference-evidence I3
(``checks.check_hardware`` over ``offline.verify_tdx_quote_offline``) for the quote. The rows are
composed below in the order ``web/src/vmEndpoint.ts`` gives them; the first failing row's code is
the answer's. Where the two compositions are comparable, the SDK's own ``vm_verify.evaluate`` also
runs (an admission that admits exact entries only, Google's provenance stubbed to pass, a one-key
trust file), and its quote, binding and measurements rows are recorded for the comparison
(``sdk_rows``), so a drift between this composition and the SDK's shows.

Each scenario records the exact inputs (bytes by sha256 in ``blobs``) and the outcome, so the
TypeScript check runs on the same bytes and the two outcomes are compared field by field.

    CHUTES_VM_SDK=<a checkout of chutesai/chutes-vm-sdk> python web/tools/vm_reference.py OUT.json

The checkout's files in ``SDK_FILES`` must be the ones pinned there (chutes-vm-sdk
dccf8b1f297d0d200c6051b3336fbea4a087b1d1).

One deliberate difference from the SDK reader: ``trust.validate_callers`` accepts one JSON
``null`` caller (``canonical_uuid(None) == None``); the web reader refuses any caller that is not a
user id, and so does the reference below (``callers_are_ids``).
"""

from __future__ import annotations

import asyncio
import base64
import copy
import datetime as dt
import hashlib
import json
import os
import struct
import sys
import types
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from chutes_attest import offline, tdx_verify  # noqa: E402
from chutes_attest.inference_evidence import checks  # noqa: E402
from chutes_attest.inference_evidence.evidence import EvidenceError, parse_tdx_quote  # noqa: E402

SDK_COMMIT = "dccf8b1f297d0d200c6051b3336fbea4a087b1d1"
SDK_FILES = {
    "chutes/endpoint/vm_verify.py": "f2435b75a0aaec051343712091966d2a44f8178f5dbb4edd2ca7168d374c43e6",
    "chutes/endpoint/trust.py": "31910f1d3b2cbcc2975872422aa77eb6353f5f8705e77eb670907c154d7b2cf5",
    "chutes/entrypoint/owner_trust.py": "5e9bf7daa6d5b4e62bbc92a4b2929aa2897a733a3793400b49d5d304393bf16c",
    "chutes/entrypoint/runtime_statement_check.py": "45c7686fbdee09a73601b2c92466a6528e95fc67cfe605c7dd4f6922a7ac1019",
}


def load_sdk():
    """chutes-vm-sdk's ``vm_verify`` from ``$CHUTES_VM_SDK``, its pinned files checked, without
    the package ``__init__`` files (they import the HTTP client)."""
    location = os.environ.get("CHUTES_VM_SDK")
    if not location:
        raise SystemExit("CHUTES_VM_SDK must name a checkout of chutesai/chutes-vm-sdk at " + SDK_COMMIT)
    base = Path(location)
    for name, digest in SDK_FILES.items():
        got = hashlib.sha256((base / name).read_bytes()).hexdigest()
        if got != digest:
            raise SystemExit(f"{base / name} is {got}, not the pinned {digest} (chutes-vm-sdk {SDK_COMMIT})")
    for package, path in (
        ("chutes", base / "chutes"),
        ("chutes.endpoint", base / "chutes" / "endpoint"),
        ("chutes.entrypoint", base / "chutes" / "entrypoint"),
    ):
        module = types.ModuleType(package)
        module.__path__ = [str(path)]
        sys.modules[package] = module
    from chutes.endpoint import vm_verify

    return vm_verify


vm_verify = load_sdk()

VECTORS = ROOT / "web" / "test" / "vm-endpoint"
GCP = ROOT / "tests" / "assets" / "gcp_tdx_offline"
ROWS = ("listing", "evidence", "quote", "binding", "vm", "measurements")
QUOTE_CHECKS = ("tcb_status", "advisories", "td_attributes", "not_debug")
MAX_VM_LISTING_BYTES = 4 * 1024 * 1024
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
ENDPOINT_ID = "7d0c5e4a-2b1f-4c3d-9e8f-0a1b2c3d4e5f"
OTHER_ENDPOINT = "7d0c5e4a-2b1f-4c3d-9e8f-0a1b2c3d4e50"
OWNER_ID = "0b9a8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d"
CALLER_ID = "1c2d3e4f-5a6b-4c7d-8e9f-a0b1c2d3e4f5"

BLOBS: dict = {}


def blob(data: bytes) -> str:
    digest = hashlib.sha256(bytes(data)).hexdigest()
    BLOBS.setdefault(digest, base64.b64encode(bytes(data)).decode())
    return digest


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def millis(moment: dt.datetime) -> int:
    return (moment - EPOCH) // dt.timedelta(milliseconds=1)


def instant(ms: int) -> dt.datetime:
    return EPOCH + dt.timedelta(milliseconds=ms)


# ------------------------------------------------------------------------------- the reference


def callers_are_ids(listing: dict) -> bool:
    return all(isinstance(item, str) for item in listing["callers"])


def stand_in(spec: dict):
    """A quote verifier that answers as ``spec`` says (the same one the TypeScript side builds):
    the policy's ``not_debug`` fails for a quote with DEBUG set, as Intel's report would say."""

    def verify(raw, collateral, *, now):
        if spec.get("raises") == "unavailable":
            raise checks.QuoteUnverifiable("stand-in: no verdict")
        if spec.get("raises") == "rejected":
            raise checks.QuoteRejected("stand-in: refused")
        q = parse_tdx_quote(raw)
        td10 = {
            "mr_td": q.mrtd.lower(),
            "rt_mr0": q.rtmr0.lower(),
            "rt_mr1": q.rtmr1.lower(),
            "rt_mr2": q.rtmr2.lower(),
            "rt_mr3": q.rtmr3.lower(),
            "report_data": q.report_data.hex(),
            "td_attributes": q.td_attributes.hex(),
        }
        td10.update(spec.get("td10_change") or {})
        failing = set(spec.get("failing") or []) | ({"not_debug"} if q.debug else set())
        return SimpleNamespace(
            status=spec.get("status", "UpToDate"),
            passed=not failing,
            checks=[SimpleNamespace(name=n, passed=n not in failing, detail="stand-in") for n in QUOTE_CHECKS],
            td10=td10,
            advisory_ids=list(spec.get("advisory_ids") or []),
        )

    return verify


def read_listing(inputs: dict) -> dict:
    """``validate_listing`` for the endpoint the page asked for. In the object form the page read
    the listing for ``listing_parsed_for`` first, and the check requires that to be the endpoint."""
    raw = base64.b64decode(BLOBS[inputs["listing"]])
    if len(raw) > MAX_VM_LISTING_BYTES:
        raise vm_verify.ListingInvalid("over 4 MiB")
    parsed_for = inputs["endpoint_id"] if inputs["listing_form"] == "bytes" else inputs["listing_parsed_for"]
    listing = vm_verify.validate_listing(vm_verify.strict_json(raw), parsed_for)
    if not callers_are_ids(listing):
        raise vm_verify.ListingInvalid("a caller is not a user id")
    if parsed_for != inputs["endpoint_id"]:
        raise vm_verify.ListingInvalid("the listing was read for another endpoint")
    return listing


def reference(inputs: dict) -> dict:
    """The rows and the answer for one scenario's inputs."""
    rows = {name: {"status": "not_run", "code": None} for name in ROWS}
    out = {
        "public_key_b64": None,
        "registers": None,
        "tcb_status": None,
        "advisory_ids": [],
        "matched": None,
        "valid_until": None,
    }

    def done(name, status, code=None):
        rows[name] = {"status": status, "code": code if status == "fail" else None}

    def answer(collateral=None):
        failing = [name for name in ROWS if rows[name]["status"] == "fail"]
        open_ = [name for name in ROWS if rows[name]["status"] not in ("pass", "fail")]
        code = rows[failing[0]]["code"] if failing else "unavailable" if open_ else "ok"
        if code == "ok":
            fetched_at = min(inputs["fetched_at"], inputs["at"])
            limits = [fetched_at + inputs["max_age"] * 1000]
            limits += [millis(moment) for moment in checks._collateral_next_updates(collateral)]
            valid_until = min(limits)
            if valid_until <= inputs["at"]:
                code = "unavailable"
            else:
                out["valid_until"] = valid_until
        return dict(
            out,
            code=code,
            verified=code == "ok",
            rows=[[name, rows[name]["status"], rows[name]["code"]] for name in ROWS],
        )

    try:
        listing = read_listing(inputs)
    except (ValueError, RecursionError):  # ListingInvalid, and strict JSON's refusals
        done("listing", "fail", "listing_invalid")
        return answer()

    instance = next((item for item in listing["instances"] if item.instance_id == inputs["instance_id"]), None)
    if instance is None:
        done("listing", "fail", "not_listed")
        return answer()
    done("listing", "pass")

    try:
        quote_raw, key = vm_verify.read_attest(base64.b64decode(BLOBS[inputs["attest"]]))
    except vm_verify.AttestInvalid:
        done("evidence", "fail", "attest_invalid")
        return answer()
    out["public_key_b64"] = b64(key)
    if key != base64.b64decode(instance.e2e_pubkey):
        done("evidence", "fail", "not_listed")
        return answer()
    done("evidence", "pass")

    try:
        quote = parse_tdx_quote(quote_raw)
    except EvidenceError:
        quote = None
        done("quote", "fail", "quote_invalid")
    if quote is not None and quote.version != 4:
        quote = None
        done("quote", "fail", "quote_invalid")
    collateral = None
    observed = None
    if quote is not None:
        observed = {name: getattr(quote, name).lower() for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}
        out["registers"] = observed
        collateral = None if quote.debug else inputs["collateral"]
        spec = inputs["quote_verifier"]
        base = checks.offline_quote_verifier() if spec["kind"] == "offline" else stand_in(spec)
        seen = {}

        def capture(raw_quote, value, *, now):
            seen["verdict"] = base(raw_quote, value, now=now)
            return seen["verdict"]

        check, status = checks.check_hardware(quote, collateral, at=instant(inputs["at"]), verify_quote=capture)
        out["tcb_status"] = status
        out["advisory_ids"] = list(getattr(seen.get("verdict"), "advisory_ids", []) or [])
        if check.result == checks.PASS:
            done("quote", "pass")
        elif check.result == checks.FAIL:
            done("quote", "fail", check.code)
        else:
            done("quote", "unproven")
        nonce = bytes.fromhex(inputs["nonce"])
        if quote.report_data == vm_verify.reportdata(nonce, key):
            done("binding", "pass")
        else:
            done("binding", "fail", "binding")

    machine_type = listing["vm"]["machine_type"]
    if machine_type not in inputs["machine_types"]:
        done("vm", "fail", "machine_type")
    elif inputs["images"] is not None and listing["vm"]["image_sha256"] not in inputs["images"]:
        done("vm", "fail", "image")
    else:
        done("vm", "pass")

    keys = [base64.b64decode(item) for item in inputs["keys"]]
    documents = []
    for document, signature in listing["documents"]:
        entries = None
        for public in keys:
            try:
                entries = vm_verify.parse_document(document, signature, public, listing["vm"]["image_sha256"])
                break
            except vm_verify.DocumentRefused as exc:
                if exc.code != "document_signature_invalid":
                    break
        documents.append(entries)
    if all(entries is None for entries in documents):
        done("measurements", "fail", "measurements_unsigned")
    elif observed is not None:
        outcome = vm_verify.match(documents, machine_type, observed, [None])
        if isinstance(outcome, tuple):
            document_index, entry_index = outcome
            out["matched"] = {
                "documentIndex": document_index,
                "documentSha256": hashlib.sha256(listing["documents"][document_index][0]).hexdigest(),
                "entryIndex": entry_index,
                "machineType": documents[document_index][entry_index]["machine_type"],
                "imageSha256": listing["vm"]["image_sha256"],
            }
            done("measurements", "pass")
        else:
            done("measurements", "fail", outcome)
    return answer(collateral)


def sdk_rows(inputs: dict, result: dict):
    """The quote, binding and measurements rows of the SDK's own ``vm_verify.evaluate`` on the
    scenario, or None where the compositions differ by design: the listing in the object form; more
    than one pinned key (the SDK's trust file holds one); a row before the quote that did not pass
    here (the SDK compares the key in its binding row); a quote that is not a TDX quote v4 (the SDK
    refuses it in its binding row, this check in its quote row); and a stand-in report that differs
    from the quote (this check compares them, as the inference profile's I3 does)."""
    spec = inputs["quote_verifier"]
    if inputs["listing_form"] != "bytes" or len(inputs["keys"]) != 1 or spec.get("td10_change"):
        return None
    if [row[1] for row in result["rows"][:2]] != ["pass", "pass"]:
        return None
    from chutes_attest.quote import QuoteParseError, parse_quote

    listing = read_listing(inputs)
    instance = next(item for item in listing["instances"] if item.instance_id == inputs["instance_id"])
    attest = base64.b64decode(BLOBS[inputs["attest"]])
    try:
        parse_quote(vm_verify.read_attest(attest)[0])
    except QuoteParseError:
        return None
    vm = listing["vm"]
    trust = SimpleNamespace(
        vm={
            "measurement_key": inputs["keys"][0],
            "image_sha256": vm["image_sha256"],
            "machine_type": vm["machine_type"],
            "region": vm["region"],
        },
        vm_platform={
            "project_numbers": [instance.project_number],
            "regions": [vm["region"]],
            "machine_types": list(inputs["machine_types"]),
            "firmware_floor": {},
        },
    )

    async def quote(raw, now):
        if spec["kind"] == "offline":
            return offline.verify_tdx_quote_offline(raw, inputs["collateral"], now=now)
        if spec.get("raises") == "unavailable":
            raise tdx_verify.VerifierUnavailable("stand-in: no verdict")
        if spec.get("raises") == "rejected":
            raise tdx_verify.TdxQuoteRejected("stand-in: refused")
        return stand_in(spec)(raw, inputs["collateral"], now=now)

    async def provenance(*_args):
        return SimpleNamespace(detail=lambda: "stub")

    hooks = vm_verify.Hooks(quote=quote, provenance=provenance, admit=lambda _mrtd, _floor, _now: [None])
    rows = asyncio.run(
        vm_verify.evaluate(
            trust, instance, listing["documents"], attest, bytes.fromhex(inputs["nonce"]), now=instant(inputs["at"]), hooks=hooks
        )
    )
    out = {}
    for row in rows:
        if row["row"] not in ("quote", "binding", "measurements"):
            continue
        status = "unproven" if row.get("incomplete") else row["status"]
        code = {
            vm_verify.MEASUREMENTS_UNSIGNED: "measurements_unsigned",
            vm_verify.MEASUREMENTS_UNMATCHED: "measurements_unmatched",
        }.get(row.get("code"), row.get("code"))
        matched = None
        for check in row["checks"]:
            if check["name"] == "match" and check["status"] == "pass":
                document, entry = check["detail"].replace("document ", "").replace("entry ", "").split(", ")
                matched = [int(document), int(entry)]
        out[row["row"]] = {"status": status, "code": code if status == "fail" else None, "matched": matched}
    return out


# ------------------------------------------------------------------------------- the inputs

REPORTDATA = json.loads((VECTORS / "reportdata.json").read_text())
MEASUREMENTS = json.loads((VECTORS / "measurements.json").read_text())
QUOTES = json.loads((VECTORS / "quote.json").read_text())
KEYS = MEASUREMENTS["keys"]
KEY1 = KEYS["measurement-key-1"]["public_key_b64"]
KEY2 = KEYS["measurement-key-2"]["public_key_b64"]
KEY1_FINGERPRINT = KEYS["measurement-key-1"]["fingerprint_sha256"]
IMAGE = MEASUREMENTS["image_sha256"]
VM1 = REPORTDATA["keys"]["vm-1"]["public_key_b64"]
VM2 = REPORTDATA["keys"]["vm-2"]["public_key_b64"]
NONCE1 = QUOTES["nonce_hex"]
INSTANCE = QUOTES["instance"]
SECOND_INSTANCE = "5813945712345678902"


def quote_named(name: str) -> bytes:
    return base64.b64decode(next(q for q in QUOTES["quotes"] if q["name"] == name)["quote_b64"])


PLAIN = quote_named("plain")
GCP_QUOTE = (GCP / "quote.bin").read_bytes()
GCP_COLLATERAL = json.dumps(json.loads((GCP / "documents.json").read_text())["documents"]["dcap"])
GCP_AT = millis(dt.datetime.fromisoformat(json.loads((GCP / "collateral.json").read_text())["fetched_at"].replace("Z", "+00:00"))) // 1000 * 1000

TD = 48  # the TD report's offset in a TDX quote v4
OFFSETS = {"mrtd": 136, "rtmr0": 328, "rtmr1": 376, "rtmr2": 424, "rtmr3": 472, "report_data": 520, "td_attributes": 120}


def with_fields(raw: bytes, **fields) -> bytes:
    out = bytearray(raw)
    for name, value in fields.items():
        data = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
        start = TD + OFFSETS[name]
        out[start : start + len(data)] = data
    return bytes(out)


def sign(seed_name: str, document: bytes) -> str:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(KEYS[seed_name]["ed25519_private_seed_hex"]))
    return b64(key.sign(document))


def document_item(document: bytes, signature: str, sha: str | None = None) -> dict:
    return {
        "document_b64": b64(document),
        "signature_b64": signature,
        "document_sha256": sha if sha is not None else hashlib.sha256(document).hexdigest(),
    }


def measurement_document(entries: list, image: str = IMAGE) -> bytes:
    return json.dumps({"type": "chutes.tdx-measurements.v1", "image_sha256": image, "accept": entries}).encode()


def exact_entry(machine_type: str, registers: dict, **changes) -> dict:
    entry = {"machine_type": machine_type, **{name: registers[name] for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}}
    entry.update(changes)
    return entry


CASE0 = MEASUREMENTS["document_cases"][0]
DOC0 = document_item(base64.b64decode(CASE0["document_b64"]), CASE0["signature_b64"], CASE0["document_sha256"])


def base_listing() -> dict:
    return {
        "endpoint_id": ENDPOINT_ID,
        "kind": "tdx_vm",
        "owner_id": OWNER_ID,
        "mode": "isolated",
        "routes": [{"path": "/v1/search", "stream": False}],
        "callers": [CALLER_ID],
        "vm": {
            "image_sha256": IMAGE,
            "measurement_key_sha256": KEY1_FINGERPRINT,
            "machine_type": "c3-standard-4",
            "region": "us-central1",
        },
        "measurements": [copy.deepcopy(DOC0)],
        "instances": [
            {
                "instance_id": INSTANCE["instance_id"],
                "gce": {"project_number": INSTANCE["project_number"], "zone": INSTANCE["zone"], "instance_id": INSTANCE["instance_id"]},
                "e2e_pubkey": VM1,
                "nonces": ["n0nce-AAAA_1", "n0nce-AAAA_2"],
            },
            {
                "instance_id": SECOND_INSTANCE,
                "gce": {"project_number": INSTANCE["project_number"], "zone": "us-central1-b", "instance_id": SECOND_INSTANCE},
                "e2e_pubkey": VM2,
                "nonces": ["n0nce-BBBB_1"],
            },
        ],
        "nonce_expires_in": 300,
    }


def compact(value) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


def attest_body(quote: bytes, key: str = VM1) -> bytes:
    return compact({"quote": b64(quote), "public_key": key})


STAND_IN = {"kind": "stand_in"}


def inputs(
    *,
    listing=None,
    attest=None,
    instance_id=INSTANCE["instance_id"],
    nonce=NONCE1,
    keys=(KEY1,),
    machine_types=("c3-standard-4",),
    collateral=GCP_COLLATERAL,
    at=GCP_AT,
    fetched_at=None,
    max_age=900,
    quote_verifier=STAND_IN,
    endpoint_id=ENDPOINT_ID,
    listing_form="bytes",
    listing_parsed_for=None,
    images=None,
) -> dict:
    listing_bytes = listing if isinstance(listing, bytes) else compact(listing if listing is not None else base_listing())
    return {
        "listing": blob(listing_bytes),
        "listing_form": listing_form,
        "listing_parsed_for": ENDPOINT_ID if listing_parsed_for is None else listing_parsed_for,
        "endpoint_id": endpoint_id,
        "instance_id": instance_id,
        "attest": blob(attest if attest is not None else attest_body(PLAIN)),
        "nonce": nonce,
        "keys": list(keys),
        "machine_types": list(machine_types),
        "images": None if images is None else list(images),
        "collateral": collateral,
        "at": at,
        "fetched_at": at if fetched_at is None else fetched_at,
        "max_age": max_age,
        "quote_verifier": quote_verifier,
    }


def listing_with(change) -> dict:
    value = base_listing()
    change(value)
    return value


# ------------------------------------------------------------------------------- the scenarios


def scenarios():
    yield "pass", inputs()
    yield "pass, evidence fetched 600 s before now", inputs(fetched_at=GCP_AT - 600_000)
    yield "pass, maximum age 60 s", inputs(max_age=60)
    yield "evidence past its maximum age", inputs(fetched_at=GCP_AT - 1_000_000)
    yield "pass, the listing's members in another order", inputs(listing=compact(dict(reversed(list(base_listing().items())))))
    yield "pass, an owner-mode endpoint", inputs(listing=listing_with(lambda v: v.update(mode="owner", callers=[])))
    yield "pass, a float nonce_expires_in", inputs(listing=listing_with(lambda v: v.update(nonce_expires_in=299.5)))
    yield "pass, nonce_expires_in 3600", inputs(listing=listing_with(lambda v: v.update(nonce_expires_in=3600)))
    yield "pass, more vm fields than the four read", inputs(listing=listing_with(lambda v: v["vm"].update(extra="x")))
    yield "pass, more instance fields", inputs(listing=listing_with(lambda v: v["instances"][0].update(region="us-central1")))
    yield "pass, more document fields", inputs(listing=listing_with(lambda v: v["measurements"][0].update(created_at="x")))
    yield "pass, project number 2**64 - 1", inputs(
        listing=listing_with(lambda v: v["instances"][0]["gce"].update(project_number=str(2**64 - 1)))
    )

    # The listing reader (validate_listing).
    for name, change in LISTING_CHANGES:
        yield f"listing: {name}", inputs(listing=listing_with(change))
    for name, raw in LISTING_BYTES:
        yield f"listing bytes: {name}", inputs(listing=raw)
    yield "listing names another endpoint id", inputs(endpoint_id=OTHER_ENDPOINT)
    yield "a listing read for this endpoint", inputs(listing_form="object")
    yield "a listing read for another endpoint", inputs(listing_form="object", endpoint_id=OTHER_ENDPOINT)
    other = listing_with(lambda v: v.update(endpoint_id=OTHER_ENDPOINT))
    yield "another endpoint's listing, read for it", inputs(listing=other, listing_form="object", listing_parsed_for=OTHER_ENDPOINT)
    yield "another endpoint's listing, read for this one", inputs(listing=other, listing_form="object")

    # The instance and the VM's key.
    yield "instance not listed", inputs(instance_id="5813945712345678903")
    yield "an instance id with a leading zero", inputs(instance_id="05813945712345678901")
    yield "the VM's key is another instance's", inputs(attest=attest_body(PLAIN, VM2))
    yield "the second instance presents the first's key", inputs(instance_id=SECOND_INSTANCE)
    yield "the second instance's key, a quote over the first's", inputs(instance_id=SECOND_INSTANCE, attest=attest_body(PLAIN, VM2))

    # The /attest reader (read_attest).
    for item in REPORTDATA["attest"]["refused_answers"]:
        yield f"attest refused by the gate's vectors: {item['why']}", inputs(attest=compact(item["answer"]))
    for name, raw in ATTEST_BYTES:
        yield f"attest: {name}", inputs(attest=raw)

    # The quote.
    yield "a DEBUG quote", inputs(attest=attest_body(quote_named("debug")))
    yield "a quote with MR_CONFIG_ID set (not checked here)", inputs(attest=attest_body(quote_named("mr_config_id set")))
    yield "a quote of version 5", inputs(attest=attest_body(struct.pack("<H", 5) + PLAIN[2:]))
    yield "not a TDX quote", inputs(attest=attest_body(PLAIN[:4] + b"\x00\x00\x00\x00" + PLAIN[8:]))
    yield "a truncated quote", inputs(attest=attest_body(PLAIN[:600]))
    for failing in (["tcb_status"], ["advisories"], ["td_attributes"], ["not_debug"], ["tcb_status", "advisories"]):
        spec = {"kind": "stand_in", "failing": failing, "status": "OutOfDate" if "tcb_status" in failing else "UpToDate", "advisory_ids": ["INTEL-SA-01234"] if "advisories" in failing else []}
        yield f"TDX policy refuses: {', '.join(failing)}", inputs(quote_verifier=spec)
    yield "Intel's verdict names advisories it accepts", inputs(quote_verifier={"kind": "stand_in", "status": "SWHardeningNeeded", "advisory_ids": ["INTEL-SA-00837"]})
    yield "no verdict from Intel's verifier", inputs(quote_verifier={"kind": "stand_in", "raises": "unavailable"})
    yield "Intel's verifier refuses the quote", inputs(quote_verifier={"kind": "stand_in", "raises": "rejected"})
    for field in ("mr_td", "rt_mr0", "rt_mr3", "report_data", "td_attributes"):
        size = 64 if field == "report_data" else 8 if field == "td_attributes" else 48
        yield f"Intel's report differs from the quote: {field}", inputs(quote_verifier={"kind": "stand_in", "td10_change": {field: "ab" * size}})
    yield "no collateral", inputs(collateral=None, quote_verifier={"kind": "offline"})
    yield "the unsigned quote under Intel's verifier", inputs(quote_verifier={"kind": "offline"})

    # The binding.
    yield "another nonce (all zero)", inputs(nonce="00" * 32)
    yield "another nonce (all ff)", inputs(nonce="ff" * 32)
    for item in REPORTDATA["wrong_forms_for_cases_0"]:
        yield f"REPORTDATA of a wrong form: {item['name']}", inputs(attest=attest_body(with_fields(PLAIN, report_data=item["report_data_hex"])))
    second = next(case for case in REPORTDATA["cases"] if case["public_key"] == "vm-2")
    yield "REPORTDATA over the other instance's key", inputs(attest=attest_body(with_fields(PLAIN, report_data=second["report_data_hex"])))

    # The machine type.
    yield "machine type not pinned", inputs(machine_types=("c3-standard-8",))
    yield "machine type pinned among others", inputs(machine_types=("c3-standard-8", "c3-standard-4"))

    # The image pin (absent: not checked).
    yield "the listing's image pinned", inputs(images=(IMAGE,))
    yield "the listing's image pinned among others", inputs(images=("23" * 32, IMAGE))
    yield "another image pinned", inputs(images=("23" * 32,))
    yield "no image pinned (an empty list)", inputs(images=())
    yield "neither machine type nor image pinned", inputs(machine_types=("c3-standard-8",), images=())
    yield "the image pinned, the document of another image", inputs(
        listing=listing_with(lambda v: v["vm"].update(image_sha256="23" * 32)), images=("23" * 32,)
    )
    eight = MEASUREMENTS["match_cases"][7]
    assert eight["endpoint_machine_type"] == "c3-standard-8"
    yield "a c3-standard-8 endpoint with c3-standard-4 registers", inputs(
        listing=listing_with(lambda v: v["vm"].update(machine_type="c3-standard-8")), machine_types=("c3-standard-4", "c3-standard-8")
    )
    yield "a c3-standard-8 endpoint with its own registers", inputs(
        listing=listing_with(lambda v: v["vm"].update(machine_type="c3-standard-8")),
        machine_types=("c3-standard-8",),
        attest=attest_body(with_fields(PLAIN, **eight["observed"])),
    )

    # The documents: chutes-tdx-measure's document cases, each the listing's only document.
    for case in MEASUREMENTS["document_cases"]:
        item = document_item(base64.b64decode(case["document_b64"]), case["signature_b64"], case["document_sha256"])
        yield f"document case: {case['name']}", inputs(listing=listing_with(lambda v, item=item: v.update(measurements=[item])))
    another = MEASUREMENTS["document_cases"][3]
    item = document_item(base64.b64decode(another["document_b64"]), another["signature_b64"], another["document_sha256"])
    yield "a document of the second pinned key", inputs(listing=listing_with(lambda v: v.update(measurements=[item])), keys=(KEY1, KEY2))
    yield "a document of the second key, not pinned", inputs(listing=listing_with(lambda v: v.update(measurements=[item])))
    yield "only the second key pinned", inputs(keys=(KEY2,))
    yield "no document listed", inputs(listing=listing_with(lambda v: v.update(measurements=[])))
    yield "the listing's image is another", inputs(listing=listing_with(lambda v: v["vm"].update(image_sha256="23" * 32)))
    yield "the listing's measurement key is another", inputs(listing=listing_with(lambda v: v["vm"].update(measurement_key_sha256="ab" * 32)))
    yield "a document's signature over its base64 text", inputs(
        listing=listing_with(lambda v: v["measurements"][0].update(signature_b64=sign("measurement-key-1", DOC0["document_b64"].encode())))
    )
    yield "a DEBUG quote and no valid document", inputs(attest=attest_body(quote_named("debug")), keys=(KEY2,))
    yield "an unread quote and no valid document", inputs(attest=attest_body(PLAIN[:600]), keys=(KEY2,))
    yield "an unread quote with a valid document", inputs(attest=attest_body(PLAIN[:600]))

    # The match: chutes-tdx-measure's match cases (exact entries only, no firmware admission).
    for case in MEASUREMENTS["match_cases"]:
        items = [document_item(base64.b64decode(d["document_b64"]), d["signature_b64"], d["document_sha256"]) for d in case["documents"]]
        mt = case["endpoint_machine_type"]
        yield f"match case: {case['name']}", inputs(
            listing=listing_with(lambda v, items=items, mt=mt: (v.update(measurements=items), v["vm"].update(machine_type=mt))),
            machine_types=(mt,),
            attest=attest_body(with_fields(PLAIN, **case["observed"])),
        )

    # Documents written here (signed with the vectors' measurement-key-1).
    registers = QUOTES["registers_hex"]
    signed = []
    for name, entries in (
        ("an exact entry with rtmr3 null", [exact_entry("c3-standard-4", registers, rtmr3=None)]),
        ("another machine type's entry first", [exact_entry("c3-standard-8", registers), exact_entry("c3-standard-4", registers)]),
        ("an exact entry with RTMR3 of another boot", [exact_entry("c3-standard-4", registers, rtmr3="ab" * 48)]),
        ("an exact entry with MRTD gce-endorsed", [exact_entry("c3-standard-4", registers, mrtd="gce-endorsed")]),
        ("a firmware-following entry then the exact one", [
            {"machine_type": "c3-standard-4", "mrtd": "gce-endorsed", "rtmr0_template": MEASUREMENTS["rtmr0_template"], "rtmr1": registers["rtmr1"], "rtmr2": registers["rtmr2"], "rtmr3": None},
            exact_entry("c3-standard-4", registers),
        ]),
        ("32 entries, the last matching", [exact_entry("c3-standard-4", registers, rtmr1="cd" * 48)] * 31 + [exact_entry("c3-standard-4", registers)]),
        ("an entry with an extra key", [dict(exact_entry("c3-standard-4", registers), note="x")]),
    ):
        document = measurement_document(entries)
        item = document_item(document, sign("measurement-key-1", document))
        signed.append(item)
        yield f"document: {name}", inputs(listing=listing_with(lambda v, item=item: v.update(measurements=[item])))
    yield "documents: an unsigned one, then a valid one", inputs(
        listing=listing_with(lambda v: v.update(measurements=[document_item(b"{}", DOC0["signature_b64"]), copy.deepcopy(DOC0)]))
    )
    yield "documents: two valid, the second matching", inputs(
        listing=listing_with(lambda v: v.update(measurements=[signed[2], signed[1]]))
    )
    yield "documents: sixteen, the last matching", inputs(
        listing=listing_with(lambda v: v.update(measurements=[signed[2]] * 15 + [copy.deepcopy(DOC0)]))
    )

    # A genuine GCP TDX quote (c3-standard-4) over its stored Intel collateral: Intel's verifier
    # passes it; its REPORTDATA was made for another purpose, so the binding fails.
    genuine = parse_tdx_quote(GCP_QUOTE)
    genuine_registers = {name: getattr(genuine, name).lower() for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}
    document = measurement_document([exact_entry("c3-standard-4", genuine_registers)])
    genuine_item = document_item(document, sign("measurement-key-1", document))
    genuine_listing = listing_with(lambda v: v.update(measurements=[genuine_item]))
    real = {"kind": "offline"}
    yield "genuine quote: Intel's verifier, its registers signed", inputs(listing=genuine_listing, attest=attest_body(GCP_QUOTE), quote_verifier=real)
    yield "genuine quote: collateral 31 days later", inputs(
        listing=genuine_listing, attest=attest_body(GCP_QUOTE), quote_verifier=real, at=GCP_AT + 31 * 86_400_000
    )
    yield "genuine quote: one REPORTDATA bit changed", inputs(
        listing=genuine_listing, attest=attest_body(with_fields(GCP_QUOTE, report_data=bytes([genuine.report_data[0] ^ 1]))), quote_verifier=real
    )
    yield "genuine quote: one RTMR3 bit changed", inputs(
        listing=genuine_listing, attest=attest_body(with_fields(GCP_QUOTE, rtmr3=bytes([bytes.fromhex(genuine_registers["rtmr3"])[0] ^ 1]))), quote_verifier=real
    )
    yield "genuine quote: DEBUG set", inputs(
        listing=genuine_listing, attest=attest_body(with_fields(GCP_QUOTE, td_attributes=bytes([genuine.td_attributes[0] | 1]))), quote_verifier=real
    )
    yield "genuine quote: the vectors' document", inputs(attest=attest_body(GCP_QUOTE), quote_verifier=real)


def instance_numbered(entry: dict, number: int) -> dict:
    """A copy of a listed instance under another instance id."""
    return dict(copy.deepcopy(entry), instance_id=str(number), gce=dict(entry["gce"], instance_id=str(number)))


def _drop(path):
    def change(value):
        target = value
        for key in path[:-1]:
            target = target[key]
        del target[path[-1]]

    return change


def _set(path, item):
    def change(value):
        target = value
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = item

    return change


LISTING_CHANGES = [
    ("kind container", _set(["kind"], "container")),
    ("no kind", _drop(["kind"])),
    ("owner in upper case", _set(["owner_id"], OWNER_ID.upper())),
    ("owner without hyphens", _set(["owner_id"], OWNER_ID.replace("-", ""))),
    ("owner in braces", _set(["owner_id"], "{" + OWNER_ID + "}")),
    ("mode shared", _set(["mode"], "shared")),
    ("no routes", _set(["routes"], [])),
    ("65 routes", _set(["routes"], [{"path": f"/r{i}", "stream": False} for i in range(65)])),
    ("64 routes", _set(["routes"], [{"path": f"/r{chr(97 + i % 26)}{i}", "stream": False} for i in range(64)])),
    ("a route in upper case", _set(["routes"], [{"path": "/V1/search", "stream": False}])),
    ("a route with a trailing slash", _set(["routes"], [{"path": "/v1/search/", "stream": False}])),
    ("a route of 201 characters", _set(["routes"], [{"path": "/a" + "b" * 199, "stream": False}])),
    ("a route of 200 characters", _set(["routes"], [{"path": "/a" + "b" * 198, "stream": False}])),
    ("a route's stream as 0", _set(["routes"], [{"path": "/v1/search", "stream": 0}])),
    ("a route with a method", _set(["routes"], [{"path": "/v1/search", "stream": False, "method": "POST"}])),
    ("a route repeated", _set(["routes"], [{"path": "/v1/search", "stream": False}, {"path": "/v1/search", "stream": True}])),
    ("an isolated endpoint without callers", _set(["callers"], [])),
    ("the owner among the callers", _set(["callers"], [CALLER_ID, OWNER_ID])),
    ("a caller repeated", _set(["callers"], [CALLER_ID, CALLER_ID])),
    ("a caller in upper case", _set(["callers"], [CALLER_ID.upper()])),
    ("a null caller (the SDK reader accepts it)", _set(["callers"], [CALLER_ID, None])),
    ("65 callers", _set(["callers"], [f"00000000-0000-4000-8000-{i:012x}" for i in range(65)])),
    ("an owner-mode endpoint with a caller", lambda v: v.update(mode="owner")),
    ("no vm", _drop(["vm"])),
    ("vm without region", _drop(["vm", "region"])),
    ("vm image in upper case", _set(["vm", "image_sha256"], IMAGE.upper())),
    ("vm measurement key of 63 characters", _set(["vm", "measurement_key_sha256"], KEY1_FINGERPRINT[:63])),
    ("vm machine type in upper case", _set(["vm", "machine_type"], "C3-standard-4")),
    ("vm machine type of 64 characters", _set(["vm", "machine_type"], "c" * 64)),
    ("vm region a zone", _set(["vm", "region"], "us-central1-a")),
    ("measurements null", _set(["measurements"], None)),
    ("17 documents", _set(["measurements"], [DOC0] * 17)),
    ("a document's sha256 in upper case", _set(["measurements", 0, "document_sha256"], DOC0["document_sha256"].upper())),
    ("a document's sha256 of another document", _set(["measurements", 0, "document_sha256"], "00" * 32)),
    ("a document's base64 without padding", _set(["measurements", 0, "document_b64"], DOC0["document_b64"].rstrip("="))),
    ("a document's base64 with a newline", _set(["measurements", 0, "document_b64"], DOC0["document_b64"][:76] + "\n" + DOC0["document_b64"][76:])),
    ("a document without a signature", _drop(["measurements", 0, "signature_b64"])),
    ("a document's signature as a number", _set(["measurements", 0, "signature_b64"], 1)),
    ("an empty document", _set(["measurements", 0], document_item(b"", DOC0["signature_b64"]))),
    ("no instances", _set(["instances"], [])),
    ("17 instances", lambda v: v.update(instances=[instance_numbered(v["instances"][0], 10**18 + i) for i in range(17)])),
    ("an instance id with a leading zero", lambda v: (v["instances"][0].update(instance_id="0" + INSTANCE["instance_id"]), v["instances"][0]["gce"].update(instance_id="0" + INSTANCE["instance_id"]))),
    ("an instance id as a number", lambda v: (v["instances"][0].update(instance_id=int(INSTANCE["instance_id"])), v["instances"][0]["gce"].update(instance_id=int(INSTANCE["instance_id"])))),
    ("an instance id of 2**64", lambda v: (v["instances"][0].update(instance_id=str(2**64)), v["instances"][0]["gce"].update(instance_id=str(2**64)))),
    ("gce.instance_id another", _set(["instances", 0, "gce", "instance_id"], SECOND_INSTANCE)),
    ("gce with an extra key", _set(["instances", 0, "gce", "name"], "vm-1")),
    ("gce without a zone", _drop(["instances", 0, "gce", "zone"])),
    ("a zone without its letter", _set(["instances", 0, "gce", "zone"], "us-central1")),
    ("a project number of 2**64", _set(["instances", 0, "gce", "project_number"], str(2**64))),
    ("a project number of 21 digits", _set(["instances", 0, "gce", "project_number"], "1" * 21)),
    ("an E2E key of 1183 bytes", _set(["instances", 0, "e2e_pubkey"], b64(base64.b64decode(VM1)[:1183]))),
    ("an E2E key as URL-safe base64", _set(["instances", 0, "e2e_pubkey"], VM1.replace("+", "-").replace("/", "_"))),
    ("no nonces", _set(["instances", 0, "nonces"], [])),
    ("a nonce with a dot", _set(["instances", 0, "nonces"], ["n0nce.1"])),
    ("a nonce of 129 characters", _set(["instances", 0, "nonces"], ["n" * 129])),
    ("a nonce of 128 characters", _set(["instances", 0, "nonces"], ["n" * 128])),
    ("an instance repeated", lambda v: v["instances"].append(copy.deepcopy(v["instances"][0]))),
    ("an instance as a list", _set(["instances", 1], ["x"])),
    ("nonce_expires_in 0", _set(["nonce_expires_in"], 0)),
    ("nonce_expires_in 3601", _set(["nonce_expires_in"], 3601)),
    ("nonce_expires_in 3600.5", _set(["nonce_expires_in"], 3600.5)),
    ("nonce_expires_in true", _set(["nonce_expires_in"], True)),
    ("nonce_expires_in as text", _set(["nonce_expires_in"], "300")),
    ("nonce_expires_in -1", _set(["nonce_expires_in"], -1)),
    ("nonce_expires_in 2**70", _set(["nonce_expires_in"], 2**70)),
    ("no nonce_expires_in", _drop(["nonce_expires_in"])),
]

_BASE = compact(base_listing())
LISTING_BYTES = [
    ("a byte-order mark", b"\xef\xbb\xbf" + _BASE),
    ("a duplicate key", _BASE[:-1] + b',"kind":"tdx_vm"}'),
    ("NaN", _BASE.replace(b'"nonce_expires_in":300', b'"nonce_expires_in":NaN')),
    ("1e400", _BASE.replace(b'"nonce_expires_in":300', b'"nonce_expires_in":1e400')),
    ("an exponent", _BASE.replace(b'"nonce_expires_in":300', b'"nonce_expires_in":3e2')),
    ("not UTF-8", _BASE.replace(b'"tdx_vm"', b'"tdx_vm\xff"')),
    ("an escaped lone surrogate in an ignored field", _BASE[:-1] + b',"note":"\\ud800"}'),
    ("a list", b"[" + _BASE + b"]"),
    ("trailing data", _BASE + b" x"),
    ("whitespace around", b" \n" + _BASE + b"\r\n\t"),
    ("empty", b""),
]


def noncanonical(text: str) -> str:
    """Base64 of the same bytes with nonzero unused bits before the padding (not canonical)."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    padding = len(text) - len(text.rstrip("="))
    assert padding in (1, 2)
    index = len(text) - padding - 1
    changed = text[:index] + alphabet[alphabet.index(text[index]) | 1] + text[index + 1 :]
    assert changed != text and base64.b64decode(changed) == base64.b64decode(text)
    return changed


_ATTEST = attest_body(PLAIN)
ATTEST_BYTES = [
    ("members in the other order", compact({"public_key": VM1, "quote": b64(PLAIN)})),
    ("padded with spaces to 65,536 bytes", _ATTEST + b" " * (65536 - len(_ATTEST))),
    ("padded with spaces to 65,537 bytes", _ATTEST + b" " * (65537 - len(_ATTEST))),
    ("a duplicate key", _ATTEST[:-1] + b',"quote":"' + b64(PLAIN).encode() + b'"}'),
    ("a byte-order mark", b"\xef\xbb\xbf" + _ATTEST),
    ("trailing data", _ATTEST + b"x"),
    ("a quote of 32,769 bytes", attest_body(PLAIN + bytes(32769 - len(PLAIN)))),
    ("a quote of 32,768 bytes", attest_body(PLAIN + bytes(32768 - len(PLAIN)))),
    ("a quote whose base64 is not canonical", compact({"quote": noncanonical(b64(PLAIN)), "public_key": VM1})),
    ("a key of 1185 bytes", compact({"quote": b64(PLAIN), "public_key": b64(base64.b64decode(VM1) + b"\x00")})),
    ("a quote as a list", compact({"quote": [b64(PLAIN)], "public_key": VM1})),
    ("NaN", b'{"quote":"' + b64(PLAIN).encode() + b'","public_key":"' + VM1.encode() + b'","x":NaN}'),
    ("not JSON", b"quote"),
]


def main() -> None:
    target = Path(sys.argv[1])
    results = []
    names = set()
    for name, item in scenarios():
        if name in names:
            raise SystemExit(f"scenario {name!r} twice")
        names.add(name)
        result = reference(item)
        results.append({"name": name, "inputs": item, "result": result, "sdk": sdk_rows(item, result)})
    target.write_text(json.dumps({"sdk_commit": SDK_COMMIT, "scenarios": results, "blobs": BLOBS}))
    codes = sorted({item["result"]["code"] for item in results})
    compared = sum(item["sdk"] is not None for item in results)
    print(f"{len(results)} VM endpoint scenarios ({', '.join(codes)}); {compared} also under vm_verify.evaluate -> {target}")


if __name__ == "__main__":
    main()
