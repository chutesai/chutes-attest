"""NVIDIA's verdict on a GPU instance's evidence (``chutes_attest.gpu_nras``): one Hopper GPU, and
eight with four NVSwitches, signed by test keys, in both layouts of the reports' opaque data; and
recorded evidence with NVIDIA's own answers."""

from __future__ import annotations

import asyncio
import base64
import copy
import json

import httpx
import jwt
import pytest
from chutes_attest import gpu_nras, gpu_verify, verifier
from chutes_attest.inference_evidence import nras
from chutes_attest.inference_evidence.nvattest import policy as rules
from chutes_attest.manifest import ExpectedGpuManifest
from chutes_attest.tdx_verify import UpdateRequired, VerifierUnavailable

from tests.fixtures import nvidia_synthetic as nv
from tests.unit import inference_vectors

POLICY = gpu_nras.load_policy().document
POLICY_4 = gpu_nras.load_policy("4.0").document
CLIENT = gpu_nras._client
AGAIN = "nothing was decided about the GPUs, try again later"
UPDATE = "nothing was decided about the GPUs, install the current client"


@pytest.fixture(params=[None, nv.HEADER], ids=["fields alone", "with a header"])
def header(request):
    return request.param


@pytest.fixture
def one(monkeypatch, header):
    service = nv.Nras(nv.Board(1, header=header))
    nv.install(monkeypatch, service)
    return service


@pytest.fixture
def eight(monkeypatch, header):
    service = nv.Nras(nv.Board(8, 4, header=header))
    nv.install(monkeypatch, service)
    return service


def sent(service, url=nras.NRAS_ATTEST_URL):
    """The body of the one request to ``url``."""
    [body] = [r.content for r in service.requests if str(r.url) == url]
    return json.loads(body)


def verify(service, *, nonce=nv.NONCE, edit=None, **options):
    gpus, switches = service.board.evidence()
    if edit is not None:
        edit(gpus, switches)
    options.setdefault("gpu_count", len(gpus))
    return asyncio.run(
        gpu_verify.verify_nvidia(gpus, nonce, 5, nvswitch_evidence=switches, **options)
    )


def refused_before_asking(service, match, **options):
    with pytest.raises(ValueError, match=match):
        verify(service, **options)
    assert service.requests == []


# ------------------------------------------------------------------------------ what passes


def test_one_gpu_passes_and_nvidia_gets_the_evidence_only(one):
    assert verify(one) == "none"
    asked, keys = one.requests
    assert (asked.method, str(asked.url)) == ("POST", nras.NRAS_ATTEST_URL)
    assert (keys.method, str(keys.url)) == ("GET", nras.NRAS_JWKS_URL)
    body = json.loads(asked.content)
    assert set(body) == {"nonce", "evidence_list", "arch", "claims_version"}
    assert body["nonce"] == nv.NONCE and body["arch"] == "HOPPER"
    assert [set(item) for item in body["evidence_list"]] == [{"evidence", "certificate"}]
    transport = {"host", "accept", "accept-encoding", "connection", "user-agent"}
    assert set(asked.headers) == transport | {"content-type", "content-length"}
    assert set(keys.headers) == transport | {"cookie"}
    assert keys.headers["cookie"] == nv.COOKIE


def test_a_cookie_of_nvidias_does_not_outlive_its_exchange(eight):
    verify(eight)
    verify(eight)
    first_of_each = [eight.requests[0], eight.requests[3]]
    assert [str(request.url.path) for request in eight.requests[2::3]] == [
        "/.well-known/jwks.json"
    ] * 2
    assert ["cookie" in request.headers for request in first_of_each] == [False, False]
    sent = {request.headers["cookie"] for request in eight.requests if "cookie" in request.headers}
    assert sent == {nv.COOKIE}


def test_eight_gpus_pass_with_their_four_switches(eight):
    assert verify(eight) == "protected-pcie"
    assert sorted(str(request.url) for request in eight.requests[:2]) == [
        nras.NRAS_ATTEST_URL,
        gpu_nras.NRAS_SWITCH_URL,
    ]
    assert str(eight.requests[2].url) == nras.NRAS_JWKS_URL
    body = json.loads(
        next(r.content for r in eight.requests if str(r.url) == gpu_nras.NRAS_SWITCH_URL)
    )
    assert body["arch"] == "LS10" and len(body["evidence_list"]) == 4


@pytest.mark.parametrize(("flag", "mode"), [(nv.SPT, "none"), (nv.MPT, "nvle")])
def test_blackwell_gpus_pass_in_the_mode_they_sign(monkeypatch, flag, mode):
    service = nv.Nras(nv.Board(2, flag=flag, chip="GB100", arch="BLACKWELL"))
    nv.install(monkeypatch, service)
    assert verify(service) == mode


def test_the_policy_is_the_pinned_one_and_differs_from_the_inference_one_in_switch_statuses():
    ours, theirs = copy.deepcopy(POLICY), copy.deepcopy(nras.load_policy().document)
    mode = ours["modes"]["protected-pcie"]
    assert mode.pop("switch_protected_pcie_status_if_signed") == "aa"
    assert mode.pop("switch_lock_status") == "01"
    for name in ("switch_protected_pcie_status", "switch_lock_status"):
        theirs["modes"]["protected-pcie"].pop(name)
    assert ours == theirs


def test_a_policy_other_than_the_pinned_one_is_not_loaded(monkeypatch):
    monkeypatch.setattr(gpu_nras, "POLICY_SHA256", "0" * 64)
    with pytest.raises(RuntimeError, match="not the pinned"):
        nv._PACKAGED.__wrapped__()


def test_every_known_gpu_has_the_architecture_of_its_chip():
    chips = {name: chip for name, (chip, _info) in nras.GPU_MODELS.items()}
    assert set(gpu_nras.GPU_ARCHITECTURES) == set(chips.values())
    for name, chip in chips.items():
        if name in gpu_verify.ATTESTED_GPU_ARCHITECTURES:
            assert (
                gpu_nras.GPU_ARCHITECTURES[chip] == gpu_verify.ATTESTED_GPU_ARCHITECTURES[name]
            )


# ---------------------------------------------------- refused before NVIDIA is asked anything


@pytest.mark.parametrize("count", [1, 2, 8])
@pytest.mark.parametrize(
    ("chip", "arch"),
    [("GH100", "hopper"), ("GH100", "Hopper"), ("GH100", "BLACKWELL"), ("GB100", "HOPPER")],
)
def test_the_architecture_is_the_certificates(monkeypatch, count, chip, arch):
    service = nv.Nras(nv.Board(count, chip=chip, arch=arch))
    nv.install(monkeypatch, service)
    refused_before_asking(service, "GPU 0 is (HOPPER|BLACKWELL) by its certificate")


def test_a_whole_board_named_otherwise_is_refused(monkeypatch):
    service = nv.Nras(nv.Board(8, 4, arch="hopper"))
    nv.install(monkeypatch, service)
    refused_before_asking(service, "GPU 0 is HOPPER by its certificate")


@pytest.mark.parametrize("chip", ["GH200", "gh100", "AD102", "LS_10"])
@pytest.mark.parametrize("arch", ["HOPPER", "BLACKWELL"])
def test_a_gpu_of_an_unknown_chip_is_refused(monkeypatch, chip, arch):
    service = nv.Nras(nv.Board(1, chip=chip, arch=arch))
    nv.install(monkeypatch, service)
    refused_before_asking(service, f"names the chip '{chip}', which has no rule")


def test_a_switch_of_another_chip_is_refused(eight):
    eight.board.switches[1].chain = nv.device_chain("GH100", "B001")
    refused_before_asking(eight, "NVSwitch 1's certificate names the chip 'GH100'")


def test_evidence_for_another_nonce_is_refused(one):
    refused_before_asking(one, "does not answer this session's nonce", nonce="b8" * 32)


@pytest.mark.parametrize("nonce", ["", "A7" * 32, "a7" * 31])
def test_a_nonce_of_another_form_is_refused(one, nonce):
    refused_before_asking(one, "nonce", nonce=nonce)


@pytest.mark.parametrize("which", ["gpus", "switches"])
def test_a_report_the_device_did_not_sign_is_refused(eight, which):
    getattr(eight.board, which)[3].signer = "another device"
    refused_before_asking(eight, r"(GPU|NVSwitch) 3's evidence is refused: .* not signed")


@pytest.mark.parametrize("offset", [4, 40, 150, -1])
def test_a_changed_byte_of_a_report_is_refused(one, offset):
    def edit(gpus, _switches):
        report = bytearray(base64.b64decode(gpus[0]["evidence"]))
        report[offset] ^= 1
        gpus[0]["evidence"] = base64.b64encode(report).decode()

    refused_before_asking(one, "not signed", edit=edit)


def test_a_chain_under_another_root_is_refused(one):
    one.board.gpus[0].chain = nv.device_chain("GH100", "A000", under="another root")
    refused_before_asking(one, "does not end in NVIDIA's device root")


def test_a_chain_with_a_certificate_of_another_key_is_refused(one):
    chain = one.board.gpus[0].chain
    chain[2] = nv.certificate(
        "device ICA", "device root", nv.key("other ica"), nv.key("device root"), ca=True
    )
    refused_before_asking(one, "not signed")


def test_gpus_in_protected_pcie_mode_without_switch_evidence_are_refused(eight):
    refused_before_asking(
        eight, "evidence of their NVSwitches is missing", edit=lambda _gpus, sw: sw.clear()
    )


@pytest.mark.parametrize("count", [2, 8])
def test_several_hopper_gpus_outside_protected_pcie_are_refused(monkeypatch, count):
    service = nv.Nras(nv.Board(count))
    nv.install(monkeypatch, service)
    refused_before_asking(service, f"{count} Hopper GPUs in one machine")


@pytest.mark.parametrize(
    ("edit", "match"),
    [
        (lambda gpus, _sw: gpus.pop(), "8 GPUs and 4 NVSwitches; the evidence covers 7 and 4"),
        (lambda _gpus, sw: sw.pop(), "8 GPUs and 4 NVSwitches; the evidence covers 8 and 3"),
        (lambda gpus, _sw: gpus.__delitem__(slice(1, None)), "the evidence covers 1 and 4"),
        (lambda gpus, _sw: gpus.append(gpus[0]), "one device twice"),
        (lambda _gpus, sw: sw.append(sw[0]), "one device twice"),
        (lambda gpus, _sw: gpus[0].update(arch="BLACKWELL"), "different architectures"),
        (lambda gpus, _sw: gpus[0].update(note="x"), "not exactly"),
        (lambda _gpus, sw: sw[0].update(arch="LS10"), "not exactly"),
        (lambda gpus, _sw: gpus.clear(), "not a list of 1..64"),
        (lambda _gpus, sw: sw.extend([{}] * 61), "more than 64"),
        (lambda gpus, _sw: gpus[0].update(evidence="=="), "GPU 0's report"),
        (lambda _gpus, sw: sw[0].update(certificate="QQ=="), "NVSwitch 0's evidence"),
    ],
)
def test_an_incomplete_or_malformed_set_is_refused(eight, edit, match):
    refused_before_asking(eight, match, edit=edit)


@pytest.mark.parametrize(("service", "count"), [("one", 1), ("eight", 8)])
def test_the_expected_number_of_gpus_is_exact(request, header, service, count):
    service = request.getfixturevalue(service)
    for other in (0, 1, 2, 7, 8, 9):
        if other != count:
            refused_before_asking(service, f"not the expected {other}", gpu_count=other)
    assert verify(service, gpu_count=count) in ("none", "protected-pcie")


@pytest.mark.parametrize("count", [True, 1.0, "1", None])
def test_the_expected_number_of_gpus_is_an_int(one, count):
    refused_before_asking(one, "not the expected", gpu_count=count)


def test_the_expected_number_of_gpus_is_required(one):
    gpus, _ = one.board.evidence()
    with pytest.raises(TypeError, match="gpu_count"):
        gpu_verify.verify_nvidia(gpus, nv.NONCE, 5)


def test_one_device_in_two_encodings_is_refused(eight):
    def edit(gpus, _switches):
        pem = base64.b64decode(gpus[0]["certificate"]) + b"\n"
        gpus.append({**gpus[0], "certificate": base64.b64encode(pem).decode()})

    refused_before_asking(eight, "one device twice", edit=edit)


def _field(which, index, field, raw):
    def change(board):
        units = getattr(board, which)
        if raw is None:
            units[index].fields.pop(field)
        else:
            units[index].fields[field] = raw

    return change


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (_field("gpus", 5, nv.FEATURE_FLAG, b"\x00\x00"), "GPU 5 does not sign FEATURE_FLAG PPCIE"),
        (_field("gpus", 5, nv.STATUS, b"\x55"), "GPU 5 does not sign PROTECTED_PCIE_STATUS aa"),
        (_field("gpus", 5, nv.GPU_SWITCH_PDIS, nv.pdi(9, 0) * 4), "GPU 5 links to 1 distinct"),
        (_field("switches", 1, nv.LOCK_STATUS, b"\x00\x00"), "SWITCH_LOCK_STATUS 01"),
        (_field("switches", 1, nv.LOCK_STATUS, None), "SWITCH_LOCK_STATUS 01"),
        (_field("switches", 1, nv.STATUS, b"\x55"), "NVSwitch 1 signs .* status 55, not aa"),
        (_field("switches", 1, nv.SWITCH_DEVICE_PDI, nv.pdi(9, 9)), "not exactly the switches"),
        (_field("switches", 1, nv.SWITCH_GPU_PDIS, nv.pdi(9, 9) * 8), "switch 1 lists 1 distinct"),
    ],
)
def test_a_fabric_of_other_statuses_or_links_is_refused(eight, change, match):
    change(eight.board)
    refused_before_asking(eight, match)


def test_a_switch_that_signs_protected_pcie_passes(eight):
    _field("switches", 1, nv.STATUS, b"\xaa")(eight.board)
    assert verify(eight) == "protected-pcie"


@pytest.mark.parametrize(
    "change",
    [
        _field("gpus", 0, nv.FEATURE_FLAG, None),
        _field("gpus", 0, nv.FEATURE_FLAG, b"\x01\x00"),
        _field("gpus", 0, nv.FEATURE_FLAG, b"\x07\x00"),
        _field("gpus", 0, nv.STATUS, b"\xaa"),
    ],
)
def test_one_hopper_gpu_must_sign_single_gpu_passthrough(one, change):
    change(one.board)
    refused_before_asking(one, "refused|not a known")


@pytest.mark.parametrize("version", [None, b"\x00\x00"])
@pytest.mark.parametrize("board", [(1, 0), (8, 4)])
def test_a_report_without_a_header_must_sign_its_version(monkeypatch, board, version):
    service = nv.Nras(nv.Board(*board))
    nv.install(monkeypatch, service)
    _field("gpus", 0, nv.OPAQUE_VERSION, version)(service.board)
    refused_before_asking(service, "refused: GPU 0 .*OPAQUE_DATA_VERSION >= 1")


# ------------------------------------------------- the two layouts of the reports' opaque data


@pytest.mark.parametrize(("board", "mode"), [((1, 0), "none"), ((8, 4), "protected-pcie")])
def test_the_layout_decides_the_claims_version_asked_for(monkeypatch, header, board, mode):
    service = nv.Nras(nv.Board(*board, header=header))
    nv.install(monkeypatch, service)
    assert verify(service) == mode
    assert sent(service)["claims_version"] == ("3.0" if header is None else "4.0")
    if board[1]:
        assert sent(service, gpu_nras.NRAS_SWITCH_URL)["claims_version"] == "3.0"


@pytest.mark.parametrize("which", ["gpus", "switches"])
def test_gpus_and_switches_may_differ_in_their_layout(monkeypatch, which):
    service = nv.Nras(nv.Board(8, 4))
    nv.install(monkeypatch, service)
    for unit in getattr(service.board, which):
        unit.header = nv.HEADER
    assert verify(service) == "protected-pcie"
    assert sent(service)["claims_version"] == ("4.0" if which == "gpus" else "3.0")


@pytest.mark.parametrize("index", [0, 7])
def test_gpus_of_both_layouts_in_one_machine_are_refused(monkeypatch, index):
    service = nv.Nras(nv.Board(8, 4))
    nv.install(monkeypatch, service)
    service.board.gpus[index].header = nv.HEADER
    refused_before_asking(service, "opaque data in different layouts")


@pytest.mark.parametrize("version", ["3.0", "4.0"])
def test_an_answer_in_the_version_of_the_other_layout_is_no_verdict(one, header, version):
    one.version = version
    asked = "3.0" if header is None else "4.0"
    if version == asked:
        assert verify(one) == "none"
        return
    other = f"version '{version}', not in the {asked} it was asked for: {UPDATE}"
    with pytest.raises(UpdateRequired, match=other):
        verify(one)


HEADERS = [
    ("another major version", 8, 1),
    ("a later major version", 8, 3),
    ("no major version", 8, 0),
    ("another profile", 6, 1),
    ("another profile", 7, 1),
]


@pytest.mark.parametrize(("what", "offset", "value"), HEADERS)
@pytest.mark.parametrize(("which", "name"), [("gpus", "GPU"), ("switches", "NVSwitch")])
def test_a_header_of_an_unknown_version_is_no_verdict(eight, which, name, what, offset, value):
    header = bytearray(nv.HEADER)
    header[offset] = value
    getattr(eight.board, which)[2].header = bytes(header)
    with pytest.raises(
        UpdateRequired, match=rf"{name} 2's report has opaque data of version .*: {UPDATE}"
    ):
        verify(eight)
    assert eight.requests == []


@pytest.mark.parametrize("which", ["gpus", "switches"])
def test_only_a_genuine_device_can_lead_to_no_verdict(eight, which):
    unit = getattr(eight.board, which)[2]
    unit.header = b"NVDAOD" + bytes([0, 0, 9, 0, 0, 0])
    unit.signer = "another device"
    refused_before_asking(eight, "2's evidence is refused: .* not signed")


def test_every_minor_version_and_patch_of_a_known_major_version_is_read(monkeypatch):
    service = nv.Nras(nv.Board(1, header=b"NVDAOD" + bytes([0, 0, 2, 7, 9, 0])))
    nv.install(monkeypatch, service)
    assert verify(service) == "none"


NEWER_DRIVER = "nothing was decided about the GPUs, the machine may need a newer NVIDIA driver"


def not_judged(claims):
    """A token as NVIDIA answers when it judges the report only in a newer claims version."""
    claims.update(
        {
            "measres": None,
            "x-nvidia-error-details": {
                "code": 4024,
                "message": "EVIDENCE_REQUIRES_NEWER_CLAIMS_VERSION",
            },
        }
    )
    del claims["secboot"], claims["dbgstat"]


@pytest.mark.parametrize("prefix", ["GPU-", "SWITCH-"])
def test_reports_nvidia_judges_only_in_a_newer_version_are_no_verdict(eight, header, prefix):
    eight.change[f"{prefix}overall"] = _set(x_nvidia_overall_att_result=False)
    for index in range(8 if prefix == "GPU-" else 4):
        eight.change[f"{prefix}{index}"] = not_judged
    update = NEWER_DRIVER if header is None else UPDATE
    with pytest.raises(UpdateRequired, match=f"only in a claims version newer than .*: {update}"):
        verify(eight)


@pytest.mark.parametrize(
    ("name", "change", "match"),
    [
        ("GPU-5", lambda c: c.update(dbgstat="enabled"), "GPU-5 dbgstat"),
        ("GPU-5", lambda c: c.pop("secboot"), "GPU-5 secboot"),
        ("GPU-2", lambda c: (not_judged(c), c.update(dbgstat="enabled")), "GPU-2 dbgstat"),
        ("GPU-2", lambda c: (not_judged(c), c.update(measres="fail")), "GPU-2 measres"),
        (
            "GPU-2",
            lambda c: (not_judged(c), c.update({"x-nvidia-gpu-arch-check": None})),
            "GPU-2 x-nvidia-gpu-arch-check",
        ),
        ("GPU-5", lambda c: c.update(eat_nonce="00" * 32), "x-nvidia-overall-att-result"),
        ("GPU-5", lambda c: c.update(ueid="1"), "names another device"),
        ("SWITCH-3", lambda c: c.update(dbgstat="enabled"), "SWITCH-3 dbgstat|SWITCH-3: dbgstat"),
    ],
)
def test_a_refusal_comes_before_a_report_nvidia_does_not_judge(eight, name, change, match):
    eight.change["GPU-overall"] = _set(x_nvidia_overall_att_result=False)
    eight.change["GPU-2"] = not_judged
    eight.change[name] = change
    with pytest.raises(ValueError, match=match):
        verify(eight)


def test_another_error_of_nvidias_is_a_refusal(one):
    one.change["GPU-overall"] = _set(x_nvidia_overall_att_result=False)
    one.change["GPU-0"] = lambda c: (not_judged(c), c["x-nvidia-error-details"].update(code=4023))
    with pytest.raises(ValueError, match="required: GPU-0 measres; GPU-0 secboot; GPU-0 dbgstat"):
        verify(one)


CHAINS = [
    f"x-nvidia-gpu-{name}-cert-chain" for name in ("attestation-report", "driver-rim", "vbios-rim")
]
REVOCATION = ["x-nvidia-cert-ocsp-response-valid", "x-nvidia-cert-ocsp-nonce-matches"]


def revocation(*claims, chain=CHAINS[1], value=False):
    """NVIDIA's own revocation answer for ``chain`` stated as ``value`` (Ellipsis: left out)."""

    def change(token):
        for claim in claims:
            token[chain].pop(claim)
            if value is not ...:
                token[chain][claim] = value

    return change


def test_the_policy_of_4_0_has_the_rules_of_3_0():
    assert gpu_nras.load_policy("4.0") is nras.load_policy("4.0")
    assert nras.load_policy("4.0").sha256 == nras.POLICY_4_SHA256
    old, new = copy.deepcopy(POLICY), copy.deepcopy(POLICY_4)
    assert (old.pop("version"), old.pop("claims_version")) == (3, "3.0")
    assert (new.pop("version"), new.pop("claims_version")) == (4, "4.0")
    assert new.pop("switch_claims_version") == "3.0"
    assert new["device_required"].pop("x-nvidia-gpu-claims-version") == "4.0"
    for chain in CHAINS:
        for claim in REVOCATION:
            assert new["device_required"][chain].pop(claim) is True
    assert new == old


@pytest.fixture
def newer(monkeypatch):
    service = nv.Nras(nv.Board(1, header=nv.HEADER))
    nv.install(monkeypatch, service)
    return service


@pytest.mark.parametrize("version", ["3.0", "5.0", 4.0, None])
def test_every_gpus_token_states_the_claims_version(newer, version):
    newer.change["GPU-0"] = _set(x_nvidia_gpu_claims_version=version)
    with pytest.raises(ValueError, match="GPU-0: x-nvidia-gpu-claims-version"):
        verify(newer)
    newer.change["GPU-0"] = lambda claims: claims.pop("x-nvidia-gpu-claims-version")
    with pytest.raises(ValueError, match="GPU-0: x-nvidia-gpu-claims-version"):
        verify(newer)


@pytest.mark.parametrize("overall", [True, False])
@pytest.mark.parametrize("value", [False, None, ..., "true"])
@pytest.mark.parametrize("claims", [REVOCATION[:1], REVOCATION[1:], REVOCATION])
@pytest.mark.parametrize("chain", CHAINS)
def test_no_usable_revocation_answer_is_no_verdict(newer, chain, claims, value, overall):
    newer.change["GPU-overall"] = _set(x_nvidia_overall_att_result=overall)
    newer.change["GPU-0"] = revocation(*claims, chain=chain, value=value)
    with pytest.raises(VerifierUnavailable, match=f"no signed and fresh answer .*: {AGAIN}") as info:
        verify(newer)
    assert type(info.value) is VerifierUnavailable


@pytest.fixture
def newer_board(monkeypatch):
    service = nv.Nras(nv.Board(8, 4, header=nv.HEADER))
    nv.install(monkeypatch, service)
    return service


def _and(first, second):
    return lambda claims: (first(claims), second(claims))


NO_ANSWER = revocation(*REVOCATION)


@pytest.mark.parametrize(
    ("name", "change", "match"),
    [
        ("GPU-2", _and(NO_ANSWER, lambda c: c.update(dbgstat="enabled")), "GPU-2 dbgstat"),
        (
            "GPU-2",
            _and(NO_ANSWER, lambda c: c[CHAINS[1]].update({"x-nvidia-cert-ocsp-status": None})),
            f"GPU-2 {CHAINS[1]}",
        ),
        (
            "GPU-2",
            _and(NO_ANSWER, lambda c: c[CHAINS[0]].update({"x-nvidia-cert-status": "revoked"})),
            f"GPU-2 {CHAINS[0]}",
        ),
        ("GPU-6", lambda c: c.update(measres="fail"), "GPU-6 measres"),
        ("GPU-6", lambda c: c.pop(CHAINS[2]), f"GPU-6 {CHAINS[2]}"),
        ("GPU-6", lambda c: c.update(eat_nonce="00" * 32), "x-nvidia-overall-att-result"),
        ("GPU-6", lambda c: c.pop("x-nvidia-gpu-driver-version"), "x-nvidia-overall-att-result"),
        ("GPU-6", lambda c: c.update({"x-nvidia-attestation-warning": "old"}), "overall-att-result"),
        ("GPU-6", lambda c: c.update(ueid="1"), "GPU 6 names another device"),
        ("SWITCH-3", lambda c: c.update(dbgstat="enabled"), "SWITCH-3: dbgstat"),
    ],
)
def test_a_refusal_comes_before_a_missing_revocation_answer(newer_board, name, change, match):
    newer_board.change["GPU-overall"] = _set(x_nvidia_overall_att_result=False)
    newer_board.change["GPU-2"] = NO_ANSWER
    with pytest.raises(VerifierUnavailable, match="no signed and fresh answer"):
        verify(newer_board)
    newer_board.change[name] = change
    with pytest.raises(ValueError, match=match):
        verify(newer_board)


def test_an_update_comes_before_asking_again(newer_board):
    for prefix, count in (("GPU-", 8), ("SWITCH-", 4)):
        newer_board.change = {"GPU-2": NO_ANSWER}
        for index in range(count):
            newer_board.change[f"{prefix}{index}"] = not_judged
        with pytest.raises(UpdateRequired, match=f"only in a claims version newer .*{UPDATE}"):
            verify(newer_board)


def test_in_3_0_the_revocation_status_decides_alone(monkeypatch):
    service = nv.Nras(nv.Board(1))
    nv.install(monkeypatch, service)
    service.change["GPU-0"] = lambda claims: claims[CHAINS[1]].update(dict.fromkeys(REVOCATION, False))
    assert verify(service) == "none"


def test_an_overall_refusal_without_a_missed_claim_stays_one(newer):
    newer.change["GPU-overall"] = _set(x_nvidia_overall_att_result=False)
    with pytest.raises(ValueError, match="x-nvidia-overall-att-result is not True$"):
        verify(newer)


def test_a_field_below_its_reference_value_is_refused_as_nvidia_reports_it(newer):
    records = [{"id": 37, "name": "FSP_UCODE_MIN_SVN", "goldenType": "MIN_SVN", "goldenValue": 5}]
    newer.change["GPU-overall"] = _set(x_nvidia_overall_att_result=False)
    newer.change["GPU-0"] = _set(measres="fail", x_nvidia_mismatch_opaque_data_records=records)
    with pytest.raises(ValueError, match=r"does not accept the GPUs.*required: GPU-0 measres\)"):
        verify(newer)


def test_what_4_0_reports_beside_its_verdict_does_not_decide(newer):
    newer.change["GPU-0"] = _set(
        x_nvidia_attester_claims={"FSP_UCODE_MIN_SVN": 4},
        x_nvidia_mismatch_opaque_data_records=None,
    )
    assert verify(newer) == "none"


# ------------------------------------------------------------------------- NVIDIA's answers


def _wrong(expected):
    if expected is True:
        return False
    if isinstance(expected, dict):
        return {**expected, "x-nvidia-cert-ocsp-status": "revoked"}
    return "enabled"


@pytest.mark.parametrize(
    ("name", "claim"),
    [("GPU-7", claim) for claim in sorted(POLICY["device_required"])]
    + [("SWITCH-3", claim) for claim in sorted(POLICY["switch_required"])],
)
def test_every_required_claim_counts(eight, name, claim):
    section = "device_required" if name.startswith("GPU") else "switch_required"
    eight.change[name] = lambda claims: claims.update({claim: _wrong(POLICY[section][claim])})
    with pytest.raises(ValueError, match=f"{name}.*{claim}"):
        verify(eight)
    eight.change[name] = lambda claims: claims.pop(claim)
    with pytest.raises(ValueError, match=f"{name}.*{claim}"):
        verify(eight)


def _set(**values):
    return lambda claims: claims.update({k.replace("_", "-"): v for k, v in values.items()})


@pytest.mark.parametrize("prefix", ["GPU-", "SWITCH-"])
@pytest.mark.parametrize(
    ("token", "change", "match"),
    [
        ("overall", _set(x_nvidia_overall_att_result=False), "x-nvidia-overall-att-result"),
        ("overall", lambda c: c.update(eat_nonce="00" * 32), "eat_nonce is missing or foreign"),
        ("overall", lambda c: c.update(iss="https://other.example"), "iss differs"),
        ("overall", lambda c: c["submods"].popitem(), "submods keys differ"),
        (
            "overall",
            lambda c: c["submods"].update(dict.fromkeys(c["submods"], ["DIGEST", ["SHA-256", "0"]])),
            "does not name the token of",
        ),
        ("2", lambda c: c.update(eat_nonce="00" * 32), "eat_nonce is missing or foreign"),
        ("2", lambda c: c.update(iss="https://other.example"), "iss differs"),
        ("2", _set(x_nvidia_attestation_warning="old"), "attestation warning"),
        ("2", lambda c: c.update(ueid="1"), "names another device"),
        ("2", lambda c: c.pop("ueid"), "names another device"),
        ("2", lambda c: c.update(hwmodel="GB100"), "names another device"),
    ],
)
def test_an_answer_for_other_evidence_is_refused(eight, prefix, token, change, match):
    eight.change[f"{prefix}{token}"] = change
    with pytest.raises(ValueError, match=match):
        verify(eight)


def test_tokens_that_agree_on_another_issuer_are_refused(one):
    for name in ("GPU-overall", "GPU-0"):
        one.change[name] = lambda claims: claims.update(iss="https://other.example")
    with pytest.raises(ValueError, match="iss differs"):
        verify(one)


def test_a_false_verdict_names_the_claims_nvidia_did_not_confirm(one):
    one.change["GPU-overall"] = _set(x_nvidia_overall_att_result=False)
    one.change["GPU-0"] = lambda claims: claims.update(measres="fail")
    with pytest.raises(ValueError, match=r"does not accept the GPUs.*required: GPU-0 measres\)"):
        verify(one)


@pytest.mark.parametrize("name", ["GPU-overall", "GPU-6", "SWITCH-overall", "SWITCH-3"])
def test_a_token_the_named_key_did_not_sign_is_refused(eight, monkeypatch, name):
    original = eight.token
    eight.change[name] = lambda claims: claims.update(other=True)

    def token(claims):
        eight.signer = nv.key("another signer" if "other" in claims else "nras")
        return original(claims)

    monkeypatch.setattr(eight, "token", token)
    with pytest.raises(ValueError, match="not signed by the key it names"):
        verify(eight)


@pytest.mark.parametrize("route", ["gpu", "switch"])
@pytest.mark.parametrize("status", sorted(gpu_nras.REFUSED_STATUSES))
def test_evidence_nvidia_cannot_take_is_refused(eight, route, status):
    eight.status[route] = status
    with pytest.raises(ValueError, match=f"refuses the evidence .HTTP {status}"):
        verify(eight)


# ------------------------------------------------------------------------------ no verdict




def answering(service, *, post=None, keys=None):
    """``service`` with the body of its answers (``post``) or of its key list (``keys``) replaced."""

    def respond(request):
        body = post if request.method == "POST" else keys
        return service(request) if body is None else httpx.Response(200, content=body)

    return respond


@pytest.mark.parametrize(
    "answer",
    [b"", b"{}", b"[]", b"null", b"<html>sign in</html>", b'[["JWT", 1], {}]', b'[["JWT", "x"], []]'],
)
def test_an_answer_that_is_no_verdict_document_is_no_verdict(one, monkeypatch, answer):
    nv.install(monkeypatch, answering(one, post=answer))
    with pytest.raises(VerifierUnavailable, match=f"other than a verdict: {AGAIN}"):
        verify(one)


@pytest.mark.parametrize("keys", [b"", b"{}", b"[]", b'{"keys": []}', b"<html>sign in</html>"])
def test_a_key_list_that_is_none_is_no_verdict(one, monkeypatch, keys):
    nv.install(monkeypatch, answering(one, keys=keys))
    with pytest.raises(VerifierUnavailable, match=f"other than its key list: {AGAIN}"):
        verify(one)


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda key: key.update(kid="an older key"), "no key for kid"),
        (lambda key: key.pop("x5c"), "has no x5c"),
        (lambda key: key.update(x5c=["AAAA"]), "not a DER certificate"),
        (lambda key: key["x5c"].reverse(), "not issued by"),
    ],
)
def test_a_key_list_that_cannot_verify_the_answer_is_no_verdict(one, monkeypatch, change, match):
    document = one.keys()
    change(document["keys"][0])
    nv.install(monkeypatch, answering(one, keys=json.dumps(document).encode()))
    with pytest.raises(VerifierUnavailable, match=f"{match}.*: {AGAIN}"):
        verify(one)


@pytest.mark.parametrize("name", ["the certificate", "its issuer"])
def test_a_signing_certificate_that_is_not_pinned_asks_for_the_current_client(
    one, monkeypatch, name
):
    if name == "the certificate":
        monkeypatch.setattr(gpu_nras, "load_policy", nv._PACKAGED)
    else:
        document = one.keys()
        document["keys"][0]["x5c"].pop()
        nv.install(monkeypatch, answering(one, keys=json.dumps(document).encode()))
    with pytest.raises(UpdateRequired, match=f"does not know: {UPDATE}"):
        verify(one)


@pytest.mark.parametrize("prefix", ["GPU-", "SWITCH-"])
@pytest.mark.parametrize("version", ["3.1", "4.1", "5.0", "2.0", None])
def test_another_claims_version_asks_for_the_current_client(eight, prefix, version):
    eight.change[f"{prefix}overall"] = _set(x_nvidia_ver=version)
    with pytest.raises(UpdateRequired, match=f"NVIDIA answers in version .*: {UPDATE}"):
        verify(eight)


def test_tokens_of_another_algorithm_are_no_verdict(one, monkeypatch):
    def token(claims):
        return jwt.encode(claims, "k" * 64, algorithm="HS256", headers={"kid": nv.KID})

    monkeypatch.setattr(one, "token", token)
    with pytest.raises(VerifierUnavailable, match=f"InvalidAlgorithmError.*: {AGAIN}"):
        verify(one)


def test_a_refusal_of_the_gpus_counts_whatever_the_switch_answer_is(eight):
    eight.change["GPU-3"] = lambda claims: claims.update(dbgstat="enabled")
    eight.change["SWITCH-overall"] = _set(x_nvidia_ver="4.0")
    with pytest.raises(ValueError, match="GPU-3: dbgstat"):
        verify(eight)


@pytest.mark.parametrize("route", ["gpu", "switch", "jwks.json"])
@pytest.mark.parametrize(
    ("status", "match"),
    [
        (503, "answered HTTP 503"),
        (429, "answered HTTP 429"),
        (403, "answered HTTP 403"),
        (302, "answered HTTP 302"),
        (httpx.ConnectError("x"), "no answer .*ConnectError.*this computer reaches https://nras"),
        (httpx.ReadTimeout("x"), "no answer .*ReadTimeout"),
    ],
)
def test_no_answer_is_no_verdict(eight, route, status, match):
    eight.status[route] = status
    with pytest.raises(VerifierUnavailable, match=match) as info:
        verify(eight)
    assert not isinstance(info.value, UpdateRequired)


@pytest.mark.parametrize(
    ("name", "value"), [("HTTPS_PROXY", "other://proxy.example"), ("SSL_CERT_FILE", "/missing.pem")]
)
def test_settings_no_request_can_be_made_with_are_no_verdict(one, monkeypatch, name, value):
    monkeypatch.setattr(gpu_nras, "_client", CLIENT)
    monkeypatch.setenv(name, value)
    with pytest.raises(VerifierUnavailable, match="proxy and certificate settings"):
        verify(one)


def test_a_key_set_that_is_refused_is_no_verdict(one):
    one.status["jwks.json"] = 400
    with pytest.raises(VerifierUnavailable, match="answered HTTP 400"):
        verify(one)


def test_the_two_outcomes_are_apart():
    assert not issubclass(VerifierUnavailable, ValueError)


def test_an_answer_over_the_limit_is_no_verdict(one, monkeypatch):
    monkeypatch.setattr(nras, "MAX_ANSWER_BYTES", 100)
    with pytest.raises(VerifierUnavailable, match="more than 100 bytes"):
        verify(one)


def test_the_exchange_is_bounded(one, monkeypatch):
    async def never(_evidence):
        await asyncio.sleep(60)

    monkeypatch.setattr(gpu_nras, "ask", never)
    monkeypatch.setattr(gpu_nras, "EXCHANGE_SECONDS", 0.05)
    gpus, _ = one.board.evidence()
    with pytest.raises(VerifierUnavailable, match="within 0.05 s"):
        asyncio.run(gpu_verify.verify_nvidia(gpus, nv.NONCE, 0.01, gpu_count=1))


@pytest.mark.parametrize("seconds", [-3600, 3601])
def test_a_wrong_clock_is_no_verdict(one, monkeypatch, seconds):
    monkeypatch.setattr(gpu_nras, "_now", lambda: nv.NOW + seconds)
    with pytest.raises(VerifierUnavailable, match="set the clock and try again"):
        verify(one)


# -------------------------------------------------------- the owner verification that uses it


OWNER_NONCE, SPKI = "ab" * 32, "cd" * 32
GPU = {
    "count": 1,
    "identifiers": ["h200"],
    "profile_id": "h200-8gpu-spt",
    "profile_contract_sha256": "9" * 64,
    "shape_id": "h200-8gpu-spt-1gpu-n0",
    "guest_pci_slots": ["0000:01:00.0"],
}
PLACEMENT = {
    "server_id": "server",
    "config_id": "config",
    "lease_id": "lease",
    "lease_generation": 1,
    "host_boot_generation": 1,
    "process_incarnation": "process",
    "cert_spki_sha256": SPKI,
}


def owner_verification(monkeypatch, service):
    """The ``nvidia_evidence`` row of an instance whose other checks passed."""
    from types import SimpleNamespace

    challenge = gpu_verify.gpu_nonce(OWNER_NONCE, SPKI)
    service.nonce = challenge
    for unit in service.board.gpus:
        unit.nonce = challenge
    policy = ExpectedGpuManifest.model_validate(GPU)
    document = {
        "schema": "chutes.gpu-owner-evidence.v1",
        "nonce": OWNER_NONCE,
        "gpu_nonce": challenge,
        "placement_binding": PLACEMENT,
        "gpu": policy.model_dump(),
        "gpu_uuids": ["GPU-0"],
        "evidence": service.board.evidence()[0],
        "nvswitch_evidence": [],
    }

    async def fetched(*_args):
        return document, None

    monkeypatch.setattr(verifier, "_fetch_owner_document", fetched)
    result = SimpleNamespace(checks=[], gpu_placement_binding=None)
    asyncio.run(
        verifier._verify_owner_gpu(
            "host", 1, SimpleNamespace(gpu=policy), OWNER_NONCE, "", SPKI, 5, "token", result
        )
    )
    (row,) = result.checks
    return row


def test_the_owner_verification_passes_on_nvidias_verdict(one, monkeypatch):
    counts = []
    original = gpu_verify.nvidia_verdict

    async def verdict(*args, **kwargs):
        counts.append(kwargs["gpu_count"])
        return await original(*args, **kwargs)

    monkeypatch.setattr(gpu_verify, "nvidia_verdict", verdict)
    row = owner_verification(monkeypatch, one)
    assert row.passed and row.detail.endswith("attested multi-GPU mode: none")
    assert counts == [GPU["count"]]


def test_the_owner_verification_fails_on_a_refused_verdict(one, monkeypatch):
    one.change["GPU-0"] = lambda claims: claims.update(dbgstat="enabled")
    row = owner_verification(monkeypatch, one)
    assert row.passed is False and "GPU-0: dbgstat" in row.detail


def test_the_owner_verification_ends_without_a_verdict_when_nvidia_does_not_answer(
    one, monkeypatch
):
    one.status["gpu"] = 503
    with pytest.raises(VerifierUnavailable):
        owner_verification(monkeypatch, one)


# --------------------------------------------- recorded evidence, NVIDIA's pinned certificates


def recorded_devices(name):
    case = inference_vectors.load(name)
    entry = case.entry()
    switches = json.loads(entry.get("nvswitch_evidence_raw") or "[]")
    return case, entry["gpu_evidence"], switches


def test_a_recorded_gpu_passes_with_nvidias_recorded_answer(monkeypatch):
    case, gpus, _ = recorded_devices("pro6000-1.5.0-one-gpu")
    answered = int(inference_vectors.iso(case.meta["nras_answered_at"]).timestamp())

    def service(request):
        body = case.nras_answer if request.method == "POST" else case.jwks
        return httpx.Response(200, content=body)

    monkeypatch.setattr(
        gpu_nras, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(service))
    )
    monkeypatch.setattr(gpu_nras, "_now", lambda: answered)
    assert asyncio.run(gpu_verify.verify_nvidia(gpus, case.n.hex(), 5, gpu_count=1)) == "none"


def test_a_recorded_h200_board_is_read_and_its_gpu_answer_passes():
    case, gpus, switches = recorded_devices("h200-1.6.0")
    assert (len(gpus), len(switches)) == (8, 4)
    evidence = gpu_nras.read_evidence(gpus, case.n.hex(), switches, gpu_count=8)
    assert evidence.mode == "protected-pcie"
    answered = int(inference_vectors.iso(case.meta["nras_answered_at"]).timestamp())
    gpu_nras.check_answer(
        rules.GPU_LEG,
        case.nras_answer,
        case.n.hex(),
        evidence.gpus,
        nras.parse_gpu_keys(case.jwks),
        answered,
    )
    with pytest.raises(ValueError, match="evidence of their NVSwitches is missing"):
        gpu_nras.read_evidence(gpus, case.n.hex(), gpu_count=8)
    with pytest.raises(ValueError, match="covers 8 and 3"):
        gpu_nras.read_evidence(gpus, case.n.hex(), switches[:3], gpu_count=8)
