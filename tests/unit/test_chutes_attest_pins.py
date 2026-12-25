"""chutes-attest pins dcap-qvl to the one version its module-identity fallback applies to, says so
in its pyproject and README, and its version is at or above every release floor clients check."""

import re
import tomllib
from pathlib import Path

import chutes_attest
from chutes_attest.tdx_policy import DCAP_QVL_AUDITED_VERSION

ATTEST = Path(__file__).resolve().parents[2]
AUDITED_DCAP_QVL = "0.5.3"
PACKAGE_VERSION = "0.13.0"
# The release floors clients check, each named by the behaviour it requires.
VERIFIER_FLOOR = "0.2.0"  # the tagged public-quote slot, dcap-qvl 0.5.3, the policy modules
GCP_TDX_IDENTITY_FLOOR = "0.3.0"  # the GCP TDX instance identity token
SNP_POLICY_V2_RELEASE = "0.4.0"  # AMD Turin
SNP_POLICY_V3_RELEASE = "0.5.0"  # AMD Siena
GCP_TDX_PROVENANCE_RELEASE = "0.6.0"  # Google's provenance of a GCP TDX instance
IMAGE_ENCRYPTION_RELEASE = "0.7.0"  # workload.image_encryption
NO_KEYLOG_RELEASE = "0.7.1"  # pinned_ssl_context writes no TLS key log
GCP_TDX_REGION_RULE_RELEASE = "0.7.2"  # a host-registry zone in the named zone's region
ENDPOINT_ISOLATION_RELEASE = "0.8.0"  # workload.endpoint_isolation
GCE_EKAK_REGIONS_RELEASE = "0.8.1"  # the GCE EK/AK CA Intermediate of every GCP SEV-SNP region
OFFLINE_RELEASE = "0.8.2"  # the offline entry points and NVIDIA appraisal policy version 3
COLLATERAL_SIGNER_RELEASE = "0.8.3"  # the TDX collateral signer pin
RUNTIME_EVENTS_RELEASE = "0.9.0"  # runtime events and owner-held volume key facts
INFERENCE_EVIDENCE_RELEASE = "0.10.0"  # the inference-evidence profile and the e2e-verifier
GPU_SCOPE_RELEASE = "0.11.0"  # the attested GPU count in the answer and the clock code
ATTESTED_WORKLOAD_RELEASE = "0.12.0"  # the attested workload in the answer


def _attest_pyproject() -> dict:
    return tomllib.loads((ATTEST / "pyproject.toml").read_text())


def _release(value: str) -> tuple:
    return tuple(int(part) for part in value.split("."))


def test_dcap_qvl_is_pinned_exactly_to_the_audited_version():
    attest_pin = _attest_pyproject()["tool"]["poetry"]["dependencies"]["dcap-qvl"]
    # An exact version string: no caret, tilde, range or wildcard, so an install can never
    # resolve a version the module-identity fallback does not apply to.
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", attest_pin), attest_pin
    assert attest_pin == AUDITED_DCAP_QVL == DCAP_QVL_AUDITED_VERSION


def test_version_floor_constant():
    """pyproject and ``__version__`` agree, and the version is above every client floor."""
    assert chutes_attest.__version__ == PACKAGE_VERSION
    for floor in (
        VERIFIER_FLOOR,
        GCP_TDX_IDENTITY_FLOOR,
        SNP_POLICY_V2_RELEASE,
        SNP_POLICY_V3_RELEASE,
        GCP_TDX_PROVENANCE_RELEASE,
        IMAGE_ENCRYPTION_RELEASE,
        NO_KEYLOG_RELEASE,
        GCP_TDX_REGION_RULE_RELEASE,
        ENDPOINT_ISOLATION_RELEASE,
        GCE_EKAK_REGIONS_RELEASE,
        OFFLINE_RELEASE,
        COLLATERAL_SIGNER_RELEASE,
        RUNTIME_EVENTS_RELEASE,
        INFERENCE_EVIDENCE_RELEASE,
        GPU_SCOPE_RELEASE,
        ATTESTED_WORKLOAD_RELEASE,
    ):
        assert _release(floor) < _release(PACKAGE_VERSION), floor
    assert _attest_pyproject()["tool"]["poetry"]["version"] == chutes_attest.__version__
    assert "__version__" in chutes_attest.__all__


def test_pyproject_comment_names_the_pinned_version():
    """The pyproject comment names the version it pins."""
    lines = (ATTEST / "pyproject.toml").read_text().splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith("dcap-qvl ="))
    comment = []
    for line in reversed(lines[:index]):
        if not line.startswith("#"):
            break
        comment.insert(0, line.lstrip("# ").strip())
    text = " ".join(comment)
    assert AUDITED_DCAP_QVL in text, text
    assert "0.3.12" not in text
    readme = " ".join((ATTEST / "README.md").read_text().split())
    assert f"`dcap-qvl` {AUDITED_DCAP_QVL}" in readme
    assert "the same library the Chutes validator uses" not in readme
    assert "pip install chutes-attest\n" not in (ATTEST / "README.md").read_text()
    assert "not published on PyPI" in readme


def test_the_command_prints_its_version():
    from typer.testing import CliRunner

    from chutes_attest import cli

    result = CliRunner().invoke(cli.app, ["--version"])
    assert result.exit_code == 0, result.output
    assert result.output.strip() == f"chutes-attest {chutes_attest.__version__}"
