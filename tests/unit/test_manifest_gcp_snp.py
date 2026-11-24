"""GCP SEV-SNP manifests must pin vtpm_pcrs.

On GCP the SNP launch measurement covers only Google's firmware, so without pinned GCE vTPM PCRs
nothing would identify the image. The manifest model refuses that shape at load time.
"""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_REPO = Path(__file__).resolve().parents[2]
_ATTEST_SRC = _REPO
if str(_ATTEST_SRC) not in sys.path:
    sys.path.insert(0, str(_ATTEST_SRC))

from chutes_attest import manifest as manifest_module  # noqa: E402
from chutes_attest.manifest import (  # noqa: E402
    ManifestSignatureError,
    MeasurementManifest,
    verify_manifest_key_signature,
)


_SNP_BLOCK = {
    "measurement": "F" * 96,
    "policy": 0x30000,
    "processor_model": "Genoa",
    "min_tcb": {"bootloader": 7, "tee": 0, "snp": 23, "microcode": 72},
    "expected_vmpl": 0,
}
_GCP_FLAGS = {"2": True, "3": False, "4": False, "5": False}


def _manifest(provider: str, vtpm_pcrs=None, vtpm_security_flags=None):
    snp = dict(_SNP_BLOCK)
    if vtpm_pcrs:
        snp["vtpm_pcrs"] = vtpm_pcrs
    if vtpm_security_flags is not None:
        snp["vtpm_security_flags"] = vtpm_security_flags
    return {
        "schema_version": 1,
        "image": "chutes-cpu-tee",
        "image_version": "1.0.0",
        "provider": provider,
        "tee_type": "sev-snp",
        "snp": snp,
    }


def test_gcp_snp_manifest_without_vtpm_pcrs_rejected():
    with pytest.raises(ValueError, match="vtpm_pcrs"):
        MeasurementManifest.model_validate(_manifest("gcp"))


_PCRS = {"4": "4" * 64, "7": "7" * 64, "8": "1" * 64, "9": "2" * 64}


def test_gcp_snp_manifest_with_vtpm_pcrs_loads():
    m = MeasurementManifest.model_validate(
        _manifest(
            "gcp",
            dict(_PCRS),
            _GCP_FLAGS,
        )
    )
    assert m.snp.vtpm_pcrs == _PCRS
    assert m.snp.vtpm_security_flags == _GCP_FLAGS


def test_required_vtpm_pcr_set_constant():
    """The PCR set every GCP SEV-SNP manifest pins."""
    assert manifest_module.REQUIRED_VTPM_PCRS == ("4", "7", "8", "9")


@pytest.mark.parametrize("missing", ["4", "7", "8", "9"])
def test_gcp_snp_manifest_missing_a_required_pcr_is_refused(missing):
    """Each of PCR4, PCR7, PCR8 and PCR9 is required."""
    pcrs = {index: value for index, value in _PCRS.items() if index != missing}
    with pytest.raises(ValueError, match=rf"missing \['{missing}'\]"):
        MeasurementManifest.model_validate(_manifest("gcp", pcrs, _GCP_FLAGS))


def test_extra_vtpm_pcr_indices_are_tolerated():
    pcrs = {**_PCRS, "14": "e" * 64}
    m = MeasurementManifest.model_validate(_manifest("gcp", pcrs, _GCP_FLAGS))
    assert m.snp.vtpm_pcrs == pcrs


def test_bare_metal_snp_manifest_needs_no_vtpm_pcrs():
    """Bare-metal SNP binds image identity in the launch measurement (direct-kernel boot)."""
    m = MeasurementManifest.model_validate(_manifest("bare-metal"))
    assert m.snp.vtpm_pcrs is None


@pytest.mark.parametrize(
    "min_tcb",
    [
        {"bootloader": 7, "tee": 0, "snp": 23},
        {"Bootloader": 7, "tee": 0, "snp": 23, "microcode": 72},
        {
            "bootloader": 7,
            "Bootloader": 7,
            "tee": 0,
            "snp": 23,
            "microcode": 72,
        },
        {"bootloader": "7", "tee": 0, "snp": 23, "microcode": 72},
        {"bootloader": 7.0, "tee": 0, "snp": 23, "microcode": 72},
        {"bootloader": True, "tee": 0, "snp": 23, "microcode": 72},
        {"bootloader": 7, "tee": 0, "snp": 23, "microcode": 256},
    ],
)
def test_manifest_rejects_malformed_min_tcb(min_tcb):
    manifest = _manifest("bare-metal")
    manifest["snp"]["min_tcb"] = min_tcb
    with pytest.raises(ValueError, match="min_tcb"):
        MeasurementManifest.model_validate(manifest)


@pytest.mark.parametrize("vmpl", [None, True, "0", 0.0, -1, 4])
def test_manifest_requires_actual_bounded_vmpl(vmpl):
    manifest = _manifest("bare-metal")
    if vmpl is None:
        manifest["snp"].pop("expected_vmpl")
    else:
        manifest["snp"]["expected_vmpl"] = vmpl
    with pytest.raises(ValueError, match="expected_vmpl"):
        MeasurementManifest.model_validate(manifest)


@pytest.mark.parametrize(
    "flags",
    [
        None,
        {"2": True, "3": False, "4": False},
        {"2": True, "3": False, "4": False, "5": False, "6": False},
        {"2": True, "3": False, "4": False, "5": "false"},
    ],
)
def test_gcp_manifest_requires_exact_boolean_security_flags(flags):
    manifest = _manifest(
        "gcp",
        dict(_PCRS),
        flags,
    )
    with pytest.raises(ValueError, match="vtpm_security_flags"):
        MeasurementManifest.model_validate(manifest)


def test_key_signature_verification_uses_explicit_cosign_key(monkeypatch, tmp_path):
    manifest_path = tmp_path / "manifest.json"
    signature_path = tmp_path / "manifest.sig"
    key_path = tmp_path / "trusted.pub"
    for path in (manifest_path, signature_path, key_path):
        path.write_text("test")

    calls = []
    monkeypatch.setattr(
        manifest_module.shutil, "which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr(
        manifest_module.subprocess,
        "run",
        lambda command, **kwargs: (
            calls.append((command, kwargs))
            or SimpleNamespace(returncode=0, stdout="Verified OK", stderr="")
        ),
    )

    verify_manifest_key_signature(manifest_path, signature_path, key_path)

    assert calls[0][0] == [
        "/usr/bin/cosign",
        "verify-blob",
        "--key",
        str(key_path),
        "--signature",
        str(signature_path),
        "--insecure-ignore-tlog",
        str(manifest_path),
    ]


def test_key_signature_verification_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(
        manifest_module.shutil, "which", lambda _name: "/usr/bin/cosign"
    )
    monkeypatch.setattr(
        manifest_module.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="invalid signature",
        ),
    )
    with pytest.raises(ManifestSignatureError, match="invalid signature"):
        verify_manifest_key_signature(
            tmp_path / "manifest.json",
            tmp_path / "manifest.sig",
            tmp_path / "trusted.pub",
        )


