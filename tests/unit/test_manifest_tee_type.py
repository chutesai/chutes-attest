"""One rule for a manifest's TEE type, and no unknown key in its measurement blocks.

The manifest's validator and the verifier's dispatcher read ``tee_type`` the same way
(``manifest.canonical_tee_type``), so a manifest is verified as the TEE it was validated as, and
a Google Cloud SNP manifest needs its vTPM PCRs however its type is spelt. The SNP and TDX
measurement blocks refuse an unknown key instead of ignoring it.
"""

import asyncio

import pytest
from pydantic import ValidationError

from chutes_attest import verifier
from chutes_attest.manifest import MeasurementManifest, canonical_tee_type

SNP = {
    "measurement": "F" * 96,
    "policy": 0x30000,
    "processor_model": "Milan",
    "min_tcb": {"bootloader": 4, "tee": 0, "snp": 22, "microcode": 213},
    "expected_vmpl": 0,
}
TDX = {name: "A" * 96 for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}


def _manifest(tee_type, **blocks):
    return {
        "image": "img",
        "image_version": "1.0.0",
        "provider": blocks.pop("provider", "gcp"),
        "tee_type": tee_type,
        **blocks,
    }


@pytest.mark.parametrize(
    "name,canonical",
    [
        ("tdx", "tdx"),
        ("TDX", "tdx"),
        ("sev-snp", "sev-snp"),
        (" SEV-SNP ", "sev-snp"),
        ("snp", "sev-snp"),
        ("amd-snp", "sev-snp"),
    ],
)
def test_the_tee_type_names(name, canonical):
    assert canonical_tee_type(name) == canonical
    blocks = {"snp": SNP, "provider": "bare-metal"} if canonical == "sev-snp" else {"measurements": TDX}
    assert MeasurementManifest.model_validate(_manifest(name, **blocks)).tee_type == canonical


@pytest.mark.parametrize("name", ["sgx", "", "sev", "tdx2", None, 1])
def test_an_unknown_tee_type_is_refused(name):
    with pytest.raises(ValueError):
        canonical_tee_type(name)
    with pytest.raises(ValidationError):
        MeasurementManifest.model_validate(_manifest(name, measurements=TDX))


def test_a_google_cloud_snp_manifest_needs_its_vtpm_pcrs_however_its_type_is_spelt():
    """A TDX block beside the SNP one does not make an SNP manifest a TDX one."""
    for name in ("sev-snp", " sev-snp", "SEV-SNP", "amd-snp"):
        with pytest.raises(ValidationError, match="vtpm_pcrs"):
            MeasurementManifest.model_validate(_manifest(name, snp=SNP, measurements=TDX))


def test_the_dispatcher_verifies_a_manifest_as_its_own_tee():
    snp = MeasurementManifest.model_validate(_manifest("sev-snp", snp=SNP, provider="bare-metal"))
    with pytest.raises(ValueError, match="another TEE than the manifest"):
        asyncio.run(verifier.verify_instance("127.0.0.1", 9, manifest=snp, tee_type="tdx"))
    tdx = MeasurementManifest.model_validate(_manifest("tdx", measurements=TDX))
    with pytest.raises(ValueError, match="another TEE than the manifest"):
        asyncio.run(verifier.verify_instance("127.0.0.1", 9, manifest=tdx, tee_type="snp"))
    with pytest.raises(ValueError, match="tee_type must be one of"):
        asyncio.run(verifier.verify_instance("127.0.0.1", 9, tee_type="sgx"))


@pytest.mark.parametrize(
    "blocks",
    [
        {"snp": {**SNP, "min_tcb_fmc": 1}, "provider": "bare-metal"},
        {"snp": {**SNP, "measurments": "F" * 96}, "provider": "bare-metal"},
        {"measurements": {**TDX, "rtmr4": "A" * 96}},
        {"measurements": {**TDX, "td_identities": {}}},
    ],
)
def test_an_unknown_key_in_a_measurement_block_is_refused(blocks):
    tee_type = "sev-snp" if "snp" in blocks else "tdx"
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        MeasurementManifest.model_validate(_manifest(tee_type, **blocks))
