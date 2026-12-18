"""The copies of the Chutes API's GPU appraisal (``chutes_attest/inference_evidence/nvattest``) are
the files chutesai/chutes-sandboxes 0.8.4 carries, with only the package name changed, and the
packaged policy is the one ``nras.POLICY_SHA256`` pins.

Each copy, with this package's name replaced by the verifier's own (``chutes_nvattest``), has the
sha256 below: the same digests chutes-sandboxes pins for its copies of the verifier's files. A
change to a copy fails here until the digest is updated on purpose."""

from __future__ import annotations

import ast
import hashlib
import sys
from pathlib import Path

import chutes_attest.inference_evidence.nvattest as copies
from chutes_attest.inference_evidence import nras

COPY = Path(copies.__file__).resolve().parent
PACKAGE = "chutes_attest.inference_evidence.nvattest"
OWNER_PACKAGE = "chutes_nvattest"
OWNER_SHA256 = {
    "jwks.py": "574a118be0aa5785de49c5a6df1238e19648a99e0f2fe2027485ed9210f9f05a",
    "policy.py": "192614fff1b6df317693982e81f987ce1d3c6abc6873c6093ce4b1180e889b1c",
    "policy/gpu_claims_v3.json": "52db81ae2eee2a4a35910d1e1b946b628a2ec4c3fdf827f3a06fae81e02cce1e",
    "spdm.py": "0176a85943c6795fd53849c216c90b113d25ec6dcc735eab5874bb06cc02d3ca",
    "chain.py": "92982c81b94fb20588c37e321cd975b96c3fc5b7ff631aa5925b3f2f56c55bd9",
    "topology.py": "5759886218548cb0d7ae54cbc8d3528de5f5109205d363b122300c6138ab74d6",
}
RENAMED = {"policy.py": 6, "topology.py": 1}


def test_each_copy_is_the_owners_file_with_the_package_name_changed():
    for name, digest in OWNER_SHA256.items():
        text = (COPY / name).read_bytes()
        assert text.count(PACKAGE.encode()) == RENAMED.get(name, 0), name
        restored = text.replace(PACKAGE.encode(), OWNER_PACKAGE.encode())
        assert hashlib.sha256(restored).hexdigest() == digest, name


def test_environment_holds_only_misconfigured_error():
    tree = ast.parse((COPY / "environment.py").read_text())
    classes = [node.name for node in tree.body if isinstance(node, ast.ClassDef)]
    assert classes == ["MisconfiguredError"]
    assert not [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]


def test_the_packaged_policy_is_the_pinned_one():
    assert (
        nras.load_policy().sha256 == nras.POLICY_SHA256 == OWNER_SHA256["policy/gpu_claims_v3.json"]
    )


def test_importing_the_profile_loads_neither_pyjwt_nor_the_copies():
    import subprocess

    code = (
        "import sys, chutes_attest.inference_evidence\n"
        "assert 'jwt' not in sys.modules\n"
        f"assert '{PACKAGE}.jwks' not in sys.modules\n"
        "assert 'requests' not in sys.modules\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)
