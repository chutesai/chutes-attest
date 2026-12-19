"""chutes-api nv-attest ``environment.py``: ``MisconfiguredError`` only, the one name ``policy.py``
imports from it.

A copy (``tools/sync_shared.py``, ``CHUTES_API_NVATTEST_CLASSES``): never edited here.
"""


class MisconfiguredError(Exception):
    """The verifier build or its environment is not the audited one (exit 2, ``misconfigured:``)."""
