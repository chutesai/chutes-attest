"""Closed Protected-PCIe fabric topology (derived from NVIDIA's reference
``ppcie/verifier/src/topology/validate_topology.py`` with the platform's strengthening).

``n`` is the number of GPU items and ``m`` the number of switch items of the run (the caller compares ``n``
with its lease and ``m`` with the profile's ``nvswitch_count``); the reference's constants 8/4 and its
``and`` gate are never used.

- Per GPU: ``S_g`` = the distinct non-zero ``SWITCH_PDI`` entries in the reference's little-endian hex; ``|S_g|
  == m`` and ``S_g`` identical on every GPU (= ``S``).
- Per switch: ``DEVICE_PDI`` as raw hex (the reference's switch-side encoding), pairwise distinct, and the set of
  them equals ``S`` — a bijection (the reference checks membership only, so a duplicated switch report passes
  there).
- Per switch: the distinct non-zero ``SWITCH_GPU_PDIS`` count equals ``n`` and the set is identical on every
  switch (the reference counts a zero PDI as a member).

Each of the ``n`` distinct attested GPUs signs links to exactly the ``m`` attested switches and each switch lists
exactly ``n`` GPUs, so no foreign GPU shares the fabric and no attested GPU links to an unattested switch (under
the reference's own premise that genuine reports list every wired peer).
"""

from __future__ import annotations

from dataclasses import dataclass

from chutes_attest.inference_evidence.nvattest.spdm import GpuReport, SwitchReport


class TopologyError(ValueError):
    """The signed fabric does not close on exactly the attested GPUs and switches (decided negative)."""


@dataclass(frozen=True)
class FabricTopology:
    gpu_count: int
    switch_count: int
    switch_pdis: tuple[str, ...]
    gpu_pdis: tuple[str, ...]

    def document(self) -> dict:
        return {
            "gpu_count": self.gpu_count,
            "switch_count": self.switch_count,
            "switch_pdis": list(self.switch_pdis),
            "gpu_pdis": list(self.gpu_pdis),
        }


def validate_topology(
    gpus: list[GpuReport], switches: list[SwitchReport]
) -> FabricTopology:
    gpu_count = len(gpus)
    switch_count = len(switches)
    if gpu_count < 1 or switch_count < 1:
        raise TopologyError(
            "a Protected-PCIe fabric needs at least one GPU and one switch"
        )

    common: frozenset[str] | None = None
    for index, gpu in enumerate(gpus):
        linked = gpu.switch_pdi_set()
        if len(linked) != switch_count:
            raise TopologyError(
                f"GPU {index} links to {len(linked)} distinct switches, the run attests {switch_count}"
            )
        if common is None:
            common = linked
        elif linked != common:
            raise TopologyError(
                f"GPU {index} links to a different switch set than GPU 0"
            )
    assert common is not None

    device_pdis: list[str] = []
    for index, switch in enumerate(switches):
        if switch.device_pdi is None:
            raise TopologyError(f"switch {index} signs no DEVICE_PDI")
        device_pdis.append(switch.device_pdi)
    if len(set(device_pdis)) != len(device_pdis):
        raise TopologyError("two switch reports sign the same DEVICE_PDI")
    if set(device_pdis) != set(common):
        raise TopologyError(
            "the attested switches are not exactly the switches the GPUs link to"
        )

    listed: frozenset[str] | None = None
    for index, switch in enumerate(switches):
        gpu_pdis = switch.gpu_pdi_set()
        if len(gpu_pdis) != gpu_count:
            raise TopologyError(
                f"switch {index} lists {len(gpu_pdis)} distinct GPUs, the run attests {gpu_count}"
            )
        if listed is None:
            listed = gpu_pdis
        elif gpu_pdis != listed:
            raise TopologyError(
                f"switch {index} lists a different GPU set than switch 0"
            )
    assert listed is not None

    return FabricTopology(
        gpu_count=gpu_count,
        switch_count=switch_count,
        switch_pdis=tuple(sorted(common)),
        gpu_pdis=tuple(sorted(listed)),
    )
