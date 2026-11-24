# GCE firmware endorsement vectors

- three of Google's `VMLaunchEndorsement` documents, named by the launch value Google indexes them
  under (an SEV-SNP MEASUREMENT or a TDX MRTD): the March (`2d24cf96…`, build `759990ee…`), May
  (`c1ee9c16…`, build `53c558fe…`) and June (`0e017d2f…`, build `a315a017…`) builds;
- `GCE-cc-tcb-root_1.crt`, Google's confidential-computing TCB root (DER), the certificate
  `chutes_attest.gce_endorsement` embeds and checks against its sha256;
- `SHA256SUMS`, covering these files and `../snp/gcp-report-20261003.bin` and
  `../snp/gcp-aux-20261003.bin`.

Google's firmware binaries (`.fd`) are not included; `tests/fixtures/tdvf_synthetic.py` stands in
for them.
