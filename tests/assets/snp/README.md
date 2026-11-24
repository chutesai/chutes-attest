# AMD SEV-SNP and GCE vectors

Real reports, VCEKs and AMD KDS material (the chip ids are those every user attesting on these
hosts sees):

- `report.bin`, `vcek.der`: a bare-metal EPYC 9124 (Genoa) report and its VCEK (serial 0, as every
  real VCEK);
- `genoa-report-20261102.bin`, `genoa-vcek-20261102.der`, `kds-genoa-cert_chain.pem`: a version-5
  bare-metal Genoa report, its VCEK and AMD KDS's Genoa ASK/ARK chain;
- `kds-genoa/cert_chain.pem`, `kds-genoa/crl.der`: the Genoa chain and CRL as AMD KDS serves them;
- `kds-genoa-crl-20261103.der`: the ARK-Genoa product CRL read on 2026-11-03;
- `siena-report-20261103.bin`, `siena-vcek-20261103.der`: an EPYC 8224P (Siena) report and the VCEK
  AMD KDS serves for it under `/vcek/v1/Genoa/`;
- `turin-report.bin`, `turin-vcek.der`, `turin-vcek-current-tcb.der`, `kds-turin-cert_chain.pem`: an
  EPYC 9755 (Turin) version-4 report, the KDS VCEKs of its REPORTED_TCB and CURRENT_TCB, and the
  Turin ASK/ARK chain;
- `gcp-report.bin`, `gcp-aux.bin`, `gcp-report-20261003.bin`, `gcp-aux-20261003.bin`: GCP N2D
  (Milan) reports with their GHCB certificate tables;
- `gcp-ak-intermediate.pem`: Google's us-central1 EK/AK CA Intermediate.
