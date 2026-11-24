# Test assets

- `quote.bin`: an Intel TDX version-4 quote from a bare-metal TDX host, with its PCK certificate
  chain. The quote-parser, collateral-fetch and offline tests read it, and
  `tests/vectors/tdx_policy/v1/index.json` pins its sha256.
- `gce/`, `gcp_tdx_offline/`, `snp/`: Google, GCP TDX and AMD SEV-SNP evidence; each directory's
  README lists its files.
