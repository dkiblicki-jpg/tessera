# Pinned Android Key Attestation roots

`google-attestation-roots.json` contains the PEM array downloaded from
`https://android.googleapis.com/attestation/root` with
`npx attestkit-fetch-roots` on 2027-01-01. The verifier trusts every current
Google root; do not remove older roots while devices may still use them.

SHA-256 fingerprints observed at download time:

- `CE:DB:1C:B6:DC:89:6A:E5:EC:79:73:48:BC:E9:28:67:53:C2:B3:8E:E7:1C:E0:FB:E3:4A:9A:12:48:80:0D:FC`
  (`serialNumber=f92009e853b6b045`)
- `6D:9D:B4:CE:6C:5C:0B:29:31:66:D0:89:86:E0:57:74:A8:77:6C:EB:52:5D:9E:43:29:52:0D:E1:2B:A4:BC:C0`
  (`CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US`)
- `18:6B:2E:7E:EB:8D:5B:6A:64:4F:B6:CF:26:D0:3F:FE:D2:5C:80:3D:A1:FB:77:91:D7:98:DA:C3:90:C4:AE:28`
  (`CN=PQC Key Attestation CA1`)

Update this file before Google root rotation and compare the fingerprints with
Google's published key-attestation documentation. Revocation is checked online
through Google's attestation status endpoint; an unavailable revocation service
fails registration closed (it does not disable attestation).
