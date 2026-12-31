# Server CycloneDX SBOM evidence — 2026-12-31

Local production-dependency SBOM attempt for the server.

```powershell
cd server
npx --yes @cyclonedx/cyclonedx-npm@4.2.0 --omit dev --ignore-npm-errors `
  --validate --of JSON -o ..\.tmp\server-sbom.cdx.json
```

Result:

- CycloneDX JSON, spec 1.6, **490 components**, ~787 KB.
- `--omit dev` excludes dev-only dependencies.
- `--ignore-npm-errors` was required because the server uses pnpm's
  node_modules layout and the CycloneDX tool's `npm ls` traversal reports
  missing optional/test peer packages; this is a local generation limitation,
  not a clean npm-lock SBOM.
- Output is under ignored `.tmp/`, not committed.
- The CI `sbom` job uses `anchore/sbom-action@v0` with Syft and produces the
  release server SBOM; that job remains unobserved in this environment.

Not verified:

- Syft/CI-produced server SBOM;
- SBOM signature/provenance (SLSA), independent validation or license gate;
- vulnerability correlation (OSV/Dependency-Track).
