# Releasing

This guide is for maintainers. Public installation instructions are in the README.
Use the version declared in package.json. Published versions are immutable.

## Check a candidate

Push the release commit to `main` and wait for **SDK CI** to succeed. CI retains
the checked package with its source commit and checksums for 14 days.

Run the **Release** workflow from that same `main` commit with publishing disabled:

```sh
gh workflow run release.yml --ref main -f version=0.2.0 -F publish=false
```

The workflow requires the latest push CI run for that exact commit to have
succeeded, then downloads its verified artifact. It does not rerun CI or rebuild.
Missing or expired artifacts stop the release; rerun all jobs in the original
push CI run to recreate them. Inspect the run and download its artifacts. These temporary
artifacts are not registry releases.

## Publish a checked version

Confirm the release commit and tested SDK/sidecar combination, and create the
matching `v0.2.0` tag at that exact main commit. The workflow rejects a missing or
mismatched tag. Its publishing environment allows only `main`.

```sh
gh workflow run release.yml --ref main -f version=0.2.0 -F publish=true
```

An explicit publish run promotes the same verified CI artifact.
There is no additional GitHub reviewer approval. Pull requests, ordinary pushes
and check-only runs do not publish. Inspect both registry availability and the
GitHub release afterward; do not blindly repeat a partially completed upload.

## npm

Package: [@authrail/sdk-node](https://www.npmjs.com/package/@authrail/sdk-node).
The npm package trusts the GitHub Actions workflow `release.yml` in
`AuthRail/authrail-sdk-node` with the `npm` environment and permission to run
`npm publish`. The publish job authenticates with OIDC and uploads the checked
tarball. Inspect the public registry before retrying an interrupted upload.

After publishing, verify `npm install @authrail/sdk-node@0.2.0` in an empty app,
including public TypeScript declarations and the connected Runtime flow.

[npm trusted publishing](https://docs.npmjs.com/trusted-publishers/)
