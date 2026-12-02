# ADR 0034: Run-time SHA-256 verification of the bundled reachability analyzer

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

The portable NuGet package bundles the reachability analyzer (`deprisk-reach[.exe]`) for seven platforms next to the tool (ADR 0022, ADR 0033). Until now, `build/verify-package.py` checked each binary's SHA-256 against its `.sha256` sidecar file before publishing, while the CLI itself did not check the binary before starting it. If the bundled binary was modified or replaced on disk after installation (accidentally or by a process that can write to the `analyzers/` directory), DepRisk would execute it without noticing.

## Decision

**Embed the SHA-256 of every bundled analyzer inside `deprisk.dll` at pack time, and verify the bundled binary before every run.**

1. **Embedding at pack time.** When `DepRisk.Cli` is built or packed with `-p:BundleAnalyzers=true`, MSBuild computes the SHA-256 of each staged analyzer binary using its built-in `GetFileHash` task and writes a deterministic UTF-8 text table to `$(IntermediateOutputPath)BundledAnalyzerChecksums.txt`, embedded as the manifest resource `DepRisk.Cli.BundledAnalyzerChecksums.txt`:

   ```text
   # deprisk-bundled-analyzers-sha256 v1
   linux-arm64 <64-lower-hex>
   linux-musl-x64 <64-lower-hex>
   ...
   ```

   Because the resource is compiled into `deprisk.dll`, the hashes travel inside the signed NuGet package together with the CLI code rather than only as adjacent `.sha256` files.

2. **Package verification.** `build/verify-package.py` reads the embedded table out of `tools/net10.0/any/deprisk.dll` and fails the package if the table is missing, malformed, omits any bundled platform, names an unexpected platform, or disagrees with the SHA-256 of any staged analyzer in the `.nupkg`.

3. **Run-time verification.** When `AnalyzerLocator` selects a bundled analyzer (`analyzers/<rid>/deprisk-reach[.exe]`) and the running assembly carries the embedded checksum table:
   - The CLI computes the SHA-256 of the bundled file **before** setting execute permissions (`chmod +x` on Unix) and **before** starting the process.
   - If the embedded table is malformed, does not list `<rid>`, cannot read the file, or the file's SHA-256 does not match the embedded hash, DepRisk refuses to run the analyzer and exits with **exit code 3** (`ExitCode.AuditIntegrityFailure`, printed with the `integrity:` prefix).
   - `deprisk doctor` (table and JSON) checks the bundled analyzer the same way and reports a `warn` on integrity failure instead of crashing.

4. **What is not checked.**
   - An analyzer chosen explicitly via `--analyzer`, the `DEPRISK_REACH` environment variable, or placed next to the CLI as a sibling (`deprisk-reach[.exe]`) is the user's own binary and is **not** checked against the embedded table.
   - A development build from source (without `-p:BundleAnalyzers=true`) has no embedded checksum table and behaves as before.

## Consequences

- Replacing or corrupting a bundled analyzer binary on disk is caught before execution (and before `chmod +x`) in every command that invokes reachability (`reach`, `rank --symbols`, `ci --symbols`, `explain --symbols`, `vex --symbols`, `bench`), with exit code 3.
- `package.yml` tests this end to end on the installed tool: a 1-byte modification of the bundled analyzer causes `deprisk reach` to exit 3 and `deprisk doctor` to warn, while `--analyzer` with an untampered binary still succeeds.
- Zero new NuGet dependencies: hashing uses MSBuild's `GetFileHash` at pack time and `System.Security.Cryptography.SHA256` at run time.

## Known limits

- **Same-directory attacker.** Anyone who can write into the tool's directory can replace `deprisk.dll` together with the analyzer binary, or race the check between hashing and `Process.Start` (TOCTOU). Protecting against a compromised tool directory requires OS-level permissions, Authenticode/Apple code signing, and signed packages verified by the installer; code signing remains a separate decision.
- **User-chosen binaries.** `--analyzer`, `DEPRISK_REACH`, and sibling binaries are trusted as supplied by the user.
