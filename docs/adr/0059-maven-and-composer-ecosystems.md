# ADR 0059: Java / Maven and PHP / Composer ecosystem support (`--ecosystem maven`, `--ecosystem composer`)

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Enterprise Java (Maven / Gradle) and PHP (Composer / Packagist) ecosystems account for a large share of high-severity vulnerabilities in OSV (for example Log4j, Spring, Jackson, Apache Commons, Laravel, and Symfony). Extending DepRisk to Maven and Composer brings total ecosystem coverage to **7 ecosystems** (`nuget`, `npm`, `pypi`, `cargo`, `go`, `maven`, `composer`) while maintaining zero external NuGet dependencies, zero network calls, and strictly additive `v1` schemas.

## Decision

### 1. `Ecosystem.Maven` and `Ecosystem.Composer` (`DepRisk.Core`)

- Add `Ecosystem.Maven` (`id: "maven"`, `osvName: "Maven"`, `displayName: "Maven"`):
  - Package identifiers follow OSV's `groupId:artifactId` convention (e.g., `org.apache.logging.log4j:log4j-core`).
  - Flexible Maven version parsing handles 2–4 numeric segments and common qualifiers (`.Final`, `.RELEASE`, `.GA` treated as final; `-SNAPSHOT`, `-alpha`, `-beta`, `-rc` treated as prerelease).
- Add `Ecosystem.Composer` (`id: "composer"`, `osvName: "Packagist"`, `displayName: "Composer"`):
  - Package identifiers follow `vendor/package` (e.g., `symfony/http-foundation`).
  - Version parsing uses SemVer 2.0 with optional leading `v` (`v6.4.3` == `6.4.3`).

### 2. Offline Maven / Gradle & Composer ingestion (`DepRisk.Data`)

- **Java / Maven (`DepRisk.Data.Maven`):**
  - `MavenFileLocator` locates `gradle.lockfile` and `pom.xml` via bounded, symlink-skipping `FileFinder` (per-directory precedence `gradle.lockfile` > `pom.xml`).
  - `GradleLockParser` parses `group:artifact:version=configurations` entries.
  - `PomXmlParser` parses `pom.xml` with hardened `XmlReaderSettings` (`DtdProcessing.Prohibit`, `XmlResolver = null` — XXE-proof), resolves `<properties>` placeholders (`${...}`) in `<version>`, and reads `<dependencies>`.
- **PHP / Composer (`DepRisk.Data.Composer`):**
  - `ComposerLockFileLocator` locates `composer.lock` via `FileFinder`.
  - `ComposerLockParser` parses bounded JSON (`MaxDepth = 64`), reads `packages` and `packages-dev`, ignores PHP platform constraints (`php`, `ext-*`, `lib-*`, `composer-*`), and reads an adjacent non-symlink `composer.json` (folded into `InputsDigest`) when present to mark direct dependencies.
- **SBOM & OpenVEX:**
  - `SbomParser` reads `pkg:maven/<group>/<artifact>@<version>` (converting `/` to `group:artifact` for OSV `Maven` matching) and `pkg:composer/<vendor>/<package>@<version>`.
  - `OpenVexWriter.PackageUrl` emits `pkg:maven/<group>/<artifact>@<version>` and `pkg:composer/<vendor>/<package>@<version>`.

## Consequences

- `scan`, `graph`, `match`, `rank`, `ci`, `explain`, `vex`, `symbols template`, and `audit` all work offline for Maven (`pom.xml`, `gradle.lockfile`), Composer (`composer.lock`), and `pkg:maven`/`pkg:composer` SBOMs.
- All 11 `v1` schemas accept `"maven"` and `"composer"` additively with zero breaking changes.
