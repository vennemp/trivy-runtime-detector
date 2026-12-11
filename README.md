# trivy-runtime-detector

A WebAssembly (WASM) module for [Trivy](https://trivy.dev) that closes the **unpackaged runtime visibility gap** for **OpenJDK** and **Node.js** in container images and filesystems — including distroless, Corretto, Temurin, Zulu, Liberica, `jlink`, and `COPY --from=...` builds that bypass OS package managers (`apt`/`apk`/`rpm`).

> **Interim bridge for upstream Trivy PRs:** This module implements the detection and matching logic from open upstream PRs — [aquasecurity/trivy#11678](https://github.com/aquasecurity/trivy/pull/11678) (OpenJDK `<JAVA_HOME>/release`), [aquasecurity/trivy#10951](https://github.com/aquasecurity/trivy/pull/10951) (Node.js `node_version.h`), [aquasecurity/trivy#11646](https://github.com/aquasecurity/trivy/pull/11646) (Node.js ELF `.rodata`), and [aquasecurity/trivy-db#683](https://github.com/aquasecurity/trivy-db/pull/683) (Node.js core advisories) — so teams can get immediate coverage on stock Trivy today without maintaining a fork.

---

## Quick Start (Standalone Trivy Users)

Install directly from GitHub Container Registry using Trivy's native module manager:

```bash
trivy module install ghcr.io/vennemp/trivy-runtime-detector
```

Then run Trivy normally — every standard command and output format (`table`, `json`, `sarif`, `cyclonedx`, `spdx-json`, `--exit-code`) automatically picks it up:

```bash
trivy image amazoncorretto:17
trivy image gcr.io/distroless/nodejs22-debian12
trivy image --format cyclonedx my-app:latest
```

To refresh the nightly-updated embedded advisories:

```bash
trivy module install ghcr.io/vennemp/trivy-runtime-detector
```

---

## What It Detects

| Runtime | Detection Method | Emitted Target Type & PURL | Advisory Source |
| :--- | :--- | :--- | :--- |
| **OpenJDK / JRE** (Corretto, Temurin, Zulu, Liberica, `jlink`, copied runtimes) | `<JAVA_HOME>/release` (`JAVA_VERSION`, `JAVA_RUNTIME_VERSION`, `IMPLEMENTOR`, `IMPLEMENTOR_VERSION`, `MODULES`; JEP 322 & legacy `1.8.0_*` normalization) | `Type: jdk` · `pkg:generic/openjdk@<ver>` | **Amazon Corretto:** exact `IMPLEMENTOR_VERSION` build/revision matching against Amazon Linux Security Center (ALAS `java-*-amazon-corretto` for majors 8, 11, 17, 21–27). **Other JDKs:** Trivy DB (`openjdk::` when present, Debian Security Tracker `openjdk-{8,11,17,21,25}` fallback with JEP 322 `+build` comparison). |
| **Node.js (standard images)** | `include/node/node_version.h` (`NODE_MAJOR/MINOR/PATCH_VERSION`) | `Type: node` · `pkg:generic/node@<ver>` | [nodejs/security-wg](https://github.com/nodejs/security-wg) core index (`vuln/core/index.json`), hydrated with NVD CVSS/metadata from Trivy DB |
| **Node.js (distroless / headerless)** | ELF `.rodata` inspector product string (`node.js/v<version>`) in `bin/node` / `bin/nodejs` (deduplicated against header when both exist) | `Type: node` · `pkg:generic/node@<ver>` | Same as above (Windows-only `win32` CVEs filtered for container scans) |

### Accuracy Features

- **Exact Corretto Vendor Revisions (`IMPLEMENTOR_VERSION`):** Amazon Corretto builds are matched directly against AWS ALAS `java-*-amazon-corretto` advisories across both classic (`Corretto-17.0.1.12.3`, `Corretto-8.452.09.2`) and Oct-2026+ (`Corretto-17.0.21.1.2`) version schemes, preventing false positives when a Corretto vendor revision backports a fix without bumping `JAVA_RUNTIME_VERSION`.
- **`jlink` JPMS Module Scoping (`MODULES`):** When `<JAVA_HOME>/release` declares a `MODULES` list, CVEs whose Oracle advisory component maps unambiguously to omitted non-base JPMS modules (`2D`/`AWT`/`Swing`/`ImageIO`/`Sound` → `java.desktop`, `Lightweight HTTP Server` → `jdk.httpserver`, `JAXP` → `java.xml`, `JNDI` → `java.naming`, `RMI` → `java.rmi`, `JGSS`/`Kerberos` → `java.security.jgss`, `JDBC` → `java.sql`, `Javadoc` → `jdk.javadoc`, `Scripting` → `java.scripting`/`jdk.scripting.nashorn`) are excluded. Core/broad components (`Hotspot`, `Compiler`, `JSSE`, `Security`, `Networking`, `Libraries`, `Serialization`, etc.) and JDK 8 images without `MODULES` always fail open.

---

## Two Build Artifacts (Standalone vs. Plugin Integration)

Because Trivy WASM modules are sandboxed (no outbound network or direct host `trivy.db` access), this repo publishes two builds from the same codebase:

1. **`trivy-runtime-detector.wasm`** (`ghcr.io/vennemp/trivy-runtime-detector:latest`) — **Standalone `Analyzer` + `PostScanner` (`INSERT`)**
   - Embeds a nightly-refreshed, gzip-compressed OpenJDK + Node.js advisory snapshot built in GitHub Actions.
   - Works out-of-the-box with plain `trivy image`, `trivy fs`, and `trivy k8s`.
2. **`trivy-runtime-detector-analyzer.wasm`** (`ghcr.io/vennemp/trivy-runtime-detector-analyzer:latest`, built with `-tags analyzer_only`) — **Analyzer-only**
   - Emits `Class: "custom"` `CustomResources` (`jdk-release`, `node-runtime`) with zero baked-in CVEs.
   - Designed for downstream Trivy plugins (such as [`trivy-plugin-vdr`](https://github.com/stackArmor/trivy-plugin-vdr)) that match detected runtimes live against local `trivy.db` + `nodejs/security-wg` and deduplicate against OS-packaged or native Trivy findings.

---

## Upstream Compatibility & Uninstalling Later

- **Safe module naming:** Registers as `trivy-runtime-detector` (never `jdk` or `node`), so it cannot overwrite Trivy's built-in analyzers once upstream PRs merge.
- **Once Aqua merges native OpenJDK & Node.js runtime support** (and populates `trivy-db`), uninstall the standalone module to avoid duplicate `jdk`/`node` result blocks:

```bash
trivy module uninstall ghcr.io/vennemp/trivy-runtime-detector
```

> **Note on OS-packaged runtimes:** In standalone mode, Trivy's `PostScan` `INSERT` hook only receives `CustomResources` (not `os-pkgs` results), so images with distro-installed `openjdk-*` or `nodejs` packages may show both OS-package and runtime findings. Downstream plugins using the `analyzer-only` build (like `trivy-plugin-vdr`) deduplicate against OS-packaged runtimes automatically.

---

## Building Locally

```bash
# Generate fresh embedded advisory snapshot from your local Trivy DB + nodejs/security-wg
make advisories

# Run unit tests
make test

# Build both WASM variants into dist/
make build
```
