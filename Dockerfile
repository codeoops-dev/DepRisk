# syntax=docker/dockerfile:1

# Official multi-stage, non-root DepRisk container image (Option C, ADR 0052).
# Bundles:
#   - deprisk (self-contained .NET 10 single-file CLI, embedded analyzer SHA-256)
#   - analyzers/linux-x64/deprisk-reach (Rust 1.89.0 reachability analyzer, ADR 0031, ADR 0034)
#   - deprisk-kernel (Ada/SPARK P1-P6 plan verification kernel, ADR 0045)

# 1. Build the Rust reachability analyzer (pinned to Rust 1.89.0 per rust-toolchain.toml)
FROM rust:1.89.0-bookworm AS reach-builder
WORKDIR /src/analyzers/reach
COPY analyzers/reach/ ./
RUN cargo build --release --locked

# 2. Build the formally verified Ada/SPARK plan checker (GNATprove P1-P6 enforced in CI)
# Link libgnat statically (-bargs -static) so the minimal runtime image needs no libgnat-*.so.
FROM debian:bookworm-slim AS kernel-builder
RUN apt-get update \
    && apt-get install --yes --no-install-recommends gnat gprbuild \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/kernel/spark
COPY kernel/spark/ ./
RUN gprbuild -P deprisk_kernel.gpr -bargs -static \
    && ldd bin/deprisk-kernel \
    && ! ldd bin/deprisk-kernel | grep -q libgnat

# 3. Publish self-contained single-file DepRisk CLI with embedded analyzer SHA-256 (ADR 0034)
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS cli-builder
WORKDIR /src
COPY Directory.Build.props LICENSE THIRD-PARTY-NOTICES.md ./
COPY src/ ./src/
COPY --from=reach-builder /src/analyzers/reach/target/release/deprisk-reach /src/src/DepRisk.Cli/analyzers/linux-x64/deprisk-reach
RUN chmod +x /src/src/DepRisk.Cli/analyzers/linux-x64/deprisk-reach \
    && dotnet publish src/DepRisk.Cli/DepRisk.Cli.csproj \
        -c Release \
        -r linux-x64 \
        --self-contained true \
        -p:PackAsTool=false \
        -p:PublishSingleFile=true \
        -p:IncludeNativeLibrariesForSelfExtract=true \
        -p:DebugType=none \
        -p:DebugSymbols=false \
        -p:BundleAnalyzers=true \
        -p:AllowMissingAnalyzers=true \
        -o /out

# 4. Minimal non-root runtime image
FROM mcr.microsoft.com/dotnet/runtime-deps:10.0 AS runtime

LABEL org.opencontainers.image.title="DepRisk" \
      org.opencontainers.image.description="Offline reachability-aware dependency vulnerability triage and formally verified remediation planning CLI" \
      org.opencontainers.image.url="https://github.com/codeoops-dev/DepRisk" \
      org.opencontainers.image.source="https://github.com/codeoops-dev/DepRisk" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="codeoops-dev"

RUN useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin deprisk \
    && mkdir -p /opt/deprisk/analyzers/linux-x64 /work \
    && chown -R deprisk:deprisk /work

COPY --from=cli-builder --chmod=0755 /out/deprisk /opt/deprisk/deprisk
COPY --from=reach-builder --chmod=0755 /src/analyzers/reach/target/release/deprisk-reach /opt/deprisk/analyzers/linux-x64/deprisk-reach
COPY --from=kernel-builder --chmod=0755 /src/kernel/spark/bin/deprisk-kernel /opt/deprisk/deprisk-kernel
COPY --chmod=0644 LICENSE THIRD-PARTY-NOTICES.md /opt/deprisk/

ENV PATH="/opt/deprisk:${PATH}" \
    DOTNET_CLI_TELEMETRY_OPTOUT=1

USER deprisk
WORKDIR /work

ENTRYPOINT ["/opt/deprisk/deprisk"]
CMD ["--help"]
