# Linux/amd64 worker image recipes. Digests below were resolved from the
# upstream registries; update only with a reviewed version and digest pair.
FROM python:3.11.17-slim-trixie@sha256:0dd364ba7e10242f07755449e3a3d0e35f9efd987952737b90def6709ab0c5ce AS python-source
FROM debian:forky-slim@sha256:3c80e257eff6274d593eb33a94bda5174ccd619836e6a728a73e11c97f2213e3 AS sdk
USER 0:0
# Every worker inherits UTF-8: CodeQL's Java extractors otherwise mangle non-ASCII
# source paths before the TypeScript parser reads them (exit 1 during database create).
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
# The signed immutable archive supplies fixes absent from Bookworm/Trixie.
# Valid-Until is disabled only for this historical snapshot; signature and
# package hash verification remain enforced by apt.
RUN printf 'Types: deb\nURIs: http://snapshot.debian.org/archive/debian/20261008T000000Z/\nSuites: forky sid\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\nCheck-Valid-Until: no\n' > /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 --error-on=any update \
    && apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -t forky install -y --no-install-recommends ca-certificates libbz2-1.0 libcrypt1 libdb5.3t64 libffi8 libgdbm6t64 liblzma5 libncursesw6 libreadline8t64 libsqlite3-0 libssl3t64=3.6.5-1 openssl=3.6.5-1 openssl-provider-legacy=3.6.5-1 libuuid1 zlib1g libzstd1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=python-source /usr/local/ /usr/local/
COPY deploy/deep-adapters/requirements-bootstrap.txt /tmp/requirements-bootstrap.txt
RUN ldconfig && python -m pip uninstall -y setuptools wheel \
    && python -m pip install --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: -r /tmp/requirements-bootstrap.txt \
    && python -c 'import ssl,sqlite3,ctypes,bz2,lzma,readline,curses,uuid; print(ssl.OPENSSL_VERSION,sqlite3.sqlite_version)'
# Keep the explicit worker entrypoint/import closure in sync with its contract test.
COPY factoryline/__init__.py factoryline/repository_checkpoint_audit.py factoryline/deep_audit_io.py factoryline/deep_audit.py factoryline/deep_audit_sarif.py factoryline/deep_audit_contract.py factoryline/deep_audit_loop.py factoryline/deep_audit_attestation.py factoryline/audit_taxonomy.py factoryline/agent_contract.py factoryline/enterprise_receipts.py factoryline/runtime_audit_common.py factoryline/runtime_audit_process.py factoryline/assembly_process.py /usr/local/lib/python3.11/site-packages/factoryline/
RUN --mount=type=bind,source=factoryline/data/junie_pack.json,target=/tmp/full-junie-pack.json,readonly python -c 'import json,sys; from pathlib import Path; source=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")); target=Path(sys.argv[2]); target.parent.mkdir(parents=True,exist_ok=True); target.write_text(json.dumps({key:source[key] for key in ("agent_six_lane_review","codeql_worker_variants","native_harness","native_test_probes")},ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False),encoding="utf-8")' /tmp/full-junie-pack.json /usr/local/lib/python3.11/site-packages/factoryline/data/junie_pack.json
COPY --chmod=0555 deploy/deep-adapters/entrypoint /opt/factory/bin/audit-adapter
RUN mkdir -p /src /out /opt/factory/rules
LABEL io.code-factory.protocol="factory.deep-worker.v1"
USER 1000:1000
WORKDIR /src
ENTRYPOINT ["/opt/factory/bin/audit-adapter"]

FROM sdk AS sdk-yaml
USER 0:0
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
# The two Semgrep-compatible profiles share the pinned YAML parser.
ADD --checksum=sha256:b8bb0864c5a28024fac8a632c443c87c5aa6f215c0b126c449ae1a150412f31d https://files.pythonhosted.org/packages/71/60/917329f640924b18ff085ab889a11c763e0b573da888e8404ff486657602/pyyaml-6.0.3-cp311-cp311-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl /tmp/pyyaml-6.0.3-cp311-cp311-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl
RUN python -m pip install --no-cache-dir --no-index --no-deps /tmp/pyyaml-*.whl && rm /tmp/pyyaml-*.whl
ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]

FROM sdk-yaml AS semgrep-worker
# The Semgrep-compatible OSS fork emits native source/sink traces without login.
# Reuse the shared Python/module closure instead of another interpreter image.
ADD --checksum=sha256:d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 --chmod=0555 https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86 /usr/bin/opengrep
ARG SEMGREP_PROFILE=semgrep-pattern-limited.json
COPY --chown=1000:1000 deploy/deep-adapters/profiles/${SEMGREP_PROFILE} /opt/factory/adapter-profile.json
COPY --chown=1000:1000 deploy/deep-adapters/rules/semgrep-pattern-limited.yml /opt/factory/rules/semgrep-pattern-limited.yml
RUN mkdir -p /src /out /opt/factory/rules
WORKDIR /src
USER 1000:1000
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="pattern-limited"
RUN HOME=/tmp /usr/bin/opengrep --version

ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]

FROM semgrep-worker AS sink-coverage-worker
COPY --chown=1000:1000 deploy/deep-adapters/profiles/semgrep-sink-coverage.json /opt/factory/adapter-profile.json
COPY --chown=1000:1000 deploy/deep-adapters/rules/semgrep-sink-coverage.yml /opt/factory/rules/semgrep-sink-coverage.yml
LABEL io.code-factory.lane-mode="sink-coverage"

FROM sdk-yaml AS php-interfile-worker
ADD --checksum=sha256:37e93f4da5fd04a18c5c1febbdd12f7e98dfccd4d0c9cf2593bcb25eeb462da0 --chmod=0555 https://github.com/opengrep/opengrep/releases/download/v2.0.0/opengrep_linux_x86 /usr/bin/opengrep
ARG PHP_INTERFILE_PROFILE=semgrep-php-interfile.json
COPY --chown=1000:1000 deploy/deep-adapters/profiles/${PHP_INTERFILE_PROFILE} /opt/factory/adapter-profile.json
RUN --mount=type=bind,source=deploy/deep-adapters/rules/semgrep-pattern-limited.yml,target=/tmp/baseline-rules.yml,readonly \
    python -I -c 'import sys; from factoryline.deep_audit_attestation import _build_php_interfile_rules; _build_php_interfile_rules(*sys.argv[1:])' \
    /tmp/baseline-rules.yml /opt/factory/adapter-profile.json /opt/factory/rules/semgrep-pattern-limited.yml
USER 1000:1000
RUN HOME=/tmp /usr/bin/opengrep --version | grep -Fx 2.0.0
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="pattern-limited" io.code-factory.language="php"

FROM sdk AS codeql-bundle
USER 0:0
ADD --checksum=sha256:1ec99cfa9420f04c2330784b4ddb8363a0dd67c3e4471cd93963c50e6c433717 https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.1/codeql-bundle-linux64.tar.zst /tmp/codeql-bundle.tar.zst
COPY deploy/deep-adapters/requirements-codeql.txt /tmp/requirements-codeql.txt
RUN python -m pip install --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: -r /tmp/requirements-codeql.txt
RUN python -c 'import tarfile,zstandard; stream=zstandard.ZstdDecompressor().stream_reader(open("/tmp/codeql-bundle.tar.zst","rb")); tarfile.open(fileobj=stream,mode="r|").extractall("/opt/codeql",filter="data")' && rm -f /tmp/codeql-bundle.tar.zst
ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]

FROM codeql-bundle AS codeql-python-worker
COPY --chmod=0555 deploy/deep-adapters/bin/codeql-check-suite /opt/factory/bin/codeql-check-suite
RUN /opt/factory/bin/codeql-check-suite python 1.8.11
COPY --chown=1000:1000 deploy/deep-adapters/profiles/codeql-python-full.json /opt/factory/adapter-profile.json
USER 1000:1000
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="interprocedural-full" io.code-factory.language="python"

FROM node:22.23.5-bookworm@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e AS codeql-node-source
FROM codeql-bundle AS codeql-javascript-worker
COPY --from=codeql-node-source /usr/local/bin/node /usr/local/bin/node
COPY --from=codeql-node-source /usr/local/LICENSE /usr/local/share/licenses/node/LICENSE
RUN test "$(node --version)" = v22.23.5
COPY --chmod=0555 deploy/deep-adapters/bin/codeql-check-suite /opt/factory/bin/codeql-check-suite
COPY deploy/deep-adapters/rules/codeql-models/javascript-iframe-validation/ /opt/codeql/codeql/qlpacks/factory/javascript-iframe-validation/0.0.1/
RUN pack=/opt/codeql/codeql/qlpacks/factory/javascript-iframe-validation/0.0.1 \
 && compiled=/tmp/javascript-pack/factory/javascript-iframe-validation/0.0.1 \
 && /opt/codeql/codeql/codeql pack create --threads=1 --ram=2800 --output=/tmp/javascript-pack "$pack" \
 && cp "$compiled/IframeUrlWithAllowedSchemeOrValidator.qlx" "$pack/" \
 && mkdir -p "$pack/.codeql" \
 && cp -a "$compiled/.codeql/precompiled" "$pack/.codeql/" \
 && chmod -R a+rX "$pack" \
 && /opt/factory/bin/codeql-check-suite javascript 2.4.6 "$pack/security-extended.qls" \
 && rm -rf /tmp/javascript-pack
COPY --chown=1000:1000 deploy/deep-adapters/profiles/codeql-javascript-full.json /opt/factory/adapter-profile.json
USER 1000:1000
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="interprocedural-full" io.code-factory.language="javascript-typescript"

FROM codeql-bundle AS codeql-actions-worker
RUN chmod -R a+rX /opt/codeql/codeql/qlpacks/codeql/actions-queries/0.6.36
RUN /opt/codeql/codeql/codeql resolve queries --format=json /opt/codeql/codeql/qlpacks/codeql/actions-queries/0.6.36/codeql-suites/actions-security-extended.qls > /tmp/native-queries.json && python -c 'import json,pathlib; q=json.load(open("/tmp/native-queries.json")); assert q and all(pathlib.Path(p).with_suffix(".qlx").is_file() for p in q); print("Verified bundled compiled queries:",len(q))' && rm /tmp/native-queries.json
COPY --chown=1000:1000 deploy/deep-adapters/profiles/codeql-actions-full.json /opt/factory/adapter-profile.json
USER 1000:1000
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="interprocedural-full" io.code-factory.language="actions"

FROM codeql-bundle AS codeql-ruby-worker
RUN chmod -R a+rX /opt/codeql/codeql/qlpacks/codeql/ruby-queries/1.6.11
RUN /opt/codeql/codeql/codeql resolve queries --format=json /opt/codeql/codeql/qlpacks/codeql/ruby-queries/1.6.11/codeql-suites/ruby-security-extended.qls > /tmp/native-queries.json && python -c 'import json,pathlib; q=json.load(open("/tmp/native-queries.json")); assert q and all(pathlib.Path(p).with_suffix(".qlx").is_file() for p in q); print("Verified bundled compiled queries:",len(q))' && rm /tmp/native-queries.json
COPY --chown=1000:1000 deploy/deep-adapters/profiles/codeql-ruby-full.json /opt/factory/adapter-profile.json
USER 1000:1000
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="interprocedural-full" io.code-factory.language="ruby"

# Reuse the pinned Linux/amd64 SDK with the offline Go extractor and the OSV build.
FROM golang:1.27.2@sha256:5bc7f572bbaa98885a3a1fd9c0aa76b59e3e14e8628bfc316bbfd0c701e4818c AS go-sdk

FROM sdk AS codeql-java-jdk
USER 0:0
ADD --checksum=sha256:bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz /tmp/codeql-java-jdk.tar.gz
RUN mkdir /opt/factory/java \
 && tar --no-same-owner --strip-components=1 -xzf /tmp/codeql-java-jdk.tar.gz -C /opt/factory/java

FROM codeql-bundle AS codeql-java-worker
USER 0:0
COPY --chmod=0555 deploy/deep-adapters/bin/codeql-check-suite /opt/factory/bin/codeql-check-suite
COPY deploy/deep-adapters/rules/codeql-models/java-legacy-tls/ /opt/codeql/codeql/qlpacks/factory/java-legacy-tls/0.0.1/
RUN pack=/opt/codeql/codeql/qlpacks/factory/java-legacy-tls/0.0.1 \
 && compiled=/tmp/java-pack/factory/java-legacy-tls/0.0.1 \
 && /opt/codeql/codeql/codeql pack create --threads=1 --ram=2800 --output=/tmp/java-pack "$pack" \
 && cp "$compiled/LegacyTlsFactory.qlx" "$pack/" \
 && mkdir -p "$pack/.codeql" \
 && cp -a "$compiled/.codeql/precompiled" "$pack/.codeql/" \
 && chmod -R a+rX "$pack" \
 && rm -r /tmp/java-pack \
 && /opt/factory/bin/codeql-check-suite java 1.11.11 "$pack/security-extended.qls"
COPY --from=codeql-java-jdk /opt/factory/java /opt/factory/java
ENV JAVA_HOME=/opt/factory/java
ENV PATH=/opt/factory/java/bin:$PATH
COPY --chown=1000:1000 deploy/deep-adapters/profiles/codeql-java-full.json /opt/factory/adapter-profile.json
USER 1000:1000
RUN test -x "$JAVA_HOME/bin/javac" && java --list-modules | grep '^java.sql@'
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="interprocedural-full" io.code-factory.language="java"

FROM codeql-bundle AS codeql-csharp-worker
USER 0:0
COPY --chmod=0555 deploy/deep-adapters/bin/codeql-check-suite /opt/factory/bin/codeql-check-suite
ADD --checksum=sha256:c0610757a818fde4b960d27a0ac421f273068a05dc5ec7abafc01dbf84e9cb4d https://dotnetcli.blob.core.windows.net/dotnet/Sdk/10.0.404/dotnet-sdk-10.0.404-linux-x64.tar.gz /tmp/dotnet-sdk.tar.gz
RUN mkdir /opt/dotnet && tar --no-same-owner -xzf /tmp/dotnet-sdk.tar.gz -C /opt/dotnet && rm /tmp/dotnet-sdk.tar.gz \
    && /opt/factory/bin/codeql-check-suite csharp 1.10.0
ENV PATH=/opt/dotnet:$PATH DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
COPY --chmod=0555 deploy/deep-adapters/bin/codeql-csharp /opt/factory/bin/codeql-csharp
COPY deploy/deep-adapters/rules/codeql-models/csharp-revocation/ /opt/codeql/codeql/qlpacks/factory/csharp-revocation/0.0.1/
RUN pack=/opt/codeql/codeql/qlpacks/factory/csharp-revocation/0.0.1 \
 && compiled=/tmp/csharp-pack/factory/csharp-revocation/0.0.1 \
 && /opt/codeql/codeql/codeql pack create --threads=1 --ram=2048 --output=/tmp/csharp-pack "$pack" \
 && cp "$compiled/RevocationFlagPolarity.qlx" "$compiled/UncheckedBinaryFrameLength.qlx" "$compiled/ScpDefaultDoubleQuoteTransform.qlx" "$pack/" \
 && mkdir -p "$pack/.codeql" \
 && cp -a "$compiled/.codeql/precompiled" "$pack/.codeql/" \
 && chmod -R a+rX "$pack" \
 && rm -r /tmp/csharp-pack \
 && /opt/factory/bin/codeql-check-suite csharp 1.10.0 "$pack/security-extended.qls"
COPY --chown=1000:1000 deploy/deep-adapters/profiles/codeql-csharp-full.json /opt/factory/adapter-profile.json
ARG CSHARP_EXTRACTION=buildless
RUN case "$CSHARP_EXTRACTION" in \
      buildless) ;; \
      references) sed -i 's/"--build-mode=none"/"--factory-reference-context"/' /opt/factory/adapter-profile.json ;; \
      *) exit 2 ;; \
    esac
USER 1000:1000
RUN dotnet --version | grep -Fx 10.0.404
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="interprocedural-full" io.code-factory.language="csharp"

FROM codeql-bundle AS codeql-go-worker
USER 0:0
COPY --from=go-sdk /usr/local/go /usr/local/go
COPY --chmod=0555 deploy/deep-adapters/bin/codeql-check-suite /opt/factory/bin/codeql-check-suite
COPY deploy/deep-adapters/rules/codeql-models/go-build-options/ /opt/codeql/codeql/qlpacks/factory/go-build-options/0.0.1/
RUN pack=/opt/codeql/codeql/qlpacks/factory/go-build-options/0.0.1 \
 && compiled=/tmp/go-pack/factory/go-build-options/0.0.1 \
 && /opt/codeql/codeql/codeql pack create --threads=1 --ram=2800 --output=/tmp/go-pack "$pack" \
 && cp "$compiled/FileDerivedBuildOption.qlx" "$pack/" \
 && cp "$compiled/EmptyPeerCertificateCheck.qlx" "$pack/" \
 && mkdir -p "$pack/.codeql" \
 && cp -a "$compiled/.codeql/precompiled" "$pack/.codeql/" \
 && chmod -R a+rX "$pack" \
 && rm -r /tmp/go-pack \
 && /opt/factory/bin/codeql-check-suite go 1.6.11 "$pack/security-extended.qls"
ENV PATH=/usr/local/go/bin:$PATH
COPY --chown=1000:1000 deploy/deep-adapters/profiles/codeql-go-full.json /opt/factory/adapter-profile.json
USER 1000:1000
RUN go version | grep -Fx 'go version go1.27.2 linux/amd64'
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="interprocedural-full" io.code-factory.language="go"

# Install only the official, hash-pinned components needed by the offline Rust extractor.
FROM python-source AS codeql-rust-toolchain
ADD --checksum=sha256:0a8787303c88b018af61b5c53a0c7024d516d175e623eeab35a35eab11dbcad0 https://static.rust-lang.org/dist/2026-07-09/rustc-1.97.0-x86_64-unknown-linux-gnu.tar.xz /tmp/rustc.tar.xz
ADD --checksum=sha256:5c5bc94af02797b699bb7d4e85b356192eab9fb50376053a1e6edf509fcf7129 https://static.rust-lang.org/dist/2026-07-09/cargo-1.97.0-x86_64-unknown-linux-gnu.tar.xz /tmp/cargo.tar.xz
ADD --checksum=sha256:0c43618128a7a6b96b0b04c04cf7b28dd52fb0991a74c9615fbd1a684ff88712 https://static.rust-lang.org/dist/2026-07-09/rust-std-1.97.0-x86_64-unknown-linux-gnu.tar.xz /tmp/rust-std.tar.xz
ADD --checksum=sha256:f2530acd6b4da25a21151e3560d908b31f082edd6968f96d2682c8c2c15c66b7 https://static.rust-lang.org/dist/2026-07-09/rust-src-1.97.0.tar.xz /tmp/rust-src.tar.xz
RUN mkdir /tmp/rust-components \
    && python -I -c 'import glob,tarfile; [tarfile.open(p, "r:xz").extractall("/tmp/rust-components", filter="data") for p in glob.glob("/tmp/*.tar.xz")]' \
    && for component in /tmp/rust-components/*; do "$component/install.sh" --prefix=/opt/rust --disable-ldconfig || exit; done \
    && test -r /opt/rust/lib/rustlib/src/rust/library/core/src/lib.rs

FROM codeql-bundle AS codeql-rust-worker
USER 0:0
COPY --from=codeql-rust-toolchain /opt/rust /opt/rust
COPY --chmod=0555 deploy/deep-adapters/bin/codeql-check-suite deploy/deep-adapters/bin/codeql-rust /opt/factory/bin/
RUN /opt/factory/bin/codeql-check-suite rust 0.1.43
COPY --chown=1000:1000 deploy/deep-adapters/profiles/codeql-rust-full.json /opt/factory/adapter-profile.json
USER 1000:1000
RUN /opt/rust/bin/rustc --version | grep -F 'rustc 1.97.0 ' \
    && /opt/rust/bin/cargo --version | grep -F 'cargo 1.97.0 '
LABEL io.code-factory.configured="true" io.code-factory.analysis-depth="interprocedural-full" io.code-factory.language="rust"

FROM go-sdk AS osv-build
# Pin the uncompressed Git objects so archive repacking cannot change the source check.
RUN git init -q /src \
    && git -C /src -c fetch.fsckObjects=true fetch --no-tags --depth=1 https://github.com/google/osv-scanner.git a14aa98ab8408547083d4411091c5fbaf5b47d8e \
    && test "$(git -C /src rev-parse FETCH_HEAD)" = a14aa98ab8408547083d4411091c5fbaf5b47d8e \
    && git -C /src rev-list --objects --no-object-names FETCH_HEAD | LC_ALL=C sort | git -C /src cat-file --batch > /tmp/osv-source.objects \
    && echo '69a676bf6b3fcb531052fbb85b233a2d6dbbdfb205703701c4142582dc8f96da  /tmp/osv-source.objects' | sha256sum -c - \
    && rm /tmp/osv-source.objects && git -C /src checkout -q --detach FETCH_HEAD
COPY deploy/deep-adapters/osv-lookup-ledger.patch /tmp/osv-lookup-ledger.patch
COPY deploy/deep-adapters/osv-extractor-inventory.go /tmp/osv-extractor-inventory.go
COPY deploy/deep-adapters/profiles/osv.json /tmp/osv-profile.json
RUN mkdir -p /src/cmd/factory-inventory && cp /tmp/osv-extractor-inventory.go /src/cmd/factory-inventory/main.go
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build echo '4486eff021ec7c86106a0571b76fe6fff42aaba32565d3cff945bbbca36d3652  /tmp/osv-lookup-ledger.patch' | sha256sum -c - && git apply --check /tmp/osv-lookup-ledger.patch && git apply /tmp/osv-lookup-ledger.patch \
    && gofmt -w internal/factorylookup/ledger.go internal/clients/clientimpl/localmatcher/localmatcher.go internal/clients/clientimpl/localmatcher/zip.go pkg/osvscanner/scan.go pkg/osvscanner/osvscanner.go \
    && GOTOOLCHAIN=local CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o /osv-scanner ./cmd/osv-scanner && /osv-scanner --version | grep -F 2.2.0
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build echo '56eb42e1dbdee321433a9625c8c0a82ee55b47614fab477a714c192866026c6c  /tmp/osv-extractor-inventory.go' | sha256sum -c - \
    && gofmt -w cmd/factory-inventory/main.go \
    && GOTOOLCHAIN=local CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o /osv-extractor-inventory ./cmd/factory-inventory \
    && /osv-extractor-inventory --profile /tmp/osv-profile.json --generator-sha256 56eb42e1dbdee321433a9625c8c0a82ee55b47614fab477a714c192866026c6c > /osv-extractor-inventory.json
FROM anchore/syft:v1.33.0@sha256:cefadcf11bd9cce9e3ec5248bb1538a84e33d519486c1b4523ac155c9b5f5033 AS syft-tool
FROM sdk AS osv-worker
COPY --from=osv-build /osv-scanner /usr/local/bin/osv-scanner
COPY --from=osv-build /osv-extractor-inventory.json /opt/factory/osv-extractor-inventory.json
COPY --chmod=0555 deploy/deep-adapters/bin/osv-offline /opt/factory/bin/osv-offline
COPY --chown=1000:1000 deploy/deep-adapters/rules/empty-ignore.txt /opt/factory/rules/osv-scanner.toml
ADD --checksum=sha256:a9d670370380fde52d5395debb2e2412639920be5ce9d6aac5349df50d45e9a5 "https://github.com/zrk222/code-factory/releases/download/v0.49.6/osv-pypi-1794393188720263-a9d670370380fde52d5395debb2e2412639920be5ce9d6aac5349df50d45e9a5.zip" /tmp/osv-pypi-all.zip
USER 0:0
RUN mkdir -p /opt/factory/osv-db/osv-scanner/PyPI && mv /tmp/osv-pypi-all.zip /opt/factory/osv-db/osv-scanner/PyPI/all.zip && chmod 0444 /opt/factory/osv-db/osv-scanner/PyPI/all.zip
COPY --chown=1000:1000 deploy/deep-adapters/profiles/osv.json /opt/factory/adapter-profile.json
USER 1000:1000
LABEL io.code-factory.configured="true" io.code-factory.family="dependencies" io.code-factory.mode="offline-pypi-snapshot" io.code-factory.osv-source="a14aa98ab8408547083d4411091c5fbaf5b47d8e" io.code-factory.osv-ledger="factory.osv-lookup-execution.v1"

ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]
FROM sdk AS syft-worker
COPY --from=syft-tool /syft /usr/local/bin/syft
COPY --chown=1000:1000 deploy/deep-adapters/profiles/syft.json /opt/factory/adapter-profile.json
LABEL io.code-factory.configured="true" io.code-factory.family="dependencies" io.code-factory.mode="sbom-only"

ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]
FROM golang@sha256:0b4f8c5d414756a53ba0e4d235151f9b246552e512c3feaad5f9a3251376b279 AS gitleaks-build
ADD --checksum=sha256:ab481824ccba4e14fd61e290014d961f06c4d4a7597783ec7d22f8a1ef241322 https://github.com/zricethezav/gitleaks/archive/4fb43823ef3d152d239e92d7d5cb04783b548062.tar.gz /tmp/gitleaks.tar.gz
RUN mkdir -p /src && tar -xzf /tmp/gitleaks.tar.gz --strip-components=1 -C /src && rm /tmp/gitleaks.tar.gz
COPY deploy/deep-adapters/gitleaks-rule-ledger.patch /tmp/gitleaks-rule-ledger.patch
WORKDIR /src
RUN git -C /src init -q \
    && git -C /src apply --check /tmp/gitleaks-rule-ledger.patch \
    && git -C /src apply /tmp/gitleaks-rule-ledger.patch \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -X github.com/zricethezav/gitleaks/v8/cmd.Version=8.28.0" -o /gitleaks . \
    && test "$(/gitleaks version)" = "8.28.0" \
    && mkdir /tmp/gitleaks-version-probe \
    && /gitleaks dir /tmp/gitleaks-version-probe --no-banner --report-format sarif --report-path /tmp/gitleaks-version.sarif \
    && grep -Eq '"semanticVersion": *"8.28.0"' /tmp/gitleaks-version.sarif
FROM sdk AS gitleaks-worker
COPY --from=gitleaks-build /gitleaks /usr/bin/gitleaks
COPY --chown=1000:1000 deploy/deep-adapters/profiles/gitleaks.json /opt/factory/adapter-profile.json
COPY --chown=1000:1000 deploy/deep-adapters/rules/gitleaks-8.28.0.toml /opt/factory/rules/gitleaks.toml
COPY --chown=1000:1000 deploy/deep-adapters/rules/GITLEAKS-LICENSE.txt /opt/factory/rules/GITLEAKS-LICENSE.txt
COPY --chown=1000:1000 deploy/deep-adapters/rules/empty-ignore.txt /opt/factory/rules/empty-gitleaksignore
LABEL io.code-factory.configured="true" io.code-factory.gitleaks-source="4fb43823ef3d152d239e92d7d5cb04783b548062" io.code-factory.gitleaks-ledger="gitleaks.factory-rule-ledger.v1"

ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]
FROM aquasec/trivy:0.68.1@sha256:52e6fb1ff6a8232d6ec480ca9dd0b8db6728e252d092cb7712df7103ba09502e AS trivy-tool
FROM sdk AS trivy-worker
COPY --from=trivy-tool /usr/local/bin/trivy /usr/local/bin/trivy
COPY --chown=1000:1000 deploy/deep-adapters/profiles/trivy-config.json /opt/factory/adapter-profile.json
COPY --chown=1000:1000 deploy/deep-adapters/rules/empty-ignore.txt /opt/factory/rules/empty-trivyignore
COPY --chown=1000:1000 deploy/deep-adapters/rules/trivy.yaml /opt/factory/rules/trivy.yaml
LABEL io.code-factory.configured="true"

ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]
FROM sdk AS runtime-worker
USER 0:0
COPY deploy/deep-adapters/requirements-runtime.txt /tmp/requirements-runtime.txt
RUN python -m pip install --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: -r /tmp/requirements-runtime.txt
USER 1000:1000
COPY --chown=1000:1000 deploy/deep-adapters/profiles/runtime-coverage.json /opt/factory/adapter-profile.json
COPY --chown=1000:1000 deploy/deep-adapters/rules/runtime-control.toml /opt/factory/rules/runtime-control.toml
LABEL io.code-factory.configured="true" io.code-factory.harness="candidate-supplied"

ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]
FROM sdk AS fuzz-worker
USER 0:0
COPY deploy/deep-adapters/requirements-fuzz.txt /tmp/requirements-fuzz.txt
RUN python -m pip install --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: -r /tmp/requirements-fuzz.txt
USER 1000:1000
COPY --chown=1000:1000 deploy/deep-adapters/profiles/atheris.json /opt/factory/adapter-profile.json
COPY --chown=1000:1000 deploy/deep-adapters/rules/fuzz-control.json /opt/factory/rules/fuzz-control.json
LABEL io.code-factory.configured="true" io.code-factory.harness="candidate-supplied"
ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]

# Exact stable distribution plus a source-bound native invocation ledger.
FROM ghcr.io/zaproxy/zaproxy@sha256:17711b689795c5519c512bafee363b3976ce8457358db8405c6961e18c72dc66 AS zap-native-build
USER 0:0
ADD --checksum=sha256:774a41e0f7089332656a8b222fc07e96fe29b390a6432719b77595775731b228 https://raw.githubusercontent.com/zaproxy/zaproxy/8a1bff313f4d183dba5aa154ecbe89ad751c9153/zap/src/main/java/org/parosproxy/paros/core/scanner/HostProcess.java /tmp/zap-source/zap/src/main/java/org/parosproxy/paros/core/scanner/HostProcess.java
ADD --checksum=sha256:25ecec9175591616f0c38e7209476723aedc4bbae716308038a5687cf69c29e4 https://raw.githubusercontent.com/zaproxy/zaproxy/8a1bff313f4d183dba5aa154ecbe89ad751c9153/zap/src/main/java/org/parosproxy/paros/core/scanner/AbstractPlugin.java /tmp/zap-source/zap/src/main/java/org/parosproxy/paros/core/scanner/AbstractPlugin.java
COPY deploy/deep-adapters/zap-rule-ledger.patch /tmp/zap-rule-ledger.patch
WORKDIR /tmp/zap-source
RUN echo '91b0fbd609dc1ac88319ec5b718c586e0f33014b24221e9d055673c49695b74f  /tmp/zap-rule-ledger.patch' | sha256sum -c - \
    && git apply --check /tmp/zap-rule-ledger.patch \
    && git apply /tmp/zap-rule-ledger.patch \
    && mkdir -p /tmp/zap-classes \
    && javac --release 17 -proc:none -cp '/zap/zap-2.17.0.jar:/zap/lib/*:/zap/plugin/*' -d /tmp/zap-classes zap/src/main/java/org/parosproxy/paros/core/scanner/HostProcess.java zap/src/main/java/org/parosproxy/paros/core/scanner/AbstractPlugin.java \
    && jar --update --file /zap/zap-2.17.0.jar -C /tmp/zap-classes .
FROM sdk AS zap-worker
USER 0:0
RUN apt-get update \
    && apt-get -t forky install -y --no-install-recommends libstdc++6 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=zap-native-build /zap /zap
COPY --from=zap-native-build /usr/lib/jvm/java-17-openjdk-amd64 /opt/factory/java
COPY --from=zap-native-build /etc/java-17-openjdk /etc/java-17-openjdk
ENV JAVA_HOME=/opt/factory/java
ENV PATH=/opt/factory/java/bin:$PATH
RUN mkdir -p /home/factory /out && chown -R 1000:1000 /home/factory /out
ENV HOME=/home/factory
USER 1000:1000
WORKDIR /src
LABEL io.code-factory.configured="false" io.code-factory.zap-source="8a1bff313f4d183dba5aa154ecbe89ad751c9153" io.code-factory.zap-ledger="factory.zap-rule-ledger.v1"
ENTRYPOINT ["/usr/local/bin/python", "-I", "-m", "factoryline.deep_audit_io"]
