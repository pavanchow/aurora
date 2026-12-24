# Aurora in a container: QEMU plus the default aarch64 kernel, with the
# Aurora shell on stdio. Run it with `docker run --rm -it <image>`.
#
# Build with BuildKit (docker buildx). Both base images are pinned by digest;
# the Debian package index is pinned to a snapshot and the kernel is built with
# a fixed Rust toolchain and --locked/--offline.

ARG RUST_IMAGE=rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG DEBIAN_SNAPSHOT=20261218T000000Z

# The kernel has no crate dependencies. It is cross-compiled for
# aarch64-unknown-none-softfloat with the default feature set: the
# `test-anchors` feature is deliberately NOT enabled, so the public test CA
# from the test PKI is not trusted by this image.
FROM ${RUST_IMAGE} AS kernel-builder

ENV CARGO_INCREMENTAL=0

WORKDIR /src/kernel
COPY kernel/ ./

RUN rustup target add aarch64-unknown-none-softfloat \
 && cargo build --release --locked --offline \
      --target aarch64-unknown-none-softfloat \
 && test -s target/aarch64-unknown-none-softfloat/release/aurora-kernel

FROM ${DEBIAN_IMAGE} AS runtime

ARG DEBIAN_SNAPSHOT

# The slim base has no CA bundle. Copy the builder's trust store so apt can
# use HTTPS; package signatures are still checked against Debian's keyring.
COPY --from=kernel-builder /etc/ssl/certs /etc/ssl/certs
COPY --from=kernel-builder /usr/share/ca-certificates /usr/share/ca-certificates
COPY --from=kernel-builder /usr/lib/ssl /usr/lib/ssl
COPY --from=kernel-builder /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf

# Debian's `qemu-system-arm` package contains qemu-system-aarch64. Pin apt to
# the snapshot so rebuilds install the same QEMU (10.0.13 at the time of
# writing). Drop docs and the other ARM machine emulators from the final layer.
RUN sed -i \
        -e "s|http://deb.debian.org/debian-security|https://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
        -e "s|http://deb.debian.org/debian|https://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates qemu-system-arm \
 && rm -f /usr/bin/qemu-system-arm /usr/bin/qemu-system-arm64 \
          /usr/bin/qemu-system-armel /usr/bin/qemu-system-armhf \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb \
           /usr/share/doc /usr/share/man \
 && qemu-system-aarch64 --version

COPY --from=kernel-builder \
     /src/kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel \
     /opt/aurora/aurora-kernel.elf
COPY LICENSE /opt/aurora/LICENSE
COPY scripts/docker-entrypoint.sh /usr/local/bin/aurora

RUN chmod 0755 /usr/local/bin/aurora \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin aurora

LABEL org.opencontainers.image.title="Aurora" \
      org.opencontainers.image.description="Aurora aarch64 kernel running in QEMU with an interactive shell on stdio" \
      org.opencontainers.image.source="https://github.com/pavanchow/aurora" \
      org.opencontainers.image.url="https://github.com/pavanchow/aurora" \
      org.opencontainers.image.documentation="https://github.com/pavanchow/aurora/blob/main/docs/CONTAINER.md" \
      org.opencontainers.image.licenses="MIT"

ENV LANG=C.UTF-8
USER aurora
WORKDIR /home/aurora

ENTRYPOINT ["/usr/local/bin/aurora"]
