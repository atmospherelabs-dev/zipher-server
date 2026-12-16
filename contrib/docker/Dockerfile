# Minimal runtime image for zipherd, from a release binary.
#
# The build context is a directory holding the binary as
# dist/<amd64|arm64>/zipherd, taken from a verified release tarball:
#
#   mkdir -p ctx/dist/amd64
#   tar -xzf zipherd-X.Y.Z-x86_64-linux-gnu.tar.gz --strip-components=1 \
#       -C ctx/dist/amd64 zipherd-X.Y.Z-x86_64-linux-gnu/zipherd
#   docker build -f contrib/docker/Dockerfile -t zipherd:X.Y.Z ctx
#
# The release workflow builds it the same way for linux/amd64 and linux/arm64
# and pushes it to ghcr.io/atmospherelabs-dev/zipherd.
#
# The image runs as a non-root user (65532) with its data directory, wallet
# and zipherd.toml in the /data volume. zipherd listens on loopback only, so
# run it with --network host next to the node: it reaches the node on
# 127.0.0.1 and its RPC stays on the host's loopback (see the README).

# An empty /data owned by the runtime user, prepared on the build host so no
# command runs on the target platform.
# The same image as Docker Hub's busybox (the digest pins its content), read
# from Google's mirror: Docker Hub rate-limits shared CI runners.
FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec AS prep
RUN mkdir -p /out/data && chmod 0700 /out/data

# glibc and libgcc only, no shell, no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/atmospherelabs-dev/zipher-server" \
      org.opencontainers.image.description="Shielded Zcash wallet server with a Bitcoin Core-compatible JSON-RPC" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --chmod=0755 dist/${TARGETARCH}/zipherd /usr/local/bin/zipherd
COPY --from=prep --chown=65532:65532 --chmod=0700 /out/data /data
ENV ZIPHERD_DATADIR=/data \
    HOME=/data
USER 65532:65532
WORKDIR /data
VOLUME ["/data"]
# Mainnet RPC; testnet uses 18282.
EXPOSE 8282
# zipherd shuts down cleanly on SIGINT.
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/zipherd"]
CMD ["run"]
