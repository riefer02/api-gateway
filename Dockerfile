# Build stage. One build step: a source edit recompiles the crate and its
# dependencies. The Rust build cache is delegated to BuildKit.
FROM rust:1.99-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY src ./src

RUN cargo build --release --locked --bin api-gateway

# Runtime stage: no shell, no package manager, runs as non-root.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

COPY --from=builder /app/target/release/api-gateway /usr/local/bin/api-gateway

USER nonroot:nonroot
EXPOSE 8080
# The bare default binds loopback for `cargo run`; a container must listen on
# its pod interface for probes and service traffic.
ENV HOST=0.0.0.0

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/api-gateway", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/api-gateway", "serve"]
