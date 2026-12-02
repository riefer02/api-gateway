# Build the runtime as its own binary. The context is `runtime/`, not the repo
# root: the workspace and lockfile are independent from the gateway's.
FROM rust:1.99-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY src ./src

RUN cargo build --release --locked --bin api-runtime

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /app/target/release/api-runtime /usr/local/bin/api-runtime

USER nonroot:nonroot
EXPOSE 8081 8082

# The bare default is loopback for `cargo run`; a container must accept traffic
# on its pod interface or probes and service traffic never arrive.
ENV RUNTIME_BIND=0.0.0.0:8081

ENTRYPOINT ["/usr/local/bin/api-runtime"]
