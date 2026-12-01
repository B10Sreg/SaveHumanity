FROM rust:1.86-slim-bookworm AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml ./
COPY crates/shared-types ./crates/shared-types
COPY crates/security-checker ./crates/security-checker
COPY crates/ml-engine ./crates/ml-engine
COPY crates/backend-api ./crates/backend-api
COPY crates/extension-wasm ./crates/extension-wasm
COPY crates/dashboard-leptos ./crates/dashboard-leptos

RUN cargo build --release -p backend-api

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/backend-api /usr/local/bin/backend-api
EXPOSE 8080
ENV BIND_ADDR=0.0.0.0:8080
ENTRYPOINT ["/usr/local/bin/backend-api"]
