FROM rust:1.86-slim-bookworm AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32-unknown-unknown && cargo install trunk --locked

COPY Cargo.toml ./
COPY crates/shared-types ./crates/shared-types
COPY crates/security-checker ./crates/security-checker
COPY crates/ml-engine ./crates/ml-engine
COPY crates/backend-api ./crates/backend-api
COPY crates/extension-wasm ./crates/extension-wasm
COPY crates/dashboard-leptos ./crates/dashboard-leptos

WORKDIR /app/crates/dashboard-leptos
RUN trunk build --release

FROM nginx:alpine
COPY docker/dashboard-nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/crates/dashboard-leptos/dist /usr/share/nginx/html
EXPOSE 80
