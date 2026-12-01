FROM rust:1.86-slim-bookworm AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32-unknown-unknown && cargo install trunk --locked

COPY Cargo.toml ./
COPY crates ./crates

WORKDIR /app/crates/dashboard-leptos
RUN trunk build --release

FROM nginx:alpine
COPY docker/dashboard-nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/crates/dashboard-leptos/dist /usr/share/nginx/html
EXPOSE 80
