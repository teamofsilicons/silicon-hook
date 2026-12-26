# The image for a pod: one program, no shell, no package manager.
# deploy/pods/README.md explains how it is run.
FROM rust:1.98.0-bookworm AS build
WORKDIR /src
# Only what the server is built from. The guides, the website and the tests can
# change without a new build.
COPY Cargo.toml Cargo.lock build.rs openapi.yaml ./
COPY migrations ./migrations
COPY deploy/postgres/grant-runtime.sql ./deploy/postgres/
COPY crates ./crates
COPY src ./src
# The commit that GET /api/v3/version names: --build-arg HOOK_BUILD_COMMIT=...
ARG HOOK_BUILD_COMMIT=unknown
RUN cargo build --release --locked -p silicon-hook --bin hook-server \
    && install -D target/release/hook-server /out/server

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/server /server
ENV HOOK_ENVIRONMENT=production HOOK_BIND_ADDR=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/server"]
CMD ["serve"]
