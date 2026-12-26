# The image for a pod: one program, no shell, no package manager. Both stages have
# to be the same Debian: a program built on a newer one does not start on an older.
# deploy/pods/README.md explains how it is run.
FROM rust:1-trixie AS build
WORKDIR /src
# The image brings rustup; rust-toolchain.toml says which Rust it uses.
COPY rust-toolchain.toml ./
RUN rustup toolchain install
# Only what the server is built from. The guides, the website and the tests can
# change without a new build.
COPY Cargo.toml Cargo.lock build.rs openapi.yaml ./
COPY migrations ./migrations
COPY deploy/postgres/grant-runtime.sql ./deploy/postgres/
COPY crates ./crates
COPY src ./src
RUN cargo build --release --locked -p silicon-hook --bin hook-server \
    && install -D target/release/hook-server /out/server

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /out/server /server
# The commit that GET /api/version names: --build-arg GIT_COMMIT_SHA=...
# Only here, so that a new commit alone does not compile everything again.
ARG GIT_COMMIT_SHA=unknown
ENV HOOK_BUILD_COMMIT=$GIT_COMMIT_SHA
ENV HOOK_ENVIRONMENT=production HOOK_BIND_ADDR=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/server"]
CMD ["serve"]
