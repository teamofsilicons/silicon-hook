# Stand-ins for Silicon Accounts and Ting (examples/pod_neighbours.rs), only for
# the tests in this folder. Never deployed.
FROM rust:1-trixie AS build
WORKDIR /src
# The image brings rustup; rust-toolchain.toml says which Rust it uses.
COPY rust-toolchain.toml ./
RUN rustup toolchain install
COPY Cargo.toml Cargo.lock build.rs openapi.yaml ./
COPY migrations ./migrations
COPY deploy/postgres/grant-runtime.sql ./deploy/postgres/
COPY crates ./crates
COPY src ./src
COPY examples ./examples
COPY tests ./tests
# Not a release build: it only has to answer a test.
RUN CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p silicon-hook --example pod_neighbours \
    && install -D target/debug/examples/pod_neighbours /out/pod_neighbours

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /out/pod_neighbours /pod_neighbours
ENTRYPOINT ["/pod_neighbours"]
