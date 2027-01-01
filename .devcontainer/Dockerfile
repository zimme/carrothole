FROM rust:1.101.0-slim-bookworm@sha256:caa025454039d15b7ee1b7b546feda744fd691614fb9a9299c92b33459e0d7de

ENV CARGO_HOME=/cargo-home \
    CARGO_TARGET_DIR=/workspaces/carrothole/target \
    PATH=/cargo-home/bin:/usr/local/cargo/bin:${PATH}

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates git shellcheck ripgrep \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 vscode \
    && useradd --uid 1000 --gid vscode --create-home --shell /bin/bash vscode \
    && install -d -o vscode -g vscode /cargo-home /workspaces/carrothole/target

RUN rustup component add clippy rustfmt
COPY entrypoint.sh /usr/local/bin/carrothole-development-entrypoint
RUN chmod 0755 /usr/local/bin/carrothole-development-entrypoint

WORKDIR /workspaces/carrothole
ENTRYPOINT ["/usr/local/bin/carrothole-development-entrypoint"]
CMD ["sleep", "infinity"]
