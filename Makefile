TARGET_DIR ?= target/release

build:
	cargo build -r --all

check:
	cargo check -r --all

fmt:
	cargo fmt --all

clippy:
	cargo clippy --all-targets --all-features -- -D warnings

fix:
	cargo clippy --workspace --all-features --benches --examples --tests --fix --allow-dirty

test:
	cargo test -r --all
