# RansomGuard v4.0 eBPF Build System
# Compiles Rust-based eBPF programs via aya-build-tool + clang

BPF_TARGET  ?= bpfel-unknown-none
BPF_DIR     ?= ebpf
CARGO       ?= cargo
CLANG       ?= clang
LLC         ?= llc
PROTO_DIR   ?= proto

.PHONY: all ebpf loader proto clean

all: proto ebpf loader

ebpf:
	cd $(BPF_DIR) && \
	$(CARGO) +nightly build \
		--target $(BPF_TARGET) \
		--release \
		-Z build-std=core
	@echo "eBPF object: target/$(BPF_TARGET)/release/rg-ebpf"

loader:
	cd loader && $(CARGO) build --release
	@echo "Loader binary: loader/target/release/rg-loader"

proto:
	cd $(PROTO_DIR) && protoc \
		--rust_out ../loader/src \
		--grpc_out ../loader/src \
		--plugin=protoc-gen-grpc=$(shell which grpc_rust_plugin) \
		edr.proto 2>/dev/null || true
	# Python stubs
	python -m grpc_tools.protoc \
		-I. \
		--python_out=. \
		--grpc_python_out=. \
		$(PROTO_DIR)/edr.proto 2>/dev/null || true

run: all
	sudo ./loader/target/release/rg-loader \
		--grpc-listen 127.0.0.1:50051 \
		--ssl-lib-path /usr/lib/x86_64-linux-gnu/libssl.so.3

run-tui:
	cd .. && python ransomguard_grpc_client.py

clean:
	cd $(BPF_DIR) && $(CARGO) clean
	cd loader && $(CARGO) clean
	rm -rf proto/*_pb2.py proto/*_pb2.pyi proto/*_pb2_grpc.py
