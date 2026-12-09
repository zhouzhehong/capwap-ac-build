CARGO ?= cargo
TARGET ?= mipsel-unknown-linux-musl

.PHONY: test host target clean

test:
	$(CARGO) test

host:
	$(CARGO) build --release

target:
	CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER=$${CROSS_COMPILE:-mipsel-openwrt-linux-musl-}gcc \
	RUSTFLAGS='-C opt-level=z -C lto=yes -C codegen-units=1 -C panic=abort' \
	$(CARGO) build --release --target $(TARGET)

clean:
	$(CARGO) clean
