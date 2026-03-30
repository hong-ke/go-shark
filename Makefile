BINARY_NAME=go-shark
VERSION=0.1.0
BUILD_DIR=build
LDFLAGS=-ldflags "-s -w -X main.version=$(VERSION)"

# 交叉编译目标：GOOS/GOARCH（windows 自动加 .exe）
CROSS_PLATFORMS=linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: build build-cross build-all clean test run ca-gen ca-install ensure-build-dir

ensure-build-dir:
	@mkdir -p $(BUILD_DIR)

build: ensure-build-dir
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/go-shark/

# 一次性交叉编译当前矩阵（本机与 release 常用组合）
build-cross: ensure-build-dir
	@set -e; \
	for p in $(CROSS_PLATFORMS); do \
		goos=`echo $$p | cut -d/ -f1`; \
		goarch=`echo $$p | cut -d/ -f2`; \
		ext=""; \
		if [ "$$goos" = "windows" ]; then ext=".exe"; fi; \
		out="$(BUILD_DIR)/$(BINARY_NAME)-$$goos-$$goarch$$ext"; \
		echo "==> GOOS=$$goos GOARCH=$$goarch -> $$out"; \
		GOOS=$$goos GOARCH=$$goarch CGO_ENABLED=0 go build $(LDFLAGS) -o $$out ./cmd/go-shark/; \
	done

build-all: build-cross

clean:
	rm -rf $(BUILD_DIR)

test:
	go test ./... -v

run:
	go run ./cmd/go-shark/ start -v

ca-gen:
	go run ./cmd/go-shark/ ca generate

ca-install:
	go run ./cmd/go-shark/ ca install
