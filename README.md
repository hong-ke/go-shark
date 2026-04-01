# Go-Shark

基于 MITM 代理的 HTTP/HTTPS 抓包分析工具。解密后的明文数据异步旁路分析，不阻塞正常请求转发。

## 功能特性

- **HTTPS 解密**: 动态签发证书，透明解密 HTTPS 流量
- **异步旁路分析**: 明文数据通过 channel 异步分析，不影响代理转发性能
- **多格式输出**: 控制台可读格式 + JSON Lines + HAR 1.2
- **WebSocket 捕获**: 自动识别 WebSocket 升级，捕获帧数据
- **KeyLog 输出**: 兼容 Wireshark 的 NSS Key Log Format
- **Web UI**: 内嵌 Web 分析界面（含浏览器标签图标），请求列表、统计图表、请求重放
- **上游代理**: 支持 `--upstream-proxy`，链式代理 `浏览器 → go-shark → 上游代理 → 目标`，对需翻墙/内网代理的流量也能抓包
- **跨平台**: macOS / Linux / Windows 单二进制文件

## 默认端口

| 服务 | 默认端口 | 说明 |
|------|----------|------|
| HTTP/HTTPS 代理 | **18080** | 浏览器或系统「网页代理 / 安全网页代理」指向 `127.0.0.1:18080` |
| Web UI | **19090** | 浏览器打开 `http://127.0.0.1:19090`（或通过 `-p` / `--web-port` 修改） |

## 快速开始

```bash
# 本机构建
make build

# 将编译产物目录加入 PATH，便于直接使用 go-shark（当前终端会话有效）
export PATH="$(pwd)/build:$PATH"

# 生成 CA（首次或需换新 CA）
go-shark ca generate

# 安装 CA 到系统信任库（macOS 需 sudo）
sudo go-shark ca install

# 使用默认端口启动：代理 18080，Web 19090，终端打印每条 HTTPS 摘要
go-shark start -v
```

将系统或浏览器代理设为 **HTTP / HTTPS 均** 指向 `127.0.0.1:18080`，然后访问任意站点；打开 **http://127.0.0.1:19090** 查看抓包。

## 命令示例组合

以下假定已通过 `export PATH="$(pwd)/build:$PATH"`（或已将 `go-shark` 安装到系统 `PATH`）能直接执行 `go-shark`；也可将命令中的 `go-shark` 换成 `go run ./cmd/go-shark/`。

**仅改端口（仍输出到控制台）**

```bash
go-shark start -p 28080 --web-port 29090 -v
```

**代理 + JSON Lines + HAR + 详细日志（日常落盘）**

```bash
go-shark start \
  -p 18080 \
  --web-port 19090 \
  -o ./captures/session.jsonl \
  --har ./captures/session.har \
  -v
```

**增加 TLS Key Log（配合 Wireshark 解密）**

```bash
go-shark start \
  -p 18080 \
  --web-port 19090 \
  -o ./out/capture.jsonl \
  --har ./out/capture.har \
  --keylog ./out/sslkeylog.txt \
  -v
```

**限制单条 body 记录大小（字节）**

```bash
go-shark start -p 18080 --web-port 19090 --max-body 5242880 -o small.jsonl -v
```

**自定义 CA 与数据目录**

```bash
go-shark start --data-dir ~/.go-shark-custom -p 18080 --web-port 19090 -v
# CA 相关子命令同样支持：go-shark ca generate --data-dir ~/.go-shark-custom
```

**通过上游代理转发（HTTP 代理）**

适用于本身就需要代理才能访问的站点，go-shark 先做 MITM 解密抓包，再经上游代理出去。

```bash
go-shark start --upstream-proxy http://127.0.0.1:7890 -v
```

**通过上游代理转发（SOCKS5 代理）**

```bash
go-shark start --upstream-proxy socks5://127.0.0.1:1080 -v
```

**带认证的上游代理**

```bash
go-shark start --upstream-proxy http://user:pass@proxy.example.com:8080 -v
```

**关闭 Web UI**

`--web-port 0` 时不启动 Web 服务（仅代理与落盘/控制台）。

```bash
go-shark start -p 18080 --web-port 0 -o capture.jsonl -v
```

## CLI 说明

```text
go-shark start [flags]
  -p, --port int        代理监听端口 (默认 18080)
  -o, --output string   JSON Lines 输出路径
  --har string          HAR 输出路径
  --keylog string       NSS Key Log 路径（Wireshark）
  -v, --verbose         详细输出
  --max-body int        单条记录 body 上限 (默认 10MB)
  --data-dir string     CA 与数据目录 (默认 ~/.go-shark)
  --web-port int        Web UI 端口 (默认 19090)
  --upstream-proxy string  上游代理 URL (http://host:port 或 socks5://host:port)

go-shark ca generate           # 生成 CA
go-shark ca install            # 安装到系统信任库（常需 sudo）
go-shark ca export -o ca.crt   # 导出 CA 证书
go-shark ca uninstall          # 从系统移除
```

## 构建与交叉编译

```bash
# 当前平台单架构
make build

# 交叉编译：linux(amd64/arm64)、darwin(amd64/arm64)、windows(amd64)
# 产物在 build/ ，例如 go-shark-darwin-arm64、go-shark-windows-amd64.exe
make build-cross
# 与 build-cross 等价
make build-all
```

矩阵定义在 `Makefile` 的 `CROSS_PLATFORMS`；交叉编译使用 `CGO_ENABLED=0`，适合纯 Go 依赖的发布包。

## HTTPS 与浏览器打不开的排查要点

1. 必须先 **`ca install`** 并在钥匙串/证书管理中将 **Go-Shark CA** 设为信任（必要时「始终信任」）。  
2. 系统代理的 **HTTP 与 HTTPS** 都要指向与 `-p` 一致的端口（默认 **18080**）。  
3. Chrome 可关闭 QUIC（`chrome://flags` → Experimental QUIC → Disabled），避免部分流量不经 HTTP 代理。

## 架构

```
客户端 → go-shark (MITM Proxy) ─┬─→ 目标服务器        (直连模式)
                                 └─→ 上游代理 → 目标   (--upstream-proxy 模式)
              ↓ (async channel)
         旁路分析引擎
         ├── 控制台输出
         ├── JSON Lines 文件
         ├── HAR 文件
         └── Web UI (WebSocket 推送)
```

## 许可证

MIT License
