# Banner 指纹识别系统

基于 Go 实现的 Banner 指纹识别系统，通过正则规则引擎识别网络服务 Banner 中的协议、产品、版本和操作系统提示。

## 能力

- **HTTP API**：`POST /fingerprint` 批量识别，`GET /health` 健康检查
- **规则引擎**：JSON 配置化规则，支持正则提取版本、OS Hint，大小写不敏感
- **独立 Client**：读取本地 JSON 文件，通过 HTTP 调用 Server 并格式化输出
- **极简 MCP**：stdin/stdout JSON-RPC 2.0，暴露 `fingerprint_batch` 工具
- **Docker Compose**：一键启动 Server + Client，非 root、只读文件系统、cap 收紧

## 目录结构

```
cmd/
├── server/main.go      # HTTP Server 入口
├── client/main.go      # 独立 Client 入口
└── mcp/main.go         # MCP stdin/stdout 入口
internal/
├── fingerprint/
│   ├── model.go        # 数据模型
│   ├── engine.go       # 规则引擎
│   └── engine_test.go  # 引擎单元测试
└── httpapi/
    ├── handler.go      # HTTP 处理层
    └── handler_test.go # HTTP 接口测试
configs/rules.json      # 识别规则
testdata/banners.json   # 测试输入数据
Dockerfile              # 多阶段构建
compose.yaml            # Docker Compose
```

## 快速启动

### Docker Compose（推荐）

```bash
docker compose up --build
```

Client 会在 Server 健康检查通过后自动执行，输出识别结果。

### 本地运行

```bash
# 启动 Server
go run ./cmd/server/

# 另一终端：运行 Client
go run ./cmd/client/ -file testdata/banners.json -server http://localhost:8080

# MCP 模式
go run ./cmd/mcp/ < input.json
```

## API 示例

### 健康检查

```bash
curl http://127.0.0.1:8080/health
# {"status":"ok","rules_loaded":9}
```

### 批量识别

```bash
curl -s -X POST http://127.0.0.1:8080/fingerprint \
  -H "Content-Type: application/json" \
  -d '[
    {"ip":"1.2.3.4","port":22,"banner":"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"},
    {"ip":"1.2.3.5","port":80,"banner":"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"},
    {"ip":"1.2.3.6","port":9999,"banner":"RANDOM_SERVICE v1.0"}
  ]'
```

### 独立 Client

```bash
go run ./cmd/client/ -file testdata/banners.json -server http://localhost:8080
```

## MCP

极简 MCP 通过 stdin/stdout 交互，复用同一个 `fingerprint.Engine`，不引入额外网络服务或容器。

**工具**：`fingerprint_batch`

### 调用示例

```bash
# 本地运行 MCP
go run ./cmd/mcp/

# 发送 initialize（粘贴到终端）
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}

# 列出工具
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}

# 调用识别
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fingerprint_batch","arguments":{"items":[{"ip":"1.2.3.4","port":22,"banner":"SSH-2.0-OpenSSH_8.9p1 Ubuntu"}]}}}
```

Docker 镜像中包含 MCP 二进制：

```bash
docker compose run --rm --entrypoint /app/mcp server
```

## 规则文件

规则位于 `configs/rules.json`，结构如下：

```json
{
  "protocol": "SSH",
  "product": "OpenSSH",
  "pattern": "(?i)SSH-\\d+\\.\\d+-OpenSSH_(?P<version>[^\\s]+)",
  "os_patterns": {
    "Ubuntu": "(?i)Ubuntu",
    "Debian": "(?i)Debian"
  },
  "confidence": 0.95,
  "priority": 100
}
```

### 新增规则

- `protocol`：协议名
- `product`：产品名（HTTP 通用兜底等场景可为空）
- `pattern`：Go 正则，使用 `(?P<version>...)` 命名捕获组提取版本
- `os_patterns`：可选，OS 名称→正则映射，首个匹配即为 `os_hint`
- `confidence`：0~1 置信度
- `priority`：匹配优先级（越高越先尝试）
- 规则文件不存在、JSON 错误、正则非法或置信度越界都会导致启动退出

## 输入与输出

### 输入格式

```json
[
  {"ip": "1.2.3.4", "port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu"}
]
```

- `ip`：必填且非空
- `port`：1~65535
- `banner`：任意文本（可为空串）

### 输出格式

```json
{
  "ip": "1.2.3.4",
  "port": 22,
  "protocol": "SSH",
  "product": "OpenSSH",
  "version": "8.9p1",
  "os_hint": "Ubuntu",
  "confidence": 0.95
}
```

### 错误处理

- **无法识别**：返回 `protocol: "unknown"`，product/version/os_hint 为空，confidence 为 0，不会 panic 或 500
- **空 Banner**：同无法识别
- **非法 JSON**：返回 400
- **端口越界 / IP 为空**：返回 400
- **错误方法**：返回 405
- **请求体过大**（>2 MiB）：返回 413

## 支持的产品

| 协议 | 产品 | 版本提取 | OS 提示 |
|------|------|----------|---------|
| SSH | OpenSSH | ✓ | Ubuntu/Debian/CentOS/Red Hat/Windows |
| HTTP | nginx | ✓ | 同上 |
| HTTP | Apache | ✓ | 同上 |
| HTTP | Jetty | ✓ | - |
| HTTP | （通用兜底） | - | - |
| MySQL | MySQL | ✓ | - |
| Redis | Redis | - | 同上 |
| FTP | ProFTPD | ✓ | Debian/Ubuntu |
| FTP | vsFTPd | ✓ | - |

## 生产化措施

- **多阶段构建**：Builder 使用 Go 镜像，运行镜像仅 Alpine + 二进制
- **非 root**：容器以 uid 1000 用户运行
- **只读文件系统**：`read_only: true`，仅 `/tmp` 为 tmpfs
- **Capabilities 收紧**：`cap_drop: [ALL]`
- **`no-new-privileges:true`**
- **真实健康检查**：Server 的 `-healthcheck` 模式执行真实 HTTP 请求，不使用 `echo` 伪装
- **容器名访问**：Client 通过 `http://server:8080` 访问 Server，不依赖 localhost

## 测试

```bash
# 运行所有测试
go test ./...

# 代码格式检查
gofmt -w . && go vet ./...

# 构建 Docker 镜像
docker compose build
```

## 重要说明

本系统仅分析用户主动提供的 Banner 字符串，**不会主动扫描网络或发起连接**。
