# waf-firewall 边缘防护网关

企业内部自研的 Go 边缘防护网关（WAF + 反向代理），部署在业务集群入口，为多个内部业务域名提供统一接入、限流、封禁与规则拦截能力。

## 架构

- `main.go`：进程入口。加载 `config.yaml` → 将主机配置导入 PostgreSQL → 从数据库回载系统配置与主机配置 → 启动 Proxy 服务（默认 8080）与 Admin 管理服务（9000）。
- `Proxy/`：业务流量入口。
  - `middleware/proxy_middleware.go`：限流中间件（Redis 滑动窗口，支持全局 API/静态/路径特定规则）、安全中间件（IP 封禁检查、封禁条件、WAF 规则引擎）、CORS、请求日志。
  - `handlers/proxy_handlers.go`：按 Host 分发的反向代理与静态文件服务、维护模式处理。
  - `index.go`：中间件链组装与 WAF 规则/配置预加载。
- `Admin/`：管理服务（gin，端口 9000，按管理域名鉴权）。白名单、封禁条件、封禁 IP、路径特定限流规则、主机配置、系统配置、WAF 规则与日志的管理 API。
- `Common/`：
  - `config/`：config.yaml 结构定义与加载。
  - `models/`：GORM 模型（白名单、封禁条件、封禁 IP、路径限流规则、系统配置、主机配置、WAF 规则、WAF 日志）。
  - `utils/`：客户端 IP 提取、白名单/封禁判定、Redis 滑动窗口限流、封禁写入（PostgreSQL + Redis 双写）、URL 通配符匹配、WAF 日志记录。

## 依赖

- Go 1.19
- Redis（限流计数、封禁缓存、WAF 规则缓存）
- PostgreSQL（规则、封禁记录、配置、日志持久化；服务启动前需先建表）

## 运行

```bash
go build -o /tmp/waf-gateway . && /tmp/waf-gateway
```

服务读取工作目录下的 `config.yaml`。业务流量走 8080（按 Host 头路由），管理 API 走 9000（需携带管理域名 Host 头）。

## 封禁机制现状

任一触发点（限流超限、封禁条件命中、WAF 规则 block）对违规 IP 施加固定时长封禁：写入 PostgreSQL `banned_ips` 表并在 Redis 设置对应 TTL 的封禁键。封禁时长取全局 `security.ban_duration_minutes`，路径特定限流规则可自带 `ban_duration_minutes` 覆盖。
