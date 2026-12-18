# 仓库约定

Waysplice 是可嵌入 Go 应用的三层网络库。节点负责认证、发现、选路与 IP 收发，宿主提供拓扑和信任策略。[包职责](docs/develop/architecture.md) · [接入指南](docs/integration.md)

## 开发约定

- TLS 使用节点证书认证身份，握手后另行验证集群授权。修改握手、授权或帧格式时核对 [Mesh 协议](docs/develop/mesh.md)。
- `client/` 是独立 Go 模块，复用根模块的 `service`。界面与平台集成见[客户端架构](docs/develop/architecture.md#网络客户端)，构建见[测试指南](docs/develop/testing.md#网络客户端)。
- `yamux/` 是独立 Go 模块，根模块使用其发布版本。变更流复用器后核对[联调与发布流程](docs/develop/testing.md#联调与发布-yamux)。
- 命令参数统一记录在 [CLI 参考](docs/cli.md)，YAML 字段统一记录在[配置参考](docs/serve-config.md)。公开 API 用法变更时，同步更新指南和 [examples/](README.md#examples) 下的示例，并运行受影响的示例。

## 验证

- 从仓库根目录运行 `make fmt`、`make lint` 和 `make check`。涉及并发、节点生命周期或网络收发路径时，加跑 `make race`。
- UI 自动化测试验证操作结果、状态变化和持久化。布局、配色和换行通过实机或截图人工验收。
- `make chaos` 覆盖客户端、节点、吊销、服务和端到端故障，重放十个故障种子。
- 改动 NAT 穿透、中继或共享端口时，从 `e2e/` 选择对应场景。原生 TUN 验收和故障种子重放见[测试指南](docs/develop/testing.md)，gVisor 网关的补丁验证见 [CI 的 gateway 作业](.github/workflows/test.yml)。

## 约束

### 代码注释

- **禁止无意义注释**：严禁注释显而易见的逻辑（如 `// 定义状态`、`// 渲染列表`）。
- **代码自解释**：用语义化命名和组件拆分代替注释；仅在复杂业务规则、正则或 Hack 处简述 **Why**。

### 页面布局与文案

- 通过视觉层级、图标、占位符和空状态引导操作。
- 风险操作和容易误解的表单保留简短提示，避免大段界面说明。

### 文档约束

- Go 注释（含 Go doc）和 `README.md` 使用英文，其余项目文档使用中文。
- `README.md` 提供项目入口。`docs/` 面向客户端、CLI、本机 HTTP 和 Go API 用户。实现、协议编码、构建和测试放在 `docs/develop/`。
- 优先维护已有文档，只写必要的操作、限制和注意事项。除非明确要求，不另建总结、变更记录或教程。
