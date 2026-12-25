# TaskNexus 公网隧道插件（`tasknexus-plugin-tunnel`）

在不暴露内网入站端口的前提下，通过出向 WSS + `yamux` 多路复用反向隧道连接公网与内网 TaskNexus 平台，并按能力开关选择性开放指定入口（`v1.0.0` 支持 Webhook 工作流触发，传输底座已原生支持大文件流式传输、SSE 与双向 WebSocket 以便后续扩展外网前端接入）。

## 架构组成

- **内网托管代理（`tasknexus-tunnel agent --managed`）**：由 TaskNexus 宿主托管服务（K8s 2 副本 / Compose 子进程）自动编排与生命周期管理，自动从后端拉取配置并上报多副本心跳状态。
- **公网边缘服务端（`tasknexus-tunnel server`）**：独立部署于具备公网入口的服务器或集群，接收外部流量与内网出向 `/tunnel/ws` 多路复用隧道。

## 快速构建与测试

```bash
# Go 隧道引擎单测
cd tunnel && go test -v -race ./...

# 前端校验与构建
cd frontend && npm run type-check && npm run test && npm run build
```
