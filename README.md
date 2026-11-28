# FRP 部署指南

基于 [frp](https://github.com/fatedier/frp) v0.72.0 的 Docker 部署方案，用于内网穿透。

## 目录结构

```
frp/
├── Dockerfile                  # 构建镜像（下载 frp 二进制）
├── docker-compose.yml          # 服务端 compose
├── docker-compose.client.yml   # 客户端 compose
├── frps.ini.example            # 服务端配置模板
├── frpc.ini.example            # 客户端配置模板
├── .gitignore
├── scripts/
│   ├── setup.sh                # 服务端一键部署
│   └── setup-client.sh         # 客户端一键部署
└── README.md
```

---

## 服务端部署

### 使用公开镜像（无需登录）

GitHub Actions 在 `main` 通过漏洞扫描、依赖校验和 TCP/UDP/STCP 兼容性测试后，
将同一份 Linux amd64 镜像发布到 GitHub Container Registry：

```bash
docker pull ghcr.io/cex-trader/frp-docker:latest
```

`latest` 和 `stable` 指向最近通过校验的版本；`sha-<完整提交 SHA>` 用于固定版本。
部署时也可使用 `ghcr.io/cex-trader/frp-docker@sha256:<摘要>` 固定镜像内容。
当前只发布 `linux/amd64`，Apple Silicon 需使用 `--platform linux/amd64`。
镜像包含 `frps` 和 `frpc`，运行配置通过挂载提供，不包含用户的 token、密码或实际部署配置。

使用本项目的 Compose 文件时，在 `.env` 中设置：

```dotenv
FRPS_IMAGE=ghcr.io/cex-trader/frp-docker:stable
FRPC_IMAGE=ghcr.io/cex-trader/frp-docker:stable
```

服务端运行示例（先编辑 `frps.ini` 配置）：

```bash
cp frps.ini.example frps.ini
docker compose pull
docker compose up -d
```

维护者：公开发布 job 仅在 `main` 的非 PR 运行中执行，使用自动提供的 `GITHUB_TOKEN`
和 `packages: write` 权限，不使用 ACR 凭证。它下载本次运行的已验证镜像，核验归档哈希、
运行镜像配置、扫描报告和协议结果后发布，不重新构建。原有私有 ACR 发布与匿名访问拒绝检查保留。
GHCR 与 ACR 在独立 job 中并行发布，私有仓库的网络延迟不会阻塞公开镜像发布。
首次发布后，在 GitHub 包设置中将 `frp-docker` 的可见性设为 **Public**；
公开代码仓库不会自动让新建的 GHCR 包公开。

### 前置条件

- 一台云服务器（Debian/Ubuntu）
- 防火墙/安全组放行对应端口（TCP）

### 一键部署（推荐）

```bash
cd frp
bash scripts/setup.sh
```

脚本会自动完成：安装 Docker、交互式配置、构建镜像、启动服务。

部署完成后需在防火墙/安全组放行以下端口：
- 绑定端口（默认 7000）
- Dashboard 端口（默认 7900）
- HTTP 虚拟主机端口（默认 8080）
- 客户端配置中的 remote_port

### 手动部署

```bash
cp frps.ini.example frps.ini
# 编辑 frps.ini，修改密码等配置
docker compose build
docker compose up -d
```

### 常用操作

```bash
# 查看日志
docker compose logs -f

# 停止
docker compose down

# 重启（修改配置后）
docker compose up -d

# 重新构建
docker compose build && docker compose up -d
```

### Dashboard

部署完成后可通过浏览器访问 Dashboard：

```
http://服务器IP:7900
```

使用配置中设置的用户名和密码登录。

---

## 客户端部署

### 一键部署（推荐）

```bash
cd frp
bash scripts/setup-client.sh
```

### 手动部署

```bash
cp frpc.ini.example frpc.ini
# 编辑 frpc.ini，填入服务器信息和代理规则
docker compose -f docker-compose.client.yml build
docker compose -f docker-compose.client.yml up -d
```

### 代理规则示例

编辑客户端配置文件添加代理规则：

```ini
[common]
server_addr = 服务器IP
server_port = 7000

# SSH 穿透
[ssh]
type = tcp
local_ip = 127.0.0.1
local_port = 22
remote_port = 6000

# Web 服务穿透
[web]
type = http
local_ip = 127.0.0.1
local_port = 80
custom_domains = example.com

# 多个本地服务
[mysql]
type = tcp
local_ip = 127.0.0.1
local_port = 3306
remote_port = 6001
```

修改配置后重启客户端：

```bash
cd /opt/frp-client
docker compose restart
```

---

## 故障排查

```bash
# 查看服务端日志
cd /opt/frp && docker compose logs -f

# 查看客户端日志
cd /opt/frp-client && docker compose logs -f

# 检查端口连通性
nc -zv 服务器IP 7000

# 检查防火墙
sudo iptables -L -n | grep 7000
```


## Validated private security releases

GitHub Actions builds Linux amd64 images on pull requests and main. It scans the
runtime OS and embedded application dependencies, scans the patched lockfiles,
and tests TCP/UDP compatibility with deployed legacy versions before publication.
HIGH/CRITICAL findings, missing scan coverage or failed protocol checks block release.
Only main publishes the exact scanned image to a pre-created **private** ACR repo.
Configure repository secrets `ACR_REGISTRY`, `ACR_USERNAME`, `ACR_PASSWORD`, `ACR_IMAGE`.
The full commit tag is immutable; `release.json` in the workflow artifact records
its registry digest and scan hashes. Anonymous manifest access must be denied.

Set `FRPS_IMAGE` to the full private
`repository@sha256:...` value. Back up the existing deployment and preserve its
ports, credentials, mounts and network before changing the image. Deploy one
service at a time with an independent rollback timer, then verify real traffic.
The workflow publishes images; it does not restart production automatically.


## macOS Docker Desktop 访问端

使用发布流程验证后的私有 `stable` 镜像。在 `.env` 中设置 `FRPC_IMAGE=仓库地址:stable`，
将现有访问端配置保存在已被 Git 忽略的 `frpc.ini`。保留 `[common] token` 和各 STCP `sk`。
当前发布平台为 `linux/amd64`，Apple Silicon 使用 Docker Desktop 的兼容运行能力。

```bash
./scripts/update-client.sh
```

更新脚本会拉取镜像，先用临时端口检查访问链路，再重建正式容器；失败时恢复旧镜像和生成配置。
SSH/VNC 规则校验协议响应，其他 STCP 规则校验 TCP 连接。新增 STCP visitor 会自动生成端口映射。
容器内访问端监听 `0.0.0.0`，Mac 端口始终只发布到 `127.0.0.1`。
私密运行配置和回滚记录位于已被 Git 忽略的 `.local/`，权限为仅当前用户可读。
初次从原生客户端迁移应先做好独立回滚，释放旧进程的端口后再启动容器。

生成配置后，也可以手动更新：

```bash
docker compose -f docker-compose.client.yml -f .local/compose.client.mac.json pull
docker compose -f docker-compose.client.yml -f .local/compose.client.mac.json up -d
```

`stable` 只在提交镜像经过扫描、协议校验和私有性检查后提升，且与提交镜像保持相同摘要。
提交 SHA 标签及发布证据继续保留，用于定位具体版本和回滚。发布前还加密保存经过校验的镜像归档，
用于在镜像仓库传输中断时恢复同一份产物；恢复时必须使用接收方私钥解密，并核对归档、配置和扫描报告哈希。配置仓库 secret `IMAGE_ARCHIVE_RECIPIENT` 为接收方公开证书；私钥只保留在接收设备，禁止提交。
