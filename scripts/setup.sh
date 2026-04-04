#!/bin/bash
set -e

echo "=== FRP 服务端一键部署 ==="

# 安装 Docker
if ! command -v docker &> /dev/null; then
    echo ">>> 安装 Docker..."
    apt-get update
    apt-get install -y ca-certificates curl
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list
    apt-get update
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
    systemctl enable docker
    echo ">>> Docker 安装完成"
else
    echo ">>> Docker 已安装，跳过"
fi

# 创建工作目录
WORK_DIR=/opt/frp
mkdir -p "$WORK_DIR"

# 复制构建文件
cp Dockerfile docker-compose.yml "$WORK_DIR/"

# 检查是否已有配置
SKIP_CONFIG=false
if [ -f "$WORK_DIR/frps.ini" ]; then
    echo ""
    echo ">>> 检测到已有配置：${WORK_DIR}/frps.ini"
    read -rp "是否重新配置？[y/N，默认N]: " RESET_ENV
    if [[ ! "$RESET_ENV" =~ ^[Yy]$ ]]; then
        echo ">>> 保留现有配置"
        SKIP_CONFIG=true
    fi
fi

# 交互式配置
DEFAULT_BIND_PORT=7000
DEFAULT_DASHBOARD_PORT=7900
DEFAULT_DASHBOARD_USER=xym
DEFAULT_VHOST_HTTP_PORT=8080

if [ "${SKIP_CONFIG}" != "true" ]; then
    echo ""
    echo ">>> 配置参数（直接回车使用默认值）"
    echo ""

    read -rp "绑定端口 [${DEFAULT_BIND_PORT}]: " BIND_PORT
    BIND_PORT=${BIND_PORT:-$DEFAULT_BIND_PORT}

    read -rp "Dashboard 端口 [${DEFAULT_DASHBOARD_PORT}]: " DASHBOARD_PORT
    DASHBOARD_PORT=${DASHBOARD_PORT:-$DEFAULT_DASHBOARD_PORT}

    read -rp "Dashboard 用户名 [${DEFAULT_DASHBOARD_USER}]: " DASHBOARD_USER
    DASHBOARD_USER=${DASHBOARD_USER:-$DEFAULT_DASHBOARD_USER}

    read -rp "Dashboard 密码（必填）: " DASHBOARD_PWD
    if [ -z "$DASHBOARD_PWD" ]; then
        echo "错误：Dashboard 密码不能为空"
        exit 1
    fi

    read -rp "HTTP 虚拟主机端口 [${DEFAULT_VHOST_HTTP_PORT}]: " VHOST_HTTP_PORT
    VHOST_HTTP_PORT=${VHOST_HTTP_PORT:-$DEFAULT_VHOST_HTTP_PORT}

    # 生成 frps.ini
    cat > "$WORK_DIR/frps.ini" <<EOF
[common]
bind_addr = 0.0.0.0
bind_port = ${BIND_PORT}

dashboard_addr = 0.0.0.0
dashboard_port = ${DASHBOARD_PORT}
dashboard_user = ${DASHBOARD_USER}
dashboard_pwd = ${DASHBOARD_PWD}

vhost_http_port = ${VHOST_HTTP_PORT}

log_level = info
log_max_days = 3
EOF

    # 生成 .env（用于 docker-compose 端口映射）
    cat > "$WORK_DIR/.env" <<EOF
FRP_BIND_PORT=${BIND_PORT}
FRP_DASHBOARD_PORT=${DASHBOARD_PORT}
FRP_VHOST_HTTP_PORT=${VHOST_HTTP_PORT}
EOF

    echo ">>> 配置已保存到 ${WORK_DIR}/frps.ini"
fi

# 构建并启动
cd "$WORK_DIR"
BUILD_ARGS="--build-arg REGISTRY_MIRROR=${REGISTRY_MIRROR:-docker.io}"
FRP_TAR=$(ls frp_*.tar.gz 2>/dev/null | head -1)
if [ -n "$FRP_TAR" ]; then
    echo ">>> 检测到本地文件: ${FRP_TAR}，跳过下载"
    BUILD_ARGS="${BUILD_ARGS} --build-arg FRP_LOCAL_FILE=${FRP_TAR}"
fi
docker compose build $BUILD_ARGS
docker compose up -d

# 获取公网 IP
PUBLIC_IP=$(curl -s --max-time 5 ifconfig.me || echo "获取失败")

echo ""
echo "=== 部署完成 ==="
echo "服务器地址: ${PUBLIC_IP}"
echo "绑定端口: $(grep bind_port frps.ini | head -1 | awk '{print $3}')"
echo "Dashboard: http://${PUBLIC_IP}:$(grep dashboard_port frps.ini | awk '{print $3}')"
echo ""
echo "请在防火墙/安全组中放行对应端口（TCP）"
