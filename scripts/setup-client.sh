#!/bin/bash
set -e

echo "=== FRP 客户端一键部署 ==="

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
WORK_DIR=/opt/frp-client
mkdir -p "$WORK_DIR"

# 复制构建文件
cp Dockerfile docker-compose.client.yml "$WORK_DIR/docker-compose.yml"

# 检查是否已有配置
SKIP_CONFIG=false
if [ -f "$WORK_DIR/frpc.ini" ]; then
    echo ""
    echo ">>> 检测到已有配置：${WORK_DIR}/frpc.ini"
    read -rp "是否重新配置？[y/N，默认N]: " RESET_ENV
    if [[ ! "$RESET_ENV" =~ ^[Yy]$ ]]; then
        echo ">>> 保留现有配置"
        SKIP_CONFIG=true
    fi
fi

# 交互式配置
DEFAULT_SERVER_PORT=7000

if [ "${SKIP_CONFIG}" != "true" ]; then
    echo ""
    echo ">>> 配置参数（直接回车使用默认值）"
    echo ""

    read -rp "服务器地址（必填）: " SERVER_ADDR
    if [ -z "$SERVER_ADDR" ]; then
        echo "错误：服务器地址不能为空"
        exit 1
    fi

    read -rp "服务器端口 [${DEFAULT_SERVER_PORT}]: " SERVER_PORT
    SERVER_PORT=${SERVER_PORT:-$DEFAULT_SERVER_PORT}

    # 生成基础 frpc.ini
    cat > "$WORK_DIR/frpc.ini" <<EOF
[common]
server_addr = ${SERVER_ADDR}
server_port = ${SERVER_PORT}

[ssh]
type = tcp
local_ip = 127.0.0.1
local_port = 22
remote_port = 6000
EOF

    echo ">>> 配置已保存到 ${WORK_DIR}/frpc.ini"
    echo ">>> 如需添加更多代理规则，请编辑 ${WORK_DIR}/frpc.ini"
fi

# 启动服务
cd "$WORK_DIR"
BUILD_ARGS="--build-arg REGISTRY_MIRROR=${REGISTRY_MIRROR:-docker.io}"
FRP_TAR=$(ls frp_*.tar.gz 2>/dev/null | head -1)
if [ -n "$FRP_TAR" ]; then
    echo ">>> 检测到本地文件: ${FRP_TAR}，跳过下载"
    BUILD_ARGS="${BUILD_ARGS} --build-arg FRP_LOCAL_FILE=${FRP_TAR}"
fi
docker compose build $BUILD_ARGS
docker compose up -d

echo ""
echo "=== 部署完成 ==="
echo "已连接到服务器: $(grep server_addr "$WORK_DIR/frpc.ini" | awk '{print $3}'):$(grep server_port "$WORK_DIR/frpc.ini" | awk '{print $3}')"
echo ""
echo "查看日志: cd ${WORK_DIR} && docker compose logs -f"
