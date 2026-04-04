ARG REGISTRY_MIRROR=docker.io
FROM ${REGISTRY_MIRROR}/library/alpine:3.20

ARG FRP_VERSION=0.37.1
ARG FRP_LOCAL_FILE=

# 如果提供了本地文件则 COPY 进来，否则 COPY 一个空占位
COPY ${FRP_LOCAL_FILE:-.gitignore} /tmp/frp_local_file

RUN if [ "$FRP_LOCAL_FILE" != "" ]; then \
        echo ">>> 使用本地文件"; \
        tar xzf /tmp/frp_local_file --strip-components=1 -C /usr/local/bin/ \
            frp_${FRP_VERSION}_linux_amd64/frps \
            frp_${FRP_VERSION}_linux_amd64/frpc; \
    else \
        echo ">>> 从 GitHub 下载 frp v${FRP_VERSION}..."; \
        wget --progress=bar:force -O /tmp/frp.tar.gz \
            https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/frp_${FRP_VERSION}_linux_amd64.tar.gz && \
        tar xzf /tmp/frp.tar.gz --strip-components=1 -C /usr/local/bin/ \
            frp_${FRP_VERSION}_linux_amd64/frps \
            frp_${FRP_VERSION}_linux_amd64/frpc; \
    fi && \
    rm -f /tmp/frp_local_file /tmp/frp.tar.gz

WORKDIR /etc/frp
