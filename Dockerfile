ARG REGISTRY_MIRROR=docker.io
FROM ${REGISTRY_MIRROR}/library/alpine:3.20

ARG FRP_VERSION=0.37.1

RUN wget -qO- https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/frp_${FRP_VERSION}_linux_amd64.tar.gz \
    | tar xz --strip-components=1 -C /usr/local/bin/ \
      frp_${FRP_VERSION}_linux_amd64/frps \
      frp_${FRP_VERSION}_linux_amd64/frpc

WORKDIR /etc/frp
