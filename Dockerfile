# Stable frp with patched dependencies; build both web UIs before embedding.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
RUN apk add --no-cache git nodejs npm
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOMAXPROCS=2 GOMEMLIMIT=2GiB
WORKDIR /src
ADD --checksum=sha256:20e2249c2b17cb7624317b0a9a0baed06c80c547d27568d18a32c78e46d79230 https://codeload.github.com/fatedier/frp/tar.gz/v0.72.0 /tmp/source.tar.gz
RUN tar -xzf /tmp/source.tar.gz --strip-components=1 -C /src
RUN --mount=type=cache,target=/root/.npm cd web \
    && npm pkg set devDependencies.vue=3.5.42 overrides.vue=3.5.42 overrides.source-map-js=1.2.2 overrides.vite=7.3.7 \
       'overrides.brace-expansion@1=1.1.20' 'overrides.brace-expansion@2=2.1.6' 'overrides.brace-expansion@5=5.0.11' \
       overrides.shell-quote=1.11.0 'overrides.svgo@3=3.3.5' overrides.undici=7.30.1 \
    && mv package-lock.json /tmp/upstream-web-package-lock.json \
    && npm install --package-lock-only --ignore-scripts
RUN --mount=type=cache,target=/root/.npm cd web && npm ci && npm run build --workspace frps && npm run build --workspace frpc
RUN --mount=type=cache,target=/go/pkg/mod go get github.com/go-jose/go-jose/v4@v4.1.9 && go mod tidy && go mod download
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    test -d web/frps/dist && test -d web/frpc/dist \
    && GOOS=linux GOARCH="$TARGETARCH" go build -trimpath -ldflags="-s -w" -tags=frps -o /out/frps ./cmd/frps \
    && GOOS=linux GOARCH="$TARGETARCH" go build -trimpath -ldflags="-s -w" -tags=frpc -o /out/frpc ./cmd/frpc
RUN mkdir -p /evidence/web && cp go.mod go.sum /evidence/ && cp web/package.json web/package-lock.json /evidence/web/

FROM scratch AS evidence
COPY --from=build /evidence/ /

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
RUN apk add --no-cache --upgrade ca-certificates libcrypto3=3.5.9-r1 libssl3=3.5.9-r1
COPY --from=build /out/frps /out/frpc /usr/local/bin/
WORKDIR /etc/frp
LABEL org.opencontainers.image.version="0.72.0-selfhosts-r3"
CMD ["frps", "-c", "/etc/frp/frps.ini"]
