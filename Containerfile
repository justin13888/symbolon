FROM --platform=$BUILDPLATFORM docker.io/library/node:24.24.0-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS ui
ARG BUILDARCH
# The hashes are those in mise.lock.
ADD --checksum=sha256:c59267a416546864ad3a7b9497c3d5b012114a7e944570524b15f71a407bd6ff https://github.com/pnpm/pnpm/releases/download/v12.30.1/pnpm-linux-x64-musl.tar.gz /pnpm/amd64.tar.gz
ADD --checksum=sha256:b9fb727a2d2c80d114a078b6d9af53b64c789eced10dd948e632128b173cc95b https://github.com/pnpm/pnpm/releases/download/v12.30.1/pnpm-linux-arm64-musl.tar.gz /pnpm/arm64.tar.gz
RUN tar -xzf "/pnpm/$BUILDARCH.tar.gz" -C /usr/local/bin pnpm
WORKDIR /ui
COPY ui/package.json ui/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY ui .
RUN pnpm build

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY ui/ui.go ui/
COPY --from=ui /ui/dist ui/dist
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X github.com/justin13888/symbolon/internal/server.Version=$VERSION" -o /symbolon ./cmd/symbolon
RUN mkdir -p /root-of-image/data

FROM scratch
COPY --from=build /symbolon /symbolon
COPY --from=build --chown=65532:65532 /root-of-image /
USER 65532:65532
ENTRYPOINT ["/symbolon"]
CMD ["serve", "--config", "/etc/symbolon/config.toml"]
