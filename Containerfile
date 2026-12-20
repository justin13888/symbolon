FROM --platform=$BUILDPLATFORM docker.io/library/node:24.24.0-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS ui
WORKDIR /ui
RUN npm install --global pnpm@12.30.1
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
