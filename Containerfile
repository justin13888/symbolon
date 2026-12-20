FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /symbolon ./cmd/symbolon

FROM scratch
COPY --from=build /symbolon /symbolon
USER 65532:65532
ENTRYPOINT ["/symbolon"]
CMD ["serve", "--config", "/etc/symbolon/config.toml"]
