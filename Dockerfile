# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/subconverter ./cmd/subconverter

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S subconverter \
    && adduser -u 10001 -S -G subconverter -h /app -s /sbin/nologin subconverter \
    && mkdir -p /app/logs /app/templates /app/profiles \
    && chown -R 10001:10001 /app

WORKDIR /app

COPY --from=builder --chown=10001:10001 /out/subconverter /app/subconverter

ENV TZ=Asia/Shanghai \
    SUBCONVERTER_ADDR=:8080 \
    SUBCONVERTER_LOG_DIR=/app/logs \
    SUBCONVERTER_TEMPLATE_DIR=/app/templates \
    SUBCONVERTER_PROFILE_DIR=/app/profiles

EXPOSE 8080

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/app/subconverter"]
