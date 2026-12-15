# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=v0.2.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/mcp-ssh-server ./cmd/mcp-ssh-server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates \
    && addgroup -S mcp \
    && adduser -S -G mcp -h /home/mcp mcp \
    && mkdir -p /home/mcp/.ssh \
    && chmod 700 /home/mcp/.ssh \
    && chown -R mcp:mcp /home/mcp

COPY --from=builder /out/mcp-ssh-server /usr/local/bin/mcp-ssh-server

USER mcp
WORKDIR /home/mcp

ENTRYPOINT ["/usr/local/bin/mcp-ssh-server"]
