# Test image for the NAT / relay scenario: the ghostwire binary plus the
# network tools the script drives (routing, NAT, iperf3).
FROM golang:1.26.11-alpine AS builder
RUN apk add --no-cache git
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags "-s -w" -o /ghostwire ./cmd/ghostwire

FROM alpine:3.20
RUN apk add --no-cache iproute2 iproute2-tc iputils iptables curl bash iperf3 ffmpeg ethtool
COPY --from=builder /ghostwire /usr/local/bin/ghostwire
RUN mkdir -p /etc/ghostwire /var/log/ghostwire
ENTRYPOINT ["sleep", "infinity"]
