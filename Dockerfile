# syntax=docker/dockerfile:1
ARG BUILDPLATFORM
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go healthcheck.go ./
COPY adminui/ ./adminui/
COPY dnsaudit/ ./dnsaudit/
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
RUN set -eu; \
    if [ "$TARGETARCH" = arm ]; then export GOARM="${TARGETVARIANT#v}"; fi; \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/coredns .

# RouterOS runs configured healthcheck-cmd through /bin/sh.
FROM busybox:1.37.0-musl AS health-shell
FROM scratch
COPY --from=health-shell /bin/busybox /bin/sh
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/coredns /coredns
COPY Corefile allow.txt block.txt enabled.txt warnlist.txt blocklist.txt /etc/coredns/
ENV ZIPKIN_ENDPOINT=http://127.0.0.1:9411/api/v2/spans \
    TRACE_EVERY=100 \
    TRACE_SERVICE=coredns-mikrotik \
    PROMETHEUS_LISTEN=:9153 \
    WARNLIST_FILE=/etc/coredns/warnlist.txt \
    DNS_ALLOW_FILE=/etc/coredns/allow.txt \
    DNS_BLOCKLIST=/etc/coredns/block.txt \
    DNS_POLICY_ENABLED_FILE=/etc/coredns/enabled.txt \
    DNS_POLICY_RELOAD=5s \
    HAGEZI_SOURCE=https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt \
    HAGEZI_CACHE=off \
    HAGEZI_BOOTSTRAP_DNS=1.1.1.1:53 \
    HAGEZI_RELOAD=8h \
    HAGEZI_AT=off \
    HAGEZI_TIMEZONE=UTC \
    DNS_AUDIT_LOG=stdout
EXPOSE 53/udp 53/tcp 8080/tcp 9153/tcp 8443/tcp
ENTRYPOINT ["/coredns"]
CMD ["-conf", "/etc/coredns/Corefile"]
