# Minimal lab host used for Phase 0 fabric tests and as the netinit helper.
# Phase 1 replaces the test hosts with real services.
FROM alpine:3.22
RUN apk add --no-cache iproute2 curl netcat-openbsd busybox-extras
# LISTEN="80 8080" starts a tiny TCP listener on each port.
CMD ["sh", "-c", "for p in ${LISTEN:-}; do httpd -f -p $p -h /tmp & done; exec sleep infinity"]
