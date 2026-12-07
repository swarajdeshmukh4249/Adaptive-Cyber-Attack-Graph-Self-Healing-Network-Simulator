# Network scanner. Runs inside the router's network namespace, which has a leg
# in every zone, so it sees the defender's full inventory rather than only what
# one zone can reach. Reachability between hosts is measured separately.
FROM alpine:3.22
RUN apk add --no-cache nmap nmap-scripts netcat-openbsd
ENTRYPOINT ["nmap"]
