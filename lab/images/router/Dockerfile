FROM alpine:3.22
RUN apk add --no-cache nftables iproute2 tcpdump conntrack-tools
COPY ruleset.nft /etc/lab/ruleset.nft
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
