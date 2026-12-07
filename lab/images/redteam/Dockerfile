# Toolkit container for the campaign runner. It holds standard admin/network
# clients and is attached to a lab host's network namespace, so each campaign
# step originates from the correct zone and traverses the router exactly as a
# real action would. Used only against the lab's own containers.
FROM alpine:3.22
RUN apk add --no-cache curl netcat-openbsd nmap openssh-client sshpass postgresql17-client jq tcpdump
ENTRYPOINT ["sh", "-c"]
