# Internal file server: SSH for admins (22) and a read-only HTTP share (8080).
# Deliberately weak for the lab: password login is allowed, and the ops user
# keeps a database credential in ~/.pgpass. That is the intended pivot from
# the internal zone to the secure zone.
FROM alpine:3.22
RUN apk add --no-cache openssh-server busybox-extras netcat-openbsd postgresql17-client \
 && adduser -D -s /bin/sh ops \
 && mkdir -p /srv/share \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && printf 'Quarterly reports and runbooks live here.\n' > /srv/share/README.txt
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22 8080
ENTRYPOINT ["/entrypoint.sh"]
