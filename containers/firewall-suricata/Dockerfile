FROM alpine:3.20

LABEL maintainer="Oguzhan Bicakci <234410084>"
LABEL description="Containerized Security Gateway: Linux iptables.conf + Suricata IDS + syslog-ng (UDP 5514/5515)"

RUN apk add --no-cache \
    bash \
    iptables \
    iproute2 \
    python3 \
    suricata \
    syslog-ng \
    curl

COPY iptables.conf /etc/firewall/iptables.conf
COPY suricata.yaml /etc/suricata/suricata.yaml
COPY rules/local.rules /etc/suricata/rules/local.rules
COPY syslog-ng.conf /etc/syslog-ng/syslog-ng.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh /etc/firewall/iptables.conf \
    && chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
