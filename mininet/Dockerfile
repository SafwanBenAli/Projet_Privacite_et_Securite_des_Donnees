FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      mininet openvswitch-switch \
      python3 python3-scapy \
      python3-sklearn python3-pandas python3-numpy python3-joblib \
      iproute2 iputils-ping net-tools ethtool kmod procps \
      curl tcpdump hping3 iperf \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

WORKDIR /app
ENTRYPOINT ["/entrypoint.sh"]
CMD ["sleep", "infinity"]
