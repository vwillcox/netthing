# The netthing agent for any Linux host: amd64 (PCs, NAS boxes, mini PCs), arm64 (Raspberry Pi
# 3/4/5 on a 64-bit OS) and armv7 (32-bit Raspberry Pi OS). The binary is built outside Docker
# (see build.sh or the release workflow) and copied in per platform, so the multi-arch image
# builds in seconds instead of emulating a Rust compiler.
#
# Run it with host networking (ARP sweeps, DHCP, mDNS, SSDP and LLDP need the real LAN), e.g.
# with docker-compose.yml next to this file.
FROM debian:trixie-slim

# ca-certificates: HTTPS to the speed test, ISP lookup and push service.
# iw: the agent's own Wi-Fi link and nearby networks. iproute2: IPv6 neighbours (`ip -6 neigh`).
# traceroute: the traceroute tool. tzdata: TZ=Europe/London etc.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iproute2 iw traceroute tzdata \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG TARGETVARIANT
COPY bin/${TARGETARCH}${TARGETVARIANT}/netthing /usr/local/bin/netthing

ENV NETTHING_DATA_DIR=/data
VOLUME /data
EXPOSE 7878

HEALTHCHECK --interval=1m --timeout=5s --start-period=30s CMD ["netthing", "healthcheck"]
ENTRYPOINT ["netthing"]
CMD ["serve"]
