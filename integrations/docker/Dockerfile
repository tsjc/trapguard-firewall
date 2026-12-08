# Minimal Alpine OCI container for TrapGuard Agent or Self-Hosted Master
FROM alpine:3.20

RUN apk add --no-cache perl bash curl nftables ipset iptables tzdata \
    && mkdir -p /usr/local/trapguard /etc/trapguard /var/lib/trapguard /var/log/trapguard

COPY bin /usr/local/trapguard/bin
COPY lib /usr/local/trapguard/lib
COPY config /etc/trapguard

RUN chmod 755 /usr/local/trapguard/bin/* \
    && ln -sf /usr/local/trapguard/bin/trapguard-ctl /usr/local/bin/trapguard-ctl

ENV PERL5LIB=/usr/local/trapguard/lib
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/usr/local/trapguard/bin/trapguard-ctl", "health", "--quiet"]
ENTRYPOINT ["/usr/bin/perl", "/usr/local/trapguard/bin/trapguardd", "--foreground"]
