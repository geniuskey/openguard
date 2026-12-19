# OpenGuard observer image: runs an untrusted binary under strace with
# network-capable tools replaced by recording shims. Always started by the
# engine with --network none, all capabilities dropped and a read-only rootfs.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace procps git python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W -f='${Package} ${Version}\n' > /opt/og-packages.txt
COPY shims/ /opt/og/shims/
RUN chmod 0755 /opt/og/shims/* \
 && for t in curl wget ssh scp sftp nc ncat telnet; do ln -s egress-shim /opt/og/shims/$t; done \
 && ln -s git-shim /opt/og/shims/git
