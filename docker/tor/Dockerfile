# Base image pinned by digest; .github/dependabot.yml proposes updates monthly.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update && apt-get install -y --no-install-recommends \
    tor \
    curl \
    netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# No torrc in the image: the entrypoint renders it at container start (see entrypoint.sh).
COPY entrypoint.sh /usr/local/bin/tor-entrypoint

# The entrypoint writes /etc/tor/torrc as debian-tor (not root)
RUN chmod 755 /usr/local/bin/tor-entrypoint \
    && rm -f /etc/tor/torrc \
    && chown debian-tor:debian-tor /etc/tor \
    && chown -R debian-tor:debian-tor /var/lib/tor

EXPOSE 9050

USER debian-tor

CMD ["/usr/local/bin/tor-entrypoint"]
