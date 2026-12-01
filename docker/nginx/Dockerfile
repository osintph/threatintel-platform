# Base image pinned by digest; .github/dependabot.yml proposes updates monthly.
FROM nginx:1.31.10-alpine@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae

RUN apk add --no-cache openssl certbot certbot-nginx bash

# The stock default.conf would answer unknown host names on port 80.
RUN rm -f /etc/nginx/conf.d/default.conf

COPY nginx.conf /etc/nginx/nginx.conf
COPY cloudflare-realip.conf /etc/nginx/cloudflare-realip.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 443

ENTRYPOINT ["/entrypoint.sh"]
