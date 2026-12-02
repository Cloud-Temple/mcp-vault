# WAF — Caddy + Coraza OWASP CRS
#
# Build multi-stage :
#   1. Compiler Caddy avec le plugin coraza-caddy v2 via xcaddy
#   2. Télécharger les règles OWASP CoreRuleSet v4
#   3. Image finale minimale Alpine
#
# Sécurité : le WAF protège l'API MCP contre les attaques L7
# (injections SQL, XSS, SSRF, path traversal, etc.)

# ── Stage 1 : Build Caddy avec Coraza ─────────────────────────────
# SÉCURITÉ V2-12 : image pinnée par digest
FROM caddy:2.11.9-builder-alpine@sha256:86e132d1d6db8850352b2dbc15f82a4cb25363ac305ee41e11405873e5931f37 AS builder

# Ce builder fournit Go 1.27.4. Les deux remplacements corrigent GO-2026-6860 et GO-2026-6865.
# coraza-caddy 2.6.2 embarque Coraza 3.8.1.
RUN xcaddy build v2.11.9 \
    --with github.com/corazawaf/coraza-caddy/v2@v2.6.2 \
    --with github.com/mholt/caddy-ratelimit@v0.1.0 \
    --replace golang.org/x/net=golang.org/x/net@v0.62.0 \
    --replace github.com/klauspost/compress=github.com/klauspost/compress@v1.20.2

# --- Stage 2 : règles OWASP CRS LTS ---
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS crs-downloader

RUN set -eu; \
    apk add --no-cache wget tar; \
    wget -q https://github.com/coreruleset/coreruleset/releases/download/v4.25.2/coreruleset-4.25.2-minimal.tar.gz -O /tmp/crs.tar.gz; \
    echo "a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e  /tmp/crs.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/crs; \
    tar -xzf /tmp/crs.tar.gz -C /opt/crs --strip-components=1; \
    cp /opt/crs/crs-setup.conf.example /opt/crs/crs-setup.conf

# --- Stage 3 : image finale ---
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

RUN apk upgrade --no-cache

# Copier le binaire Caddy compilé avec Coraza
COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# Copier les règles OWASP CRS
COPY --from=crs-downloader /opt/crs /opt/crs

# Créer les répertoires nécessaires
RUN mkdir -p /var/log/coraza /etc/coraza

# Copier la configuration
COPY Caddyfile /etc/caddy/Caddyfile
COPY coraza.conf /etc/coraza/coraza.conf

EXPOSE 8085
