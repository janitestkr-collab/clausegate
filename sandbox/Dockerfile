# Pinned python:3.12-slim OCI index digest (live-verified 2026-12-19):
#   Index:       sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
#   linux/amd64: sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217 (3.12.16-slim-trixie)
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends \
        curl \
        ca-certificates \
        tar \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -g 1000 sandbox \
    && useradd -m -u 1000 -g 1000 -s /bin/sh sandbox \
    && mkdir -p /sandbox /agent /control \
    && chown sandbox:sandbox /sandbox /agent \
    && printf 'clausegate-landlock-control-fixture\n' > /control/locked.txt \
    && chmod 0755 /control \
    && chmod 0644 /control/locked.txt

COPY sandbox/cg-advisory /usr/local/bin/cg-advisory
RUN chown root:root /usr/local/bin/cg-advisory \
    && chmod 0555 /usr/local/bin/cg-advisory

WORKDIR /sandbox
USER sandbox
