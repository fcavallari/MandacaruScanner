# JSDecoder (github.com/fcavallari/jsdecoder) reads the scripts a scan kept, in the
# analysis-worker only. It is pinned to a full commit: that commit, written to
# /opt/jsdecoder/BUILD, is the version the stored analyses are stamped with, so moving the
# pin makes opened scripts re-analyse. deploy.sh passes JSDECODER_REF when it is set.
FROM node:22-bookworm-slim AS jsdecoder
ARG JSDECODER_REF=08cd85fd3c086ce00af19f5a55a408c3cded3fae
ADD https://codeload.github.com/fcavallari/jsdecoder/tar.gz/${JSDECODER_REF} /tmp/jsdecoder.tar.gz
RUN set -eux; \
    mkdir -p /opt/jsdecoder; \
    tar -xzf /tmp/jsdecoder.tar.gz -C /opt/jsdecoder --strip-components=1; \
    cd /opt/jsdecoder; \
    npm ci --omit=dev --ignore-scripts --no-audit --no-fund; \
    rm -rf test web /root/.npm; \
    printf '%s\n' "$JSDECODER_REF" > BUILD; \
    chmod -R a+rX /opt/jsdecoder

FROM wpscanteam/wpscan@sha256:428abd3f648d7b1f19961fb6f9130fd0be2bc2afd0bc4cf9c57a53c990f8720d AS wpscan_metadata

FROM ruby:3.4-bookworm AS wpscan_build
RUN gem install wpscan -v 4.2.1 --no-document

FROM python:3.11-bookworm

# All Python deps ship wheels (psycopg2-binary bundles libpq), so no compiler
# or libpq-dev is needed in the image.
WORKDIR /app

COPY requirements.txt ./mandacaru/
RUN pip install --no-cache-dir -r mandacaru/requirements.txt

# WPScan is pinned separately from its non-vulnerability detection metadata.
COPY --from=wpscan_build /usr/local/bin/ruby /usr/local/bin/ruby
COPY --from=wpscan_build /usr/local/lib/libruby.so.3.4 /usr/local/lib/libruby.so.3.4
COPY --from=wpscan_build /usr/local/lib/ruby /usr/local/lib/ruby
COPY --from=wpscan_build /usr/local/bundle /usr/local/bundle
COPY --from=wpscan_metadata /wpscan/.cache/wpscan/db /opt/wpscan-db
ENV PATH="/usr/local/bundle/bin:${PATH}" GEM_HOME=/usr/local/bundle GEM_PATH=/usr/local/bundle:/usr/local/lib/ruby/gems/3.4.0 LD_LIBRARY_PATH=/usr/local/lib

# Which browser scans run in (see SECURITY_REVIEW.md, V9). "chrome" installs Google
# Chrome stable, which gets Chrome's security builds the day Google ships them, so this
# image should be rebuilt on Chrome's cadence (weekly). Google publishes no Linux arm64
# Chrome, so an arm64 build (Apple-silicon Docker) must use "chromium": Playwright's
# bundled build, which only moves with Playwright releases.
ARG BROWSER_CHANNEL=chrome
# Browsers go to a shared path so the non-root runtime user can launch them.
# Chromium's own sandbox is enabled (chromium_sandbox=True in the engine).
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN set -eux; \
    if [ "$BROWSER_CHANNEL" = "chrome" ]; then \
        if [ "$(dpkg --print-architecture)" != "amd64" ]; then \
            echo "Google Chrome has no Linux $(dpkg --print-architecture) build; build with --build-arg BROWSER_CHANNEL=chromium" >&2; exit 1; \
        fi; \
        playwright install chrome --with-deps; \
        google-chrome --version; \
    else \
        playwright install chromium --with-deps; \
        chmod -R a+rX /ms-playwright; \
    fi; \
    rm -rf /var/lib/apt/lists/*
# Empty means Playwright's bundled Chromium; the engine reads this at launch.
ENV BROWSER_CHANNEL=${BROWSER_CHANNEL}

# Node and the pinned JSDecoder build (stage above). Only the analysis-worker runs them,
# with no network of its own (src/analysis/jsdecoder.py); `unshare` comes with util-linux.
COPY --from=jsdecoder /usr/local/bin/node /usr/local/bin/node
COPY --from=jsdecoder /opt/jsdecoder /opt/jsdecoder
ENV JSDECODER_DIR=/opt/jsdecoder

# Run as an unprivileged user: the browser renders attacker-chosen pages.
RUN useradd --uid 1001 --user-group --create-home --shell /usr/sbin/nologin mandacaru

# Copy the repo AS a package so `mandacaru.src...` imports resolve
# (compose, tests and alembic all use that module path).
COPY . ./mandacaru/
# Named volumes mounted at /app/artifacts inherit this ownership on first creation.
RUN mkdir -p /app/artifacts \
    && chown -R mandacaru:mandacaru /app

ENV ARTIFACTS_DIR=/app/artifacts

USER mandacaru
