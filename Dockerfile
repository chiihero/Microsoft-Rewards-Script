###############################################################################
# Stage 1: Production dependencies
###############################################################################
# daocloud 镜像源（m.daocloud.io）2026-09 起匿名拉取返回 401，改回官方 Docker Hub 源
FROM node:24-slim AS prod-deps

WORKDIR /usr/src/microsoft-rewards-script

COPY package.json package-lock.json ./

RUN npm ci --omit=dev --omit=peer --ignore-scripts && rm -rf node_modules/impit-linux-*-musl

###############################################################################
# Stage 2: Builder
###############################################################################
FROM node:24-slim AS builder

WORKDIR /usr/src/microsoft-rewards-script

# Copy package files
COPY package.json package-lock.json tsconfig.json ./

# Install all dependencies required to build the script
RUN npm ci --ignore-scripts

# Copy source and build
COPY . .
RUN npm run build

###############################################################################
# Stage 3: Runtime
###############################################################################
FROM node:24-slim AS runtime

WORKDIR /usr/src/microsoft-rewards-script

# Optional Debian mirror for restricted networks; the default keeps the official
# sources. Mirrors must provide both /debian and /debian-security.
ARG DEBIAN_MIRROR=deb.debian.org

# Set production environment variables
ENV NODE_ENV=production \
    TZ=UTC \
    PLAYWRIGHT_BROWSERS_PATH=0 \
    FORCE_HEADLESS=1 \
    NODE_OPTIONS=--disable-warning=ExperimentalWarning

# Runtime tools and Chromium headless-shell system libraries.
# This follows Playwright's Debian 12 Chromium dependency list. xvfb/Mesa/LLVM
# and GTK from the full browser/GUI setup are omitted because this image is
# headless-only. Keep a minimal Latin/CJK/emoji font set for page rendering.
RUN set -eux; \
    if [ "${DEBIAN_MIRROR}" != "deb.debian.org" ]; then \
        for f in /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources; do \
            if [ -f "$f" ]; then \
                sed -i -e "s|deb.debian.org|${DEBIAN_MIRROR}|g" \
                       -e "s|security.debian.org|${DEBIAN_MIRROR}|g" "$f"; \
            fi; \
        done; \
    fi; \
    apt-get update && apt-get install -y --no-install-recommends \
    cron \
    procps \
    gettext-base \
    jq \
    tzdata \
    ca-certificates \
    libatomic1 \
    libasound2 \
    libatk-bridge2.0-0 \
    libatk1.0-0 \
    libatspi2.0-0 \
    libcairo2 \
    libcups2 \
    libdbus-1-3 \
    libdrm2 \
    libgbm1 \
    libglib2.0-0 \
    libnspr4 \
    libnss3 \
    libpango-1.0-0 \
    libx11-6 \
    libxcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxext6 \
    libxfixes3 \
    libxkbcommon0 \
    libxrandr2 \
    libexpat1 \
    libfontconfig1 \
    libx11-xcb1 \
    libxcursor1 \
    libxi6 \
    libxrender1 \
    libxss1 \
    libxtst6 \
    libflac12 \
    libdav1d6 \
    libdouble-conversion3 \
    fonts-liberation \
    fonts-noto-color-emoji \
    fonts-droid-fallback \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* \
       /usr/share/doc /usr/share/man /usr/share/info

# Copy package metadata and production dependencies before the browser layer,
# so changes to application source do not invalidate the Chromium download.
COPY --from=prod-deps /usr/src/microsoft-rewards-script/package*.json ./
COPY --from=prod-deps /usr/src/microsoft-rewards-script/node_modules ./node_modules

# Install patchright's stealth-patched Chromium headless shell.
# The container is headless-only so the full browser isn't needed.
# Keep Chromium's default en-US locale pack and drop the other locales and
# FFmpeg (not used because the project does not record video).
# Do not use --with-deps: it also installs xvfb and Mesa/LLVM, adding >200 MB
# of packages that the headless shell does not require.
# chromium 二进制走 npmmirror 国内镜像（cdn.playwright.dev 国内直连极慢，2026-11 实测 114MB 约 10 分钟）
ARG PLAYWRIGHT_DOWNLOAD_HOST=https://cdn.npmmirror.com/binaries/playwright
RUN set -eux; \
    PLAYWRIGHT_DOWNLOAD_HOST="${PLAYWRIGHT_DOWNLOAD_HOST}" \
        node node_modules/patchright/cli.js install --only-shell chromium; \
    find node_modules/patchright-core/.local-browsers -type f -path '*/locales/*.pak' \
        ! -name 'en-US.pak' -delete; \
    rm -rf node_modules/patchright-core/.local-browsers/ffmpeg-*; \
    rm -rf /root/.npm /tmp/*

# Copy compiled application from the builder stage
COPY --from=builder /usr/src/microsoft-rewards-script/dist ./dist

# Copy config example into the image so entrypoint can use it as a fallback
# when the user hasn't mounted their own config.json
COPY config.example.json ./config.example.json

# config.json is managed via the ./config bind mount (compose.yaml mounts
# ./config to /usr/src/microsoft-rewards-script/config). On first run the
# entrypoint generates config/config.json from this example if none exists,
# then symlinks it to the project root where the script expects it.
# Accounts come from ACCOUNT_N_* env vars, so no accounts.json is needed.

# Copy runtime scripts with proper permissions from the start
COPY --chmod=755 scripts/docker/run_daily.sh ./scripts/docker/run_daily.sh
COPY --chmod=755 scripts/docker/healthcheck.sh ./scripts/docker/healthcheck.sh
COPY --chmod=755 scripts/api/ ./scripts/api/
COPY --chmod=644 scripts/env.js ./scripts/env.js
COPY --chmod=644 scripts/package.json ./scripts/package.json
COPY --chmod=644 src/crontab.template /etc/cron.d/microsoft-rewards-cron.template
COPY --chmod=755 scripts/docker/entrypoint.sh /usr/local/bin/entrypoint.sh

# Entrypoint handles TZ, accounts/config generation, initial run toggle,
# cron templating & launch, or API server startup when API_MODE=true
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sh", "-c", "echo 'Container started; cron is running.'"]
