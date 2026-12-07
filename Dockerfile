FROM node:22-bookworm-slim

ENV NODE_ENV=production
WORKDIR /app

# Install from the lockfile before copying the remaining source for reproducible layers.
COPY package.json package-lock.json ./
COPY apps ./apps
COPY packages ./packages
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/* \
    && npm ci --omit=dev --ignore-scripts \
    && rm -rf /usr/local/lib/node_modules/npm /root/.npm

COPY . .

# Do not run MARK as root inside the container.
USER node
EXPOSE 4000

CMD ["node_modules/.bin/tsx", "apps/api/src/index.ts"]
