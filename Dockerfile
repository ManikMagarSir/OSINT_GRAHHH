# syntax=docker/dockerfile:1.7
ARG NODE_IMAGE_DIGEST=PIN_REQUIRED_NODE_IMAGE_DIGEST

FROM node@${NODE_IMAGE_DIGEST} AS builder
WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci --ignore-scripts

COPY tsconfig.json vite.config.ts index.html ./
COPY src ./src
COPY scripts ./scripts
COPY db ./db

RUN npm run build

FROM node@${NODE_IMAGE_DIGEST} AS runtime
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000

COPY package.json package-lock.json* ./
RUN npm ci --omit=dev --ignore-scripts && npm install --no-save tsx

COPY --from=builder /app/dist ./dist
COPY --from=builder /app/src/gateway ./src/gateway
COPY --from=builder /app/scripts ./scripts
COPY --from=builder /app/db ./db
COPY --from=builder /app/tsconfig.json ./tsconfig.json

# Run strictly as the built-in non-root node user (uid 1000).
USER node

EXPOSE 3000

# Refuse to start if any PIN_REQUIRED placeholder remains.
CMD ["sh", "-c", "npx tsx scripts/check-pins.ts && exec npx tsx src/gateway/server.ts"]
