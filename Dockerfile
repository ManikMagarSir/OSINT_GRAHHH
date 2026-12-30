# syntax=docker/dockerfile:1.7
FROM node:22-slim

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY tsconfig.json vite.config.ts index.html server.ts ./
COPY src ./src

RUN npm run build && \
    mkdir -p /app/.data && \
    chown -R node:node /app/.data

ENV NODE_ENV=production
ENV PORT=3000
ENV BIND_HOST=0.0.0.0
ENV SQLITE_PATH=/app/.data/exposure-audit.sqlite

USER node
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["npm", "start"]
