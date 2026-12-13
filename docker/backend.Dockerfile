FROM node:22-bookworm-slim AS runtime

ENV NODE_ENV=production

WORKDIR /app
COPY backend/package.json backend/package-lock.json ./
RUN npm ci --omit=dev

COPY backend/server.js ./server.js

USER node
EXPOSE 3000

STOPSIGNAL SIGTERM

CMD ["node", "server.js"]
