FROM node:22.23.5-bookworm-slim

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund --fetch-retries=2 --fetch-timeout=60000

COPY server.js ydb-store.js telegram-id.js room-store.js telegram-entitlement.js ./
COPY questions ./questions

ENV NODE_ENV=production
ENV PORT=8080
EXPOSE 8080

CMD ["npm", "start"]
