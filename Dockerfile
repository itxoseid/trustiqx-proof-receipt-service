FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev || npm install --omit=dev
COPY src ./src
ENV PORT=8787 RECEIPT_DB_PATH=/data/receipts.db
VOLUME /data
EXPOSE 8787
USER node
CMD ["node", "src/server.ts"]
