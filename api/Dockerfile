FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY src ./src
RUN mkdir -p /srv/keys && chown node:node /srv/keys
USER node
EXPOSE 3000
CMD ["node", "src/server.js"]
