FROM node:22-bookworm-slim AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY shared/package.json ./shared/
COPY api/package.json ./api/
COPY node/package.json ./node/
COPY web/package.json ./web/

RUN npm ci --workspace=@vault/shared --workspace=@vault/node --include-workspace-root

COPY shared ./shared
COPY node ./node

RUN npm run build -w @vault/shared && npm run build -w @vault/node

FROM node:22-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production

COPY package.json package-lock.json ./
COPY shared/package.json ./shared/
COPY api/package.json ./api/
COPY node/package.json ./node/
COPY web/package.json ./web/

RUN npm ci --omit=dev --workspace=@vault/shared --workspace=@vault/node --include-workspace-root

COPY --from=build /app/shared/dist ./shared/dist
COPY --from=build /app/node/dist ./node/dist

RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 4001
CMD ["node", "node/dist/server.js"]
