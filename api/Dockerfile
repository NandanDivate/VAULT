FROM node:22-bookworm-slim AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY shared/package.json ./shared/
COPY api/package.json ./api/
COPY node/package.json ./node/
COPY web/package.json ./web/

RUN npm ci --workspace=@vault/shared --workspace=@vault/api --include-workspace-root

COPY shared ./shared
COPY api ./api

RUN npm run build -w @vault/shared && npm run build -w @vault/api

FROM node:22-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production

COPY package.json package-lock.json ./
COPY shared/package.json ./shared/
COPY api/package.json ./api/
COPY node/package.json ./node/
COPY web/package.json ./web/

RUN npm ci --omit=dev --workspace=@vault/shared --workspace=@vault/api --include-workspace-root

COPY --from=build /app/shared/dist ./shared/dist
COPY --from=build /app/api/dist ./api/dist
COPY api/migrations ./api/migrations

USER node
EXPOSE 3000
CMD ["node", "api/dist/server.js"]
