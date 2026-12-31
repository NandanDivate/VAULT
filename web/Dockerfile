FROM node:22-bookworm-slim AS build
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY shared/package.json ./shared/
COPY api/package.json ./api/
COPY node/package.json ./node/
COPY web/package.json ./web/

RUN npm ci --workspace=@vault/shared --workspace=@vault/web --include-workspace-root

COPY shared ./shared
COPY web ./web

RUN npm run build -w @vault/shared && npm run build -w @vault/web

FROM caddy:2.9-alpine
COPY --from=build /app/web/dist /srv/web
EXPOSE 80 443
