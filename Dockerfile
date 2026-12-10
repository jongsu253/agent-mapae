FROM node:24-alpine AS builder
WORKDIR /app

RUN corepack enable

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/core/package.json packages/core/
COPY packages/providers-mock/package.json packages/providers-mock/
COPY packages/provider-email/package.json packages/provider-email/
COPY packages/provider-verification/package.json packages/provider-verification/
COPY packages/provider-phone/package.json packages/provider-phone/
COPY packages/provider-wallet/package.json packages/provider-wallet/
COPY packages/provider-auth/package.json packages/provider-auth/
COPY packages/agent-socket/package.json packages/agent-socket/
COPY packages/mcp/package.json packages/mcp/
COPY packages/cli/package.json packages/cli/

RUN pnpm install --frozen-lockfile

COPY packages ./packages
RUN pnpm build

FROM node:24-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    PORT=3700 \
    HOST=0.0.0.0 \
    MAPAE_ISSUER=https://mapae.example.org \
    MAPAE_SIGNING_ALGORITHM=EdDSA

COPY --from=builder /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages ./packages

USER node
EXPOSE 3700

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3700) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "packages/cli/dist/bin.js", "serve"]
