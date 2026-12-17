FROM node:24-alpine
RUN apk add --no-cache openssh-client openssh-keygen openssl ca-certificates
WORKDIR /opt/ha-ai-gateway
COPY gateway.mjs ssh.mjs changes.mjs server.mjs devices.mjs session.mjs setup.mjs setup.html bridge.mjs index.html devices.html ./
ENV NODE_ENV=production
CMD ["node", "server.mjs"]
