FROM node:24-alpine
RUN apk add --no-cache openssh-client openssh-keygen ca-certificates
WORKDIR /opt/ha-ai-gateway
COPY gateway.mjs ssh.mjs changes.mjs server.mjs devices.mjs session.mjs bridge.mjs index.html devices.html ./
ENV NODE_ENV=production
CMD ["node", "server.mjs"]
