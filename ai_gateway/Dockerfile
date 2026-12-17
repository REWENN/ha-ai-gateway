FROM node:24-alpine
RUN apk add --no-cache openssh-client ca-certificates
WORKDIR /opt/ha-ai-gateway
COPY gateway.mjs ssh.mjs changes.mjs server.mjs index.html ./
ENV NODE_ENV=production
CMD ["node", "server.mjs"]
