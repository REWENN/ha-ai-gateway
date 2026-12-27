FROM node:24-alpine
RUN apk add --no-cache openssh-client openssh-keygen openssl ca-certificates
WORKDIR /opt/ha-ai-gateway
COPY language.mjs en.json keenetic.mjs askpass.mjs gateway.mjs ssh.mjs changes.mjs server.mjs devices.mjs source-ddns.mjs ha-device.mjs session.mjs setup.mjs setup.html bridge.mjs index.html devices.html ./
RUN chmod 755 askpass.mjs
ENV NODE_ENV=production
CMD ["node", "server.mjs"]
