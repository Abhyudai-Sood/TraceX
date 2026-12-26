FROM node:22-alpine

WORKDIR /app

COPY package.json server.js index.html tracex_index.html tracex_style.css logo.png ./
COPY src ./src

ENV HOST=0.0.0.0
ENV PORT=3000

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/api/telemetry').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
