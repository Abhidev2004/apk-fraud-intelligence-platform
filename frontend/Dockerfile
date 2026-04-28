# ---------------------------------------------------------------------------
# Frontend Dockerfile — placeholder until Stage 12 (React dashboard)
# ---------------------------------------------------------------------------
# Serves a simple static "coming soon" page so the container starts
# without errors. Replace this with the full Vite/React build at Stage 12.
FROM node:20-alpine
WORKDIR /app
RUN echo '{"name":"frontend","version":"0.0.1","scripts":{"start":"node server.js"}}' > package.json
RUN printf 'const http=require("http"),fs=require("fs");\nhttp.createServer((_,r)=>{r.writeHead(200,{"Content-Type":"text/html"});r.end(fs.readFileSync("/app/index.html"));}).listen(3000);\nconsole.log("Frontend placeholder on :3000");\n' > server.js
RUN printf '<!DOCTYPE html><html><head><meta charset="utf-8"><title>APK Fraud Intelligence Platform</title><style>body{font-family:sans-serif;background:#0d1117;color:#c9d1d9;display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;margin:0}.badge{background:#238636;color:#fff;padding:4px 12px;border-radius:12px;font-size:13px;margin-bottom:16px}h1{font-size:2rem;margin:0 0 8px}p{color:#8b949e}</style></head><body><div class="badge">Backend Ready</div><h1>APK Fraud Intelligence Platform</h1><p>React dashboard coming in Stage 12 — API available at <a href="http://localhost:8001/api/docs" style="color:#58a6ff">localhost:8001/api/docs</a></p></body></html>\n' > index.html
EXPOSE 3000
CMD ["node", "server.js"]
