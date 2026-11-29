const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const envPath = path.join(__dirname, ".env");
if (fs.existsSync(envPath)) {
  for (const line of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const match = line.match(/^\s*([\w.-]+)\s*=\s*(.*)?\s*$/);
    if (match && !process.env[match[1]]) {
      process.env[match[1]] = (match[2] || "").replace(/^['"]|['"]$/g, "");
    }
  }
}

const PORT = process.env.PORT || 3000;
const CLIENT_ID = process.env.STRAVA_CLIENT_ID;
const CLIENT_SECRET = process.env.STRAVA_CLIENT_SECRET;
const TOKEN_FILE = path.join(__dirname, "tokens.json");
const INDEX_FILE = path.join(__dirname, "index.html");

const MIME_TYPES = {
  ".jpeg": "image/jpeg",
  ".jpg": "image/jpeg",
  ".png": "image/png",
  ".webp": "image/webp",
};

if (!CLIENT_ID || !CLIENT_SECRET) {
  console.error("[ERRO] Defina STRAVA_CLIENT_ID e STRAVA_CLIENT_SECRET nas variáveis de ambiente.");
  process.exit(1);
}

function getBaseUrl(req) {
  if (process.env.BASE_URL) return process.env.BASE_URL.replace(/\/$/, "");
  const proto = (req.headers["x-forwarded-proto"] || "http").split(",")[0].trim();
  const host = req.headers["x-forwarded-host"] || req.headers.host;
  if (host) return `${proto}://${host}`;
  return (process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
}

function loadTokens() {
  try {
    return JSON.parse(fs.readFileSync(TOKEN_FILE, "utf8"));
  } catch {
    return null;
  }
}

function saveTokens(t, existingAthlete = null) {
  const data = {
    access_token: t.access_token,
    refresh_token: t.refresh_token,
    expires_at: t.expires_at,
    athlete: t.athlete || existingAthlete || null,
  };
  fs.writeFileSync(TOKEN_FILE, JSON.stringify(data, null, 2), { mode: 0o600 });
  return data;
}

async function tokenRequest(params) {
  const res = await fetch("https://www.strava.com/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: CLIENT_ID, client_secret: CLIENT_SECRET, ...params }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Strava recusou o token (${res.status}): ${errText}`);
  }
  return res.json();
}

async function getAccessToken() {
  let t = loadTokens();
  if (!t) return null;
  if (t.expires_at - 60 < Date.now() / 1000) {
    const refreshed = await tokenRequest({
      grant_type: "refresh_token",
      refresh_token: t.refresh_token,
    });
    t = saveTokens(refreshed, t.athlete);
  }
  return t.access_token;
}

function json(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

function readCookie(req, name) {
  const part = (req.headers.cookie || "")
    .split(";")
    .map((s) => s.trim())
    .find((s) => s.startsWith(name + "="));
  return part ? part.slice(name.length + 1) : null;
}

const server = http.createServer(async (req, res) => {
  const baseUrl = getBaseUrl(req);
  const url = new URL(req.url, baseUrl);

  try {
    const ext = path.extname(url.pathname).toLowerCase();
    if (MIME_TYPES[ext]) {
      const safeFile = path.join(__dirname, path.basename(url.pathname));
      if (fs.existsSync(safeFile)) {
        res.writeHead(200, { "Content-Type": MIME_TYPES[ext], "Cache-Control": "public, max-age=86400" });
        return res.end(fs.readFileSync(safeFile));
      }
    }

    if (url.pathname === "/") {
      if (!fs.existsSync(INDEX_FILE)) {
        res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end("Arquivo index.html não encontrado.");
      }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(INDEX_FILE));
    }

    if (url.pathname === "/api/status") {
      const t = loadTokens();
      return json(res, 200, {
        connected: Boolean(t && t.access_token),
        callbackDomain: new URL(baseUrl).host,
        athlete: t?.athlete
          ? {
              name: `${t.athlete.firstname || ""} ${t.athlete.lastname || ""}`.trim(),
              avatar: t.athlete.profile_medium || null,
            }
          : null,
      });
    }

    if (url.pathname === "/strava/login") {
      const state = crypto.randomBytes(16).toString("hex");
      const q = new URLSearchParams({
        client_id: CLIENT_ID,
        response_type: "code",
        redirect_uri: `${baseUrl}/strava/callback`,
        approval_prompt: "auto",
        scope: "activity:read,activity:read_all",
        state,
      });
      res.writeHead(302, {
        Location: `https://www.strava.com/oauth/authorize?${q}`,
        "Set-Cookie": `strava_state=${state}; HttpOnly; SameSite=Lax; Path=/; Max-Age=600`,
      });
      return res.end();
    }

    if (url.pathname === "/strava/callback") {
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      if (url.searchParams.get("error")) {
        return json(res, 400, { error: "Autorização negada no Strava." });
      }
      if (!code || !state || state !== readCookie(req, "strava_state")) {
        return json(res, 400, { error: "Sessão de login expirada ou inválida. Tente novamente." });
      }
      const tokenData = await tokenRequest({ grant_type: "authorization_code", code });
      saveTokens(tokenData);
      res.writeHead(302, {
        Location: "/",
        "Set-Cookie": "strava_state=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
      });
      return res.end();
    }

    if (url.pathname === "/strava/logout") {
      if (fs.existsSync(TOKEN_FILE)) fs.unlinkSync(TOKEN_FILE);
      return json(res, 200, { ok: true });
    }

    if (url.pathname === "/api/runs") {
      const token = await getAccessToken();
      if (!token) return json(res, 401, { error: "not_connected" });

      const r = await fetch("https://www.strava.com/api/v3/athlete/activities?per_page=100", {
        headers: { Authorization: `Bearer ${token}` },
      });

      if (r.status === 401) return json(res, 401, { error: "not_connected" });
      if (!r.ok) return json(res, 502, { error: `Erro na API do Strava (${r.status}).` });

      const list = await r.json();
      const validTypes = new Set(["Run", "TrailRun", "VirtualRun"]);

      const runs = list
        .filter((a) => validTypes.has(a.sport_type || a.type))
        .map((a) => ({
          id: String(a.id),
          name: a.name,
          date: a.start_date_local.slice(0, 10),
          time: a.start_date_local.slice(11, 16),
          km: Math.round(a.distance / 10) / 100,
          secs: a.moving_time,
        }));

      return json(res, 200, { runs });
    }

    json(res, 404, { error: "Rota não encontrada." });
  } catch (e) {
    console.error(e);
    json(res, 500, { error: e.message || "Erro interno no servidor." });
  }
});

server.listen(PORT, () => {
  console.log(`Servidor rodando na porta ${PORT}`);
});
