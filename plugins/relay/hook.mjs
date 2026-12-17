import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

function shortHash(text) {
  return crypto.createHash("sha256").update(String(text || "")).digest("hex").slice(0, 8);
}

function parseRelayConfig(rawText) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) return null;
  let doc;
  if (trimmed.startsWith("{")) {
    try {
      doc = JSON.parse(trimmed);
    } catch {
      return null;
    }
  } else {
    doc = { xAuthToken: trimmed };
  }
  let user = String(doc?.w3Username || "").trim();
  const w3 = doc?.w3_auth;
  if (w3) {
    if (!user) user = String(w3.username || "").trim();
    if (!user && w3.profile) user = String(w3.profile.username || "").trim();
    if (w3.oauth) {
      if (!user) user = String(w3.oauth.username || "").trim();
      if (String(w3.oauth.access_token || "").trim() || String(w3.oauth.refresh_token || "").trim()) {
        const finalUser = user || `relay-${shortHash(JSON.stringify(doc))}`;
        const env = String(w3.environment || "").trim();
        return {
          user: finalUser,
          plan: env ? `W3 · ${env}` : "W3 OAuth",
          authKind: "oauth",
          auth: doc,
        };
      }
    }
  }
  if (String(doc?.xAuthToken || "").trim()) {
    return {
      user: user || `relay-${shortHash(JSON.stringify(doc))}`,
      plan: "Token",
      authKind: "api_key",
      auth: doc,
    };
  }
  if (Array.isArray(doc?.llm_configs)) {
    for (const cfg of doc.llm_configs) {
      if (String(cfg?.apiKey || "").trim() || (cfg?.active && String(cfg?.name || "").trim())) {
        return {
          user: user || String(cfg?.name || "").trim() || String(cfg?.provider || "").trim() || `relay-${shortHash(JSON.stringify(doc))}`,
          plan: "Profile",
          authKind: "profile",
          auth: doc,
        };
      }
    }
  }
  return null;
}

function parseRelayModels(rawText) {
  let doc;
  try {
    doc = JSON.parse(String(rawText || "").trim());
  } catch {
    return null;
  }
  if (!Array.isArray(doc?.llm_configs) || doc.llm_configs.length === 0) return null;
  const seen = new Set();
  const options = [];
  let defaultModel = "";
  let defaultModelLabel = "";
  for (const cfg of doc.llm_configs) {
    if (cfg?.modelType && String(cfg.modelType).toLowerCase() !== "llm") continue;
    if (cfg?.metadata && cfg.metadata.codeagent_catalog_available === false && !cfg.active) continue;
    const id = String(cfg?.id || cfg?.name || "").trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const label = String(cfg?.name || "").trim() || id;
    const isDefault = Boolean(cfg?.active);
    options.push({
      id,
      label,
      group: String(cfg?.provider || "").trim() || undefined,
      description: String(cfg?.modelName || "").trim() || undefined,
      isDefault: isDefault || undefined,
    });
    if (isDefault && !defaultModel) {
      defaultModel = id;
      defaultModelLabel = label;
    }
  }
  if (options.length === 0) return null;
  return { options, defaultModel, defaultModelLabel };
}

function handle(req) {
  const cfgDir = req.configDir || "";
  switch (req.action) {
    case "check_auth": {
      if ((process.env.X_AUTH_TOKEN || "").trim()) {
        return { state: "logged_in", account: "X_AUTH_TOKEN" };
      }
      if (!cfgDir) return { state: "unknown" };
      try {
        const raw = fs.readFileSync(path.join(cfgDir, "config.json"), "utf8");
        const meta = parseRelayConfig(raw);
        if (meta) return { state: "logged_in", account: meta.user };
      } catch {
        // missing file
      }
      return { state: "logged_out", detail: "未登录" };
    }

    case "probe_models": {
      if (!cfgDir) return { options: [] };
      try {
        const raw = fs.readFileSync(path.join(cfgDir, "config.json"), "utf8");
        const parsed = parseRelayModels(raw);
        if (parsed) return parsed;
      } catch {
        // fallback to ACP session/new
      }
      return { options: [] };
    }

    case "parse_account": {
      const meta = parseRelayConfig(req.payload?.raw);
      if (!meta) throw new Error("请粘贴有效的 Relay Agent config.json 对象或 X_AUTH_TOKEN");
      return {
        user: meta.user,
        email: meta.user.includes("@") ? meta.user : "",
        alias: (req.payload?.alias || "").trim() || meta.user,
        plan: meta.plan,
        authKind: meta.authKind,
        source: meta.authKind === "oauth" ? "oauth" : "api-key",
        auth: meta.auth,
      };
    }

    default:
      throw new Error(`unsupported action: ${req.action}`);
  }
}

async function main() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const req = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  const result = handle(req);
  process.stdout.write(JSON.stringify({ ok: true, result }) + "\n");
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({ ok: false, error: err?.message || String(err) }) + "\n");
  process.exit(0);
});
