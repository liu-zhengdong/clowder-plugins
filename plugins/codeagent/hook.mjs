import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

function shortHash(text) {
  return crypto.createHash("sha256").update(String(text || "")).digest("hex").slice(0, 8);
}

function profilePathForConfigDir(cfgDir) {
  const home = os.homedir();
  const def = path.resolve(home, ".cac");
  if (cfgDir && path.resolve(cfgDir) !== def) {
    return path.join(cfgDir, ".cac.json");
  }
  return path.join(home, ".cac.json");
}

function readDefaultModel(cfgDir) {
  if (!cfgDir) return "";
  try {
    const cfg = JSON.parse(fs.readFileSync(path.join(cfgDir, "settings.json"), "utf8"));
    const model = String(cfg?.model || "").trim();
    const prov = String(cfg?.provider || "").trim();
    if (!model) return "";
    return prov && !model.includes("/") ? `${prov}/${model}` : model;
  } catch {
    return "";
  }
}

function decodeModelCache(encoded) {
  let s = String(encoded || "").trim();
  if (!s) return null;
  if (s.startsWith("Q2FjaGVWXzU=")) s = s.slice("Q2FjaGVWXzU=".length);
  if (s.endsWith("RW5k")) s = s.slice(0, -"RW5k".length);
  try {
    const decoded = Buffer.from(s, "base64").toString("utf8").trim();
    return decoded ? JSON.parse(decoded) : null;
  } catch {
    return null;
  }
}

function probeCachedModels(cfgDir) {
  const p = profilePathForConfigDir(cfgDir);
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    return null;
  }
  const defNorm = readDefaultModel(cfgDir);
  const defBare = defNorm.includes("/") ? defNorm.split("/").slice(1).join("/") : defNorm;
  const seen = new Set();
  const options = [];

  const entries = decodeModelCache(doc?.enterpriseModelOptionsCacheV3_5);
  if (Array.isArray(entries)) {
    for (const e of entries) {
      const val = String(e?.value || "").trim();
      if (!val) continue;
      const pk = String(e?.providerKey || "").trim();
      const id = pk && !val.includes("/") ? `${pk}/${val}` : val;
      if (seen.has(id)) continue;
      seen.add(id);
      const label = String(e?.label || "").trim() || val;
      const isDefault = Boolean(defNorm && (id === defNorm || val === defBare));
      options.push({
        id,
        label,
        group: pk || undefined,
        description: String(e?.description || "").trim() || undefined,
        isDefault: isDefault || undefined,
      });
    }
  }

  if (options.length === 0 && doc?.providerModelsCache && typeof doc.providerModelsCache === "object") {
    const names = [];
    for (const entry of Object.values(doc.providerModelsCache)) {
      for (const m of entry?.models || []) {
        const s = String(m || "").trim();
        if (s && !seen.has(s)) {
          seen.add(s);
          names.push(s);
        }
      }
    }
    names.sort();
    for (const m of names) {
      options.push({
        id: m,
        label: m,
        isDefault: Boolean(defNorm && (m === defNorm || m === defBare)) || undefined,
      });
    }
  }

  if (options.length === 0) return null;
  const defOpt = options.find((o) => o.isDefault);
  return {
    options,
    defaultModel: defOpt?.id || "",
    defaultModelLabel: defOpt?.label || "",
  };
}

function parseCredMeta(rawText) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) return null;
  let obj;
  let authObj;
  if (trimmed.startsWith("{")) {
    try {
      obj = JSON.parse(trimmed);
      authObj = obj;
    } catch {
      return null;
    }
  } else {
    obj = { xAuthToken: trimmed };
    authObj = obj;
  }
  const dev = obj?.devUCOAuth;
  if (dev && (String(dev.accessToken || "").trim() || String(dev.refreshToken || "").trim())) {
    const user = String(dev.accountId || "").trim() || `codeagent-${shortHash(JSON.stringify(authObj))}`;
    const env = String(dev.env || "").trim();
    const plan = env ? `DevUC · ${env}` : "DevUC";
    return { user, plan, authKind: "oauth", auth: authObj, expiresAt: dev.expiresAt };
  }
  if (
    String(obj?.xAuthToken || "").trim() ||
    String(obj?.accessToken || "").trim() ||
    String(obj?.refreshToken || "").trim()
  ) {
    const user = String(obj?.accountId || "").trim() || `codeagent-${shortHash(JSON.stringify(authObj))}`;
    return { user, plan: "Token", authKind: "api_key", auth: authObj };
  }
  return null;
}

function handle(req) {
  const cfgDir = req.configDir || "";
  switch (req.action) {
    case "check_auth": {
      for (const k of ["X_AUTH_TOKEN", "DEVUC_REFRESH_TOKEN", "ENTERPRISE_API_KEY"]) {
        if ((process.env[k] || "").trim()) {
          return { state: "logged_in", account: k };
        }
      }
      if (cfgDir) {
        try {
          const raw = fs.readFileSync(path.join(cfgDir, ".credentials.json"), "utf8");
          const meta = parseCredMeta(raw);
          if (meta) {
            if (typeof meta.expiresAt === "number" && meta.expiresAt > 0 && meta.expiresAt < Date.now()) {
              return { state: "logged_out", detail: "登录已过期" };
            }
            return { state: "logged_in", account: meta.user };
          }
        } catch {
          // ignore
        }
      }
      if (req.binPath) {
        try {
          const out = execFileSync(req.binPath, ["auth", "status"], {
            encoding: "utf8",
            timeout: 5000,
            stdio: ["ignore", "pipe", "ignore"],
          });
          const doc = JSON.parse(out.trim());
          if (doc?.loggedIn && !doc?.expired) {
            return { state: "logged_in", account: String(doc.accountId || "").trim() || "DevUC" };
          }
          if (doc?.expired) return { state: "logged_out", detail: "登录已过期" };
          return { state: "logged_out", detail: "未登录" };
        } catch {
          // ignore
        }
      }
      return { state: "logged_out", detail: "未登录" };
    }

    case "probe_models": {
      const cached = probeCachedModels(cfgDir);
      return cached || { options: [] };
    }

    case "parse_account": {
      const meta = parseCredMeta(req.payload?.raw);
      if (!meta) throw new Error("请粘贴有效的 CodeAgent .credentials.json 对象或 x-auth-token");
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
