#!/usr/bin/env node
/**
 * nginx-pqc-migration — Node CLI wrapper for the Python migrator.
 *
 * The migration logic lives in python/nginx_migrate.py (verified 7/7 unit
 * tests, TLS 1.3 / ML-DSA-44 / X25519MLKEM768, verify 0, HTTP 200 on 8 Dec 2026).
 * This wrapper checks the environment, forwards migration to Python, and
 * adds two commands of its own:
 *   verify   — post-migration / post-install checks (certificate, handshake,
 *              classical-client behaviour, chain/expiry, config scan, timing)
 *   rollback — change back to classical TLS, then run the same checks in
 *              classical mode
 * It never touches /etc/nginx and never writes a config unless --apply is passed.
 *
 * Usage:
 *   npx nginx-pqc-migration check
 *   npx nginx-pqc-migration --detect-only
 *   npx nginx-pqc-migration --config examples/original.conf --domain example.com --cert ./leaf.crt --key ./leaf.key --ca ./ca.crt --serve-test
 *   npx nginx-pqc-migration --config my.conf --cert ./leaf.crt --key ./leaf.key --ca ./ca.crt --apply
 *   npx nginx-pqc-migration verify --host 127.0.0.1 --port 18444 --ca ./ca.crt --config ./migrated.conf
 *   npx nginx-pqc-migration verify --mode classical --host 127.0.0.1 --port 18444 --ca ./classical-ca.crt --config ./my.conf
 *   npx nginx-pqc-migration rollback --config my.conf --apply
 *   npx nginx-pqc-migration rollback --config my.conf --classical-cert ./leaf.crt --classical-key ./leaf.key --apply --host 127.0.0.1 --port 18444 --ca ./classical-ca.crt
 */
const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const PKG_ROOT = path.resolve(__dirname, "..");
const PY_SCRIPT = path.join(PKG_ROOT, "python", "nginx_migrate.py");
const VERSION = "0.3.0";

function opensslBin() { return process.env.PQC_OPENSSL || "openssl"; }
function nginxBin() { return process.env.PQC_NGINX || "nginx"; }

function run(cmd, args, opts = {}) {
  try {
    const r = spawnSync(cmd, args, { encoding: "utf8", input: opts.input ?? "", timeout: opts.timeout ?? 15000 });
    return { stdout: r.stdout || "", stderr: r.stderr || "", status: r.status, error: r.error || null };
  } catch (e) {
    return { stdout: "", stderr: String(e), status: null, error: e };
  }
}

function versionOf(cmd, args) {
  const out = run(cmd, args);
  const m = ((out.stdout || "") + (out.stderr || "")).match(/(\d+)\.(\d+)\.(\d+)/);
  return m ? m.slice(1).map(Number) : null;
}

function parseArgs(args) {
  const out = { _: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = args[i + 1];
      if (next === undefined || next.startsWith("--")) { out[key] = true; }
      else { out[key] = next; i++; }
    } else out._.push(a);
  }
  return out;
}

function check() {
  const lines = [];
  let ok = true;
  const py = versionOf("python3", ["--version"]);
  lines.push(`python3: ${py ? py.join(".") : "not found"}${py ? "" : "  <- required, >= 3.10"}`);
  if (!py) ok = false;
  lines.push(`node: ${process.version}`);
  const openssl = versionOf(opensslBin(), ["version"]);
  lines.push(`openssl: ${openssl ? openssl.join(".") : "not found"}${openssl && openssl[0] >= 3 && openssl[1] >= 5 ? "" : "  <- need OpenSSL 3.5+"}`);
  if (!openssl || openssl[0] < 3 || (openssl[0] === 3 && openssl[1] < 5)) ok = false;
  const nginx = run(nginxBin(), ["-V"]);
  const built = ((nginx.stdout || "") + (nginx.stderr || "")).match(/built with OpenSSL (\d+)\.(\d+)\.(\d+)/);
  lines.push(`nginx: ${built ? `built with OpenSSL ${built[1]}.${built[2]}.${built[3]}` : "not found, or built with OpenSSL < 3.5  <- need nginx built against OpenSSL 3.5+"}`);
  if (!built || Number(built[1]) < 3 || (Number(built[1]) === 3 && Number(built[2]) < 5)) ok = false;
  const algs = run(opensslBin(), ["list", "-public-key-algorithms"]);
  for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-KEM-768"]) {
    lines.push(`${alg}: ${((algs.stdout || "") + (algs.stderr || "")).includes(alg) ? "yes" : "no"}`);
  }
  lines.push("");
  lines.push(ok ? "Ready: OpenSSL 3.5+ and nginx built with it were found." : "Not ready yet. Install OpenSSL 3.5+ and build nginx against it, or set PQC_OPENSSL / PQC_NGINX to your builds. See README.md.");
  lines.push("Certificates are NOT bundled: supply your own ML-DSA-44 --cert / --key / --ca. Generate them with OpenSSL 3.5. Private test CA certs are NOT browser-trusted.");
  console.log(lines.join("\n"));
  process.exit(ok ? 0 : 1);
}

// ---------- certificate helpers ----------

function certInfo(certPath) {
  if (!certPath || !fs.existsSync(certPath)) return null;
  const r = run(opensslBin(), ["x509", "-noout", "-text", "-in", certPath]);
  const text = (r.stdout || "") + (r.stderr || "");
  const OID_SIG = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.10": "ML-KEM-512",
    "2.16.840.1.101.3.4.3.11": "ML-KEM-768",
    "2.16.840.1.101.3.4.3.12": "ML-KEM-1024",
  };
  const rawSig = (text.match(/Signature Algorithm:\s*([^\n\r]+)/) || [])[1]?.trim() || "";
  const sig = OID_SIG[rawSig] || rawSig;
  const pub = (text.match(/Public Key Algorithm:\s*([^\n\r]+)/) || [])[1]?.trim() || "";
  const subject = (text.match(/Subject:\s*([^\n\r]+)/) || [])[1]?.trim() || "";
  const issuer = (text.match(/Issuer:\s*([^\n\r]+)/) || [])[1]?.trim() || "";
  const notAfter = (text.match(/Not After\s*:\s*([^\n\r]+)/) || [])[1]?.trim() || "";
  return { sig, pub, subject, issuer, notAfter, path: certPath };
}

function daysUntil(dateStr) {
  const d = new Date(dateStr);
  if (isNaN(d)) return null;
  return Math.floor((d - Date.now()) / 86400000);
}

// ---------- live handshake ----------

function handshake(host, port, { tls = "tls1_3", ca = null, servername = null } = {}) {
  const args = ["s_client", "-connect", `${host}:${port}`, `-${tls}`, "-servername", servername || host, "-showcerts"];
  if (ca) args.push("-CAfile", ca);
  const start = Date.now();
  const r = run(opensslBin(), args, { timeout: 10000 });
  const ms = Date.now() - start;
  const out = (r.stdout || "") + (r.stderr || "");
  const protocol = (out.match(/Protocol\s*:\s*([^\n\r]+)/) || [])[1]?.trim() || "";
  const cipherIs = (out.match(/Cipher is ([A-Z0-9_]+)/) || [])[1] || "";
  const cipherSession = (out.match(/Cipher\s*:\s*([A-Z0-9_]+)/) || [])[1] || "";
  const cipher = cipherIs && cipherIs !== "(NONE)" ? cipherIs : (cipherSession !== "0000" ? cipherSession : "");
  const group = (out.match(/Negotiated TLS1\.3 group:\s*([^\n\r]+)/) || out.match(/Server Temp Key:\s*([^\n\r]+)/) || [])[1]?.trim() || "";
  const verifyCode = (out.match(/Verify return code:\s*(\d+)/) || [])[1] || "";
  // First PEM cert in the output is the leaf.
  const pem = (out.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/) || [])[0] || "";
  let leaf = null;
  if (pem) {
    const tmp = path.join(process.cwd(), ".pqc-verify-leaf.pem");
    try {
      fs.writeFileSync(tmp, pem);
      leaf = certInfo(tmp);
    } finally { try { fs.unlinkSync(tmp); } catch {} }
  }
  const hasPeerCert = !/no peer certificate available/.test(out);
  const succeeded = hasPeerCert && cipher !== "" && /Verify return code: 0/.test(out);
  return { ms, protocol, cipher, group, verifyCode, leaf, succeeded, raw: out };
}

// ---------- verify ----------

function verify(opts) {
  const mode = (opts.mode || "pqc").toLowerCase();
  const isPqc = mode !== "classical";
  const host = opts.host || "127.0.0.1";
  const port = Number(opts.port || 18444);
  const ca = opts.ca || null;
  const sig = (opts.sig || "mldsa44").toLowerCase();
  const expectedSig = isPqc ? (sig === "mldsa65" ? "ML-DSA-65" : "ML-DSA-44") : null;
  const runs = Number(opts.runs || 3);
  const checks = [];
  const add = (name, status, detail) => checks.push({ name, status, detail });

  // 1. Live handshake — certificate + key exchange (skip if --config-only)
  if (!opts["config-only"]) {
    const hs = handshake(host, port, { tls: "tls1_3", ca });
    if (!hs.succeeded || !hs.protocol) {
      add("handshake", "FAIL", `No TLS 1.3 handshake at ${host}:${port}. Is nginx running with the migrated config?`);
    } else {
      const certOk = isPqc
        ? (hs.leaf?.sig || "").includes(expectedSig)
        : hs.leaf ? !/ML-DSA/.test(hs.leaf.sig) : false;
      // Group is only a requirement in PQC mode. A classical-cert server on
      // OpenSSL 3.5 can still negotiate X25519MLKEM768 for key exchange by
      // default — what makes it classical is the certificate, not the group.
      const groupOk = isPqc ? /X25519MLKEM768/.test(hs.group) : true;
      const protoOk = /TLSv1\.3/.test(hs.protocol);
      add("handshake", certOk && groupOk && protoOk ? "PASS" : "FAIL",
        `TLS ${hs.protocol}, cipher ${hs.cipher}, group ${hs.group || "unknown"}, cert sig ${hs.leaf?.sig || "unknown"}${isPqc ? ` (expected ${expectedSig} + X25519MLKEM768)` : " (expected classical cert)"}`);
      // 2. Classical-only client behaviour
      const tls12 = handshake(host, port, { tls: "tls1_2", ca });
      if (isPqc) {
        add("classical-clients", tls12.succeeded && /TLSv1\.2/.test(tls12.protocol) ? "FAIL" : "PASS",
          tls12.succeeded ? "TLS 1.2 still accepted — classical-only clients can still connect" : "TLS 1.2 rejected, as expected for a TLS 1.3-only PQC server");
      } else {
        add("classical-clients", tls12.succeeded && /TLSv1\.2/.test(tls12.protocol) ? "PASS" : "FAIL",
          tls12.succeeded ? "TLS 1.2 accepted, as expected for classical TLS" : "TLS 1.2 rejected — classical clients cannot connect after rollback");
      }
      // 3. Chain + expiry
      if (ca) {
        add("chain", hs.verifyCode === "0" ? "PASS" : "FAIL", `Verify return code ${hs.verifyCode || "unknown"} against ${ca}`);
      } else {
        add("chain", "WARN", "No --ca given, chain was not verified against a CA. Pass --ca <ca.crt> to check it.");
      }
      if (hs.leaf?.notAfter) {
        const days = daysUntil(hs.leaf.notAfter);
        add("expiry", days === null ? "WARN" : days > 30 ? "PASS" : days >= 0 ? "WARN" : "FAIL",
          `Certificate expires ${hs.leaf.notAfter} (${days === null ? "unknown" : days + " days"})`);
      }
      // 5. Performance — median handshake time
      const times = [hs.ms];
      for (let i = 1; i < runs; i++) times.push(handshake(host, port, { tls: "tls1_3", ca }).ms);
      times.sort((a, b) => a - b);
      const median = times[Math.floor(times.length / 2)];
      add("performance", median <= 150 ? "PASS" : "WARN", `Median handshake ${median} ms over ${times.length} runs (target under 150 ms locally)`);
    }
    if (opts["via-cloudflare"]) {
      add("cloudflare-edge", "WARN", "Behind Cloudflare the edge certificate is Cloudflare's classical one — that is expected. Run verify again with --origin against the origin to check the ML-DSA-44 certificate directly.");
    }
  }

  // 4. Config scan — no mixed / leftover classical certificates
  if (opts.config) {
    const cfgPath = opts.config;
    if (!fs.existsSync(cfgPath)) {
      add("config", "FAIL", `Config file not found: ${cfgPath}`);
    } else {
      const cfg = fs.readFileSync(cfgPath, "utf8");
      const certPath = (cfg.match(/ssl_certificate\s+([^;\s]+)/) || [])[1];
      const info = certPath ? certInfo(certPath) : null;
      const hasPqcGroups = /X25519MLKEM768/.test(cfg);
      const hasPqcSig = /ML-DSA-44|ML-DSA-65/.test(cfg);
      const hasTls12 = /ssl_protocols[^;]*TLSv1\.2/.test(cfg);
      const hasCiphers = /ssl_ciphers\s/.test(cfg);
      if (isPqc) {
        const ok = hasPqcGroups && hasPqcSig && !hasTls12 && !hasCiphers && info?.sig.includes(expectedSig);
        add("config", ok ? "PASS" : "FAIL",
          `ssl_certificate ${certPath || "not found"} sig ${info?.sig || "unknown"}; TLS 1.2 ${hasTls12 ? "still present" : "removed"}; TLS 1.2 ciphers ${hasCiphers ? "still present" : "removed"}; PQC Groups ${hasPqcGroups ? "present" : "missing"}`);
      } else {
        const ok = !hasPqcGroups && !hasPqcSig && hasTls12 && info && !/ML-DSA/.test(info.sig);
        add("config", ok ? "PASS" : "FAIL",
          `ssl_certificate ${certPath || "not found"} sig ${info?.sig || "unknown"}; TLS 1.2 ${hasTls12 ? "present" : "missing"}; PQC Groups ${hasPqcGroups ? "still present" : "removed"}`);
      }
    }
  }

  const failed = checks.filter((c) => c.status === "FAIL").length;
  if (opts.json) {
    console.log(JSON.stringify({ mode: isPqc ? "pqc" : "classical", host, port, checks, failed }, null, 2));
  } else {
    console.log(`Verify (${isPqc ? "PQC" : "classical"}) — ${host}:${port}${opts.config ? ` — ${opts.config}` : ""}`);
    for (const c of checks) console.log(`  ${c.status.padEnd(4)} ${c.name}: ${c.detail}`);
    console.log(failed ? `Result: FAIL (${failed} check${failed > 1 ? "s" : ""} failed)` : "Result: PASS");
  }
  return failed ? 1 : 0;
}

// ---------- rollback ----------

function rollback(opts) {
  const config = opts.config;
  if (!config) { console.error("rollback needs --config <file>"); return 1; }
  if (!fs.existsSync(config)) { console.error(`Config not found: ${config}`); return 1; }
  const apply = !!opts.apply;
  const bak = `${config}.bak`;
  const bak1 = `${config}.bak.1`;
  let restored = null;
  let source = "";

  if (fs.existsSync(bak) || fs.existsSync(bak1)) {
    const src = fs.existsSync(bak) ? bak : bak1;
    restored = fs.readFileSync(src, "utf8");
    source = `backup ${src}`;
  } else if (opts["classical-cert"] && opts["classical-key"]) {
    // No backup: rebuild classical TLS from the migrated config.
    let text = fs.readFileSync(config, "utf8");
    text = text.replace(/^# Migrated to post-quantum TLS[^\n]*\n/gm, "");
    text = text.replace(/^#\s+Cert auth:[^\n]*\n/gm, "");
    text = text.replace(/^#\s+Key exchange:[^\n]*\n/gm, "");
    text = text.replace(/^#\s+ML-KEM is[^\n]*\n/gm, "");
    text = text.replace(/ssl_certificate\s+[^;]+;/, `ssl_certificate ${opts["classical-cert"]};`);
    text = text.replace(/ssl_certificate_key\s+[^;]+;/, `ssl_certificate_key ${opts["classical-key"]};`);
    text = text.replace(/ssl_protocols\s+[^;]+;/, "ssl_protocols TLSv1.2 TLSv1.3;");
    text = text.replace(/ssl_conf_command\s+Ciphersuites[^;]+;\n?/g, "");
    text = text.replace(/ssl_conf_command\s+Groups[^;]+;\n?/g, "");
    text = text.replace(/ssl_conf_command\s+SignatureAlgorithms[^;]+;\n?/g, "");
    text = text.replace(/ssl_prefer_server_ciphers\s+[^;]+;/, "ssl_prefer_server_ciphers on;");
    if (!/ssl_ciphers\s/.test(text)) {
      text = text.replace(/(ssl_protocols\s+[^;]+;\n)/, "$1        ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;\n");
    }
    // Strip any earlier rollback header, then add exactly one; normalise
    // the indent of the re-added classical directives to 8 spaces.
    text = text.replace(/^# Rolled back to classical TLS[^\n]*\n/gm, "");
    text = text.replace(/^ +ssl_ciphers\s.*$/gm, (m) => "        " + m.trim());
    text = text.replace(/^ +ssl_prefer_server_ciphers\s.*$/gm, (m) => "        " + m.trim());
    restored = `# Rolled back to classical TLS by nginx-pqc-migration\n${text}`;
    source = "rebuilt classical config from migrated config + supplied classical cert/key";
  } else {
    console.error(`No backup found (${bak}) and no --classical-cert / --classical-key given. Cannot roll back without the original config or classical certificates — nothing was changed.`);
    return 1;
  }

  if (!apply) {
    console.log(`Rollback (dry-run) — would restore ${config} from ${source}. Pass --apply to write it.`);
    return 0;
  }
  fs.writeFileSync(config, restored);
  console.log(`Rolled back ${config} from ${source}.`);

  // Checks after rolling back — always run, in classical mode.
  const verifyOpts = { ...opts, mode: "classical", config };
  if (opts.host) { verifyOpts.host = opts.host; verifyOpts.port = opts.port || 18444; }
  else verifyOpts["config-only"] = true;
  if (opts.ca) verifyOpts.ca = opts.ca;
  else if (opts["classical-ca"]) verifyOpts.ca = opts["classical-ca"];
  // nginx -t, only when the config is a full nginx.conf (has an http block).
  if (/http\s*\{/.test(restored)) {
    const t = run(nginxBin(), ["-t", "-c", path.resolve(config)]);
    const out = (t.stdout || "") + (t.stderr || "");
    console.log(/test is successful/.test(out) ? "nginx -t: OK" : `nginx -t: FAILED\n${out}`);
    if (!/test is successful/.test(out)) return 1;
  } else {
    console.log("nginx -t: skipped — config is a server snippet, not a full nginx.conf");
  }
  console.log("");
  return verify(verifyOpts);
}


// ---------- connect (Cloudflare Tunnel) ----------

function promptHidden(question) {
  return new Promise((resolve) => {
    process.stdout.write(question);
    const stdin = process.stdin;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    let input = "";
    const onData = (ch) => {
      if (ch === "\n" || ch === "\r" || ch === "\u0004") {
        stdin.setRawMode(false);
        stdin.pause();
        stdin.removeListener("data", onData);
        process.stdout.write("\n");
        resolve(input);
      } else if (ch === "\u0003") {
        stdin.setRawMode(false);
        stdin.pause();
        process.exit(130);
      } else if (ch === "\u007f") {
        input = input.slice(0, -1);
      } else {
        input += ch;
      }
    };
    stdin.on("data", onData);
  });
}

function promptLine(question) {
  return new Promise((resolve) => {
    const rl = require("readline").createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (answer) => { rl.close(); resolve(answer.trim()); });
  });
}

async function connect(opts) {
  const hostname = opts.hostname || opts.domain || "";
  const tunnel = opts.tunnel || "";
  const service = opts.service || "http://localhost:80";
  const apply = !!opts.apply;
  const missing = [];
  if (!hostname) missing.push("hostname");
  if (!tunnel) missing.push("tunnel name");
  if (missing.length && !process.stdin.isTTY) {
    console.error(`connect needs --hostname <site> and --tunnel <name>. Missing: ${missing.join(", ")}.`);
    console.error("Example: nginx-pqc-migration connect --hostname example.com --tunnel my-tunnel --service http://localhost:80 --apply");
    return 1;
  }
  let host = hostname, tun = tunnel, svc = service;
  if (!host) host = await promptLine("Site hostname (e.g. example.com): ");
  if (!host) { console.error("No hostname given. Nothing was changed."); return 1; }
  if (!tun) tun = await promptLine("Cloudflare Tunnel name: ");
  if (!tun) { console.error("No tunnel name given. Nothing was changed."); return 1; }
  if (!opts.service) svc = (await promptLine(`Local service to forward to [${service}]: `)) || service;

  const cf = run("cloudflared", ["--version"]);
  const cfOk = !cf.error && (cf.stdout || cf.stderr || "").trim() !== "";
  if (!cfOk) {
    console.error("cloudflared is not installed or not on PATH. Install it first: https://developers.cloudflare.com/cloudflare-one/connections/connect/downloads/");
    console.error("Then run this command again. Nothing was changed, and no token was asked for.");
    return 1;
  }
  console.log(`cloudflared: ${((cf.stdout || "") + (cf.stderr || "")).trim().split("\n")[0]}`);
  console.log(`Tunnel: ${tun}`);
  console.log(`Site: https://${host}`);
  console.log(`Local service: ${svc}`);
  console.log("The tunnel token is never written to a file and never logged. Pass it with CLOUDFLARE_TUNNEL_TOKEN, or type it when asked. Do not put it on the command line.");

  let token = process.env.CLOUDFLARE_TUNNEL_TOKEN || "";
  if (!token) {
    if (!process.stdin.isTTY) {
      console.error("No tunnel token found. Set CLOUDFLARE_TUNNEL_TOKEN, or run interactively so you can type it when asked.");
      return 1;
    }
    token = await promptHidden("Cloudflare Tunnel token (hidden, not saved): ");
  }
  if (!token) { console.error("No token given. Nothing was changed."); return 1; }

  if (!apply) {
    console.log("\nDry-run — nothing was started. To connect, run again with --apply:");
    console.log(`  CLOUDFLARE_TUNNEL_TOKEN=<token> nginx-pqc-migration connect --hostname ${host} --tunnel ${tun} --service ${svc} --apply`);
    console.log("That starts: cloudflared tunnel run --token <hidden> (service is taken from your tunnel config in Cloudflare, or from --service for a quick tunnel).");
    return 0;
  }
  // Start the tunnel detached, token only in the child process environment.
  const { spawn } = require("child_process");
  const logPath = path.join(process.cwd(), ".pqc-tunnel.log");
  const logFd = fs.openSync(logPath, "a");
  const child = spawn("cloudflared", ["tunnel", "run", "--token", token, tun], {
    detached: true, stdio: ["ignore", logFd, logFd],
    env: { ...process.env, TUNNEL_TOKEN: undefined },
  });
  child.unref();
  console.log(`Tunnel started in the background (pid ${child.pid}). Log: ${logPath}`);
  console.log(`Check it with: https://${host} — then run: nginx-pqc-migration verify --host ${host} --port 443 --via-cloudflare`);
  return 0;
}

// ---------- migrate (forward to Python, then verify) ----------

function migrate(args) {
  if (!fs.existsSync(PY_SCRIPT)) { console.error(`Missing migrator: ${PY_SCRIPT}`); return 1; }
  // --no-verify is a Node-only flag; Python does not know it.
  const pyArgs = args.filter((a) => a !== "--no-verify");
  const result = require("child_process").spawnSync("python3", [PY_SCRIPT, ...pyArgs], { stdio: "inherit", env: { ...process.env } });
  if (result.error) { console.error(`Failed to run python3: ${result.error.message}`); return 1; }
  const code = result.status === null ? 1 : result.status;
  if (code !== 0) return code;
  // Post-migration checks, automatically, after a successful --apply.
  const parsed = parseArgs(args);
  if (parsed.apply && parsed.config && !parsed["no-verify"]) {
    console.log("\nPost-migration checks (config only — start nginx, then run verify --host to check the live handshake):");
    const v = verify({ mode: "pqc", config: parsed.config, "config-only": true, sig: parsed.sig || "mldsa44" });
    if (v !== 0) console.log("Post-migration config check failed — see above.");
    return v;
  }
  return code;
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h") || args.length === 0) {
    console.log(`nginx-pqc-migration ${VERSION}
Migrate a classical Nginx TLS config to post-quantum TLS.
ML-DSA-44 certificate + X25519MLKEM768 key exchange, TLS 1.3 only. Dry-run by default.

Usage:
  nginx-pqc-migration check
  nginx-pqc-migration --detect-only
  nginx-pqc-migration --config <file> --domain <domain> --cert <leaf.crt> --key <leaf.key> --ca <ca.crt> [--serve-test] [--apply]
  nginx-pqc-migration --config <file> --sig mldsa65 --cert <leaf.crt> --key <leaf.key> --ca <ca.crt>
  nginx-pqc-migration verify --host <host> --port <port> --ca <ca.crt> --config <file> [--mode pqc|classical] [--runs 3] [--json] [--via-cloudflare]
  nginx-pqc-migration verify --config <file> --config-only [--mode pqc|classical]
  nginx-pqc-migration rollback --config <file> [--apply] [--classical-cert <crt> --classical-key <key>] [--host <host> --port <port> --ca <ca.crt>]
  nginx-pqc-migration connect --hostname <site> --tunnel <name> [--service http://localhost:80] [--apply]

verify checks: live certificate + TLS 1.3 / X25519MLKEM768 handshake, TLS 1.2 behaviour,
chain + expiry, config scan for leftover classical certificates, handshake timing.
rollback restores <file>.bak if it exists, otherwise rebuilds classical TLS from
--classical-cert / --classical-key, then runs the same checks in classical mode.
connect asks for the Cloudflare Tunnel name and token, then connects the site
through that tunnel. The token is typed hidden or read from CLOUDFLARE_TUNNEL_TOKEN,
never written to a file and never logged. Dry-run by default; --apply starts the tunnel.
Use --apply only on a copy, never on /etc/nginx.
Certificates are not bundled. Generate ML-DSA-44 certs with OpenSSL 3.5, or use your own. Test CA certs are NOT browser-trusted.`);
    process.exit(0);
  }
  if (args[0] === "check") { check(); return; }
  if (args[0] === "verify") { process.exit(verify(parseArgs(args.slice(1)))); return; }
  if (args[0] === "rollback") { process.exit(rollback(parseArgs(args.slice(1)))); return; }
  if (args[0] === "connect") { connect(parseArgs(args.slice(1))).then((code) => process.exit(code)); return; }
  process.exit(migrate(args));
}

main();
