# nginx-pqc-migration

Migrate a classical Nginx TLS config to post-quantum TLS: **ML-DSA-44 certificate** (FIPS 204) + **X25519MLKEM768 key exchange** (hybrid ML-KEM-768, FIPS 203), **TLS 1.3 only**.

Verified 8 Dec 2026, locally: 7/7 unit tests pass, `nginx -t` OK, test server TLS 1.3, group X25519MLKEM768, certificate ML-DSA-44, verify 0, HTTP 200. Classical certificates are rejected when only the ML-DSA CA is trusted.

## Install

```sh
npm install -g nginx-pqc-migration
# or try without installing:
npx nginx-pqc-migration check
```

Requirements, checked by `check`:

- Node 18+ and Python 3.10+
- OpenSSL 3.5+ with native ML-DSA-44, ML-DSA-65 and ML-KEM-768
- Nginx built against OpenSSL 3.5+ (a distro nginx linked to OpenSSL 3.0 cannot load an ML-DSA certificate)

## Try it

```sh
# 1. Check your environment
npx nginx-pqc-migration check

# 2. Detect only, no changes
npx nginx-pqc-migration --detect-only

# 3. Dry-run migrate a COPY of your config (default, nothing is written)
npx nginx-pqc-migration --config examples/original.conf --domain example.com \
  --cert ./leaf.crt --key ./leaf.key --ca ./ca.crt --serve-test

# 4. Apply, only on a copy — never on /etc/nginx
npx nginx-pqc-migration --config /tmp/my.conf \
  --cert ./leaf.crt --key ./leaf.key --ca ./ca.crt --apply
```

`--sig mldsa65` switches to ML-DSA-65 (supply its own `--cert` / `--key` / `--ca`). ML-DSA-65 cannot be converted to ML-DSA-44 — generate fresh keys.

Set `PQC_OPENSSL` / `PQC_NGINX` to point at your OpenSSL 3.5 / nginx builds if they are not on PATH.

## Connect a site through Cloudflare Tunnel

```sh
# Asks for the tunnel name and token, then connects the site.
# Dry-run by default — nothing is started.
npx nginx-pqc-migration connect --hostname example.com --tunnel my-tunnel --service http://localhost:80

# Start the tunnel in the background
CLOUDFLARE_TUNNEL_TOKEN=<token> npx nginx-pqc-migration connect --hostname example.com --tunnel my-tunnel --service http://localhost:80 --apply
```

The token is typed hidden, or read from `CLOUDFLARE_TUNNEL_TOKEN`. It is never written to a file and never logged. `cloudflared` must be installed first. After connecting, run `verify --host <site> --port 443 --via-cloudflare` — the edge certificate is Cloudflare's classical one, that is expected; check the origin directly for the ML-DSA-44 certificate.

## Verify after installing / migrating

`verify` runs the post-migration checks. After a successful `--apply` it also runs automatically on the config (live handshake checks need the server running, so run `verify --host` after restarting nginx).

```sh
# Live checks: certificate, handshake, TLS 1.2 behaviour, chain, expiry, timing, config
npx nginx-pqc-migration verify --host 127.0.0.1 --port 18444 \
  --ca ./ca.crt --config ./my.conf

# Config only, no live server
npx nginx-pqc-migration verify --config ./my.conf --config-only

# Behind Cloudflare (edge cert is classical — expected)
npx nginx-pqc-migration verify --host example.com --port 443 --via-cloudflare
```

Checks: (1) live certificate is ML-DSA-44 and the handshake is TLS 1.3 with X25519MLKEM768, (2) TLS 1.2 is rejected for a PQC server, (3) chain verifies against `--ca` and the certificate is not expiring soon, (4) config scan — no leftover classical certificates, TLS 1.2 removed, PQC Groups present, (5) median handshake time over 3 runs, target under 150 ms locally. Exit code 0 on PASS, 1 on any FAIL. Add `--json` for machine-readable output.

## Roll back to classical TLS

```sh
# Restores my.conf.bak (created by --apply), then runs the checks in classical mode
npx nginx-pqc-migration rollback --config ./my.conf --apply

# No backup? Rebuild classical TLS from your classical certs
npx nginx-pqc-migration rollback --config ./my.conf \
  --classical-cert ./leaf.crt --classical-key ./leaf.key --apply

# Also check the live server after rollback (restart nginx first)
npx nginx-pqc-migration rollback --config ./my.conf --apply \
  --host 127.0.0.1 --port 18444 --ca ./classical-ca.crt
```

Rollback is dry-run by default — pass `--apply` to write it. After rolling back it always runs the checks in classical mode: classical certificate (ECDSA/RSA, not ML-DSA), TLS 1.2 accepted again, chain verifies, config has TLS 1.2 and no PQC Groups. Note: a classical-cert server on OpenSSL 3.5 can still negotiate X25519MLKEM768 for key exchange by default — what makes it classical is the certificate, not the group.

## What it changes

- `ssl_certificate` / `ssl_certificate_key` → your ML-DSA-44 leaf
- `ssl_protocols` → `TLSv1.3` only
- Old TLS 1.2 `ssl_ciphers` removed (does not apply to TLS 1.3)
- `ssl_conf_command` added: TLS 1.3 ciphersuites, Groups `X25519MLKEM768:X25519:secp384r1`, SignatureAlgorithms with ML-DSA-44 first
- `ssl_prefer_server_ciphers` → `off`
- Dry-run by default. `--apply` backs the original up as `.bak` first.
- A Markdown + JSON migration report is written with the changes, detection, and validation results.

## Certificates are not bundled

This package ships no certificates and no private keys. Supply your own ML-DSA-44 `--cert` / `--key` / `--ca`, generated with OpenSSL 3.5+.

Test certificates signed by a private CA are **NOT browser-trusted**. A public CA must sign a live certificate, and public post-quantum certificates are not generally available yet. Cloudflare documents ML-DSA-44 for Authenticated Origin Pull — that is the tested local use case. Live Cloudflare compatibility is still untested.

ML-KEM is the TLS key exchange only (X25519MLKEM768). It is NOT a certificate algorithm.

## Limits

- TLS 1.3 only: older clients that cannot do TLS 1.3 will not connect after migration.
- Nginx must be built against OpenSSL 3.5+.
- This tool never touches `/etc/nginx` or a live server. Test on a copy first.

## License

MIT. See LICENSE.
