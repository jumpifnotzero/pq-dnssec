# PQ-DNSSEC resolver checker

A web page that tells visitors whether their DNS resolver validates **ML-DSA-44**, the
post-quantum DNSSEC algorithm (algorithm 18, [draft-westerbaan-dnssec-mldsa](https://datatracker.ietf.org/doc/draft-westerbaan-dnssec-mldsa/)).
See [DESIGN.md](DESIGN.md) for how and why it works.

```
site/            the checker page (static; Cloudflare Pages)
zonegen/         Python: builds and signs the test zones, writes knot.conf, certbot hooks
deploy/          zonegen image, Caddyfile, Alloy config, systemd timers
compose.yml      the server: Knot, Caddy, knot-exporter, Alloy
scripts/         stack_smoke.sh (deployment images), monitor.py (live checks)
tests/           unit tests, the draft's ML-DSA example, e2e/ (real Knot + four resolvers)
```

## Local development

Needs [uv](https://docs.astral.sh/uv/) and Podman (or Docker).

```sh
uv run pytest                     # unit tests (incl. the page's verdict logic, via Node in a container)
uv run python tests/e2e/run.py   # zonegen → Knot → Unbound, PowerDNS, BIND, Knot Resolver
podman build -t localhost/pq-zonegen -f deploy/Containerfile . && scripts/stack_smoke.sh
```

To try the page locally against a deployed server, open `site/index.html` through any static server and add
`?base=t.pq.jumpifnotzero.com` to the URL.

## How deployment works

After the one-time install below, **pushing to `main` is the only deployment step**:

| What | Updated by |
|---|---|
| Checker page | Cloudflare Pages, linked to this repo, redeploys on every push to `main` |
| Server (code, Compose, Caddy, Knot config, timers) | `pq-update.timer` checks every 5 minutes. When `main` has moved *and* the `test` workflow passed on that commit, `deploy/update.sh` pulls, rebuilds, restarts and re-signs. GitHub never needs access to the server. |
| Zone signatures | `pq-zonegen.timer`, daily |
| TLS certificate | `pq-certs.timer`, weekly |
| Health checks | `.github/workflows/monitor.yml`, every 6 hours, emails on failure |

## Deploying (one-time install)

### 1. Parent domain

The domain must be DNSSEC-signed. `jumpifnotzero.com` is on Cloudflare DNS with DNSSEC on, so this is done.

### 2. Server

Use a small Debian VPS, e.g. Hetzner CX22, with Docker installed and ports 53/udp, 53/tcp and 443/tcp open.
Nothing else may listen on port 53. If `systemd-resolved` is running, set `DNSStubListener=no` in
`/etc/systemd/resolved.conf`. If the server has no IPv6, leave `TARGET_IPV6` empty and set `KNOT_LISTEN=0.0.0.0@53`.

```sh
# as root on the new server:
curl -fsSL https://raw.githubusercontent.com/<owner>/<repo>/main/deploy/bootstrap.sh | bash -s -- https://github.com/<owner>/<repo>.git
cd /opt/pq-dnssec && $EDITOR .env               # SITE, NS_NAME, TARGET_IPV4/6, ACME_EMAIL, Grafana Cloud credentials
docker compose run --rm zonegen records         # generates keys and prints the parent-domain records
```

### 3. Records at the parent DNS provider (Cloudflare)

In the Cloudflare dashboard, under **DNS → Records**, add the records printed by `zonegen records`.
Set the `ns-pq` A/AAAA records to **DNS only (grey cloud)**: a proxied record points at Cloudflare's web proxy, which
doesn't answer DNS queries. The records look like this:

```
ns-pq.jumpifnotzero.com.   300 IN A    <server IPv4>
ns-pq.jumpifnotzero.com.   300 IN AAAA <server IPv6>
t.pq.jumpifnotzero.com.    300 IN NS   ns-pq.jumpifnotzero.com.
t.pq.jumpifnotzero.com.    60  IN DS   <key tag> 13 2 <digest>
```

`data/keys/parent.json` holds the key that the DS record refers to. **Back it up.** If it's lost, the DS record has to be
replaced. The other keys can be regenerated at will.

### 4. Start, then get the certificate

```sh
docker compose up -d init knot                 # build zones, start Knot
docker compose run --rm zonegen certs issue    # Let's Encrypt wildcard cert via DNS-01 (add --staging to test)
docker compose up -d                           # Caddy, knot-exporter, Alloy
systemctl enable --now pq-zonegen.timer pq-certs.timer pq-update.timer   # from now on, pushes deploy themselves
```

### 5. Page

1. In Cloudflare Pages, create a project from this repo with no build command and `site` as the output directory.
2. Add the custom domain `pq.jumpifnotzero.com`. The zone is on Cloudflare, so Pages creates the DNS record itself.
3. Turn on **Web Analytics** for the project, which adds the cookieless analytics script automatically.

### 6. Monitoring

In the GitHub repo, set the Actions variables `SITE` and `NS_NAME`. `.github/workflows/monitor.yml` then checks the live
service every 6 hours. Run it once by hand with **Run workflow**.

## Key management

| Keys | File | Pinned by | If lost |
|---|---|---|---|
| `t.<SITE>` KSK + ZSK | `data/keys/parent.json` | The DS record at Cloudflare | Validation fails for every visitor until the DS is replaced |
| Test-zone keys | `data/keys/<test>.json` | Our own `t.<SITE>` zone, rebuilt every run | Regenerated automatically; nothing to do |

- **Storage:** keys live only on the server, in `data/keys/` (folder mode 700, files 600). They're never in git or
  in an image. Only the `zonegen` container mounts them. Knot gets `data/knot/` (config and zones), Caddy gets
  `data/letsencrypt/`, and knot-exporter gets only Knot's control socket.
- **Backup:** keep one encrypted copy of `data/keys/parent.json` (under 1 KB) somewhere off the server,
  e.g. a password-manager entry. Nothing else needs backing up.
- **Safety net:** if `parent.json` is missing while Cloudflare still publishes a DS for `t.<SITE>`, `zonegen` refuses to
  generate new keys and says to restore the backup. The monitor also checks every 6 hours that the published DS matches our KSK.
- **Rotation:** no schedule. Current guidance doesn't require routine rotation of ECDSA keys. Rotate if a key may
  have been exposed or the algorithm changes:
  - **Test-zone keys:** delete `data/keys/<test>.json` and run `zonegen build`. Resolvers may fail that zone
    for up to the 60-second TTL.
  - **`t.<SITE>` keys** (double-DS rollover, no outage):
    1. Copy `data/` to a scratch folder. There, run `ALLOW_NEW_PARENT_KEYS=1 zonegen records` with `DATA_DIR` set to it, and note the new DS.
    2. Add the new DS at Cloudflare *alongside* the old one. Wait for the DS record's TTL, as set at Cloudflare.
    3. Move the new `parent.json` into `data/keys/` and run `zonegen build`.
    4. Wait for the DNSKEY TTL (60 seconds), then delete the old DS at Cloudflare.
- **Compromise:** if the server itself is compromised, rebuild it, generate new keys with
  `ALLOW_NEW_PARENT_KEYS=1`, and replace the DS at Cloudflare. A stolen key only affects names under `t.<SITE>`.

## Operations

| What | How |
|---|---|
| Re-sign zones | `pq-zonegen.timer`, daily. Signatures last 21 days. Run by hand: `docker compose run --rm zonegen build` |
| Renew the certificate | `pq-certs.timer`, weekly; certbot renews within 30 days of expiry |
| Check RSA/ML-DSA size match | `docker compose run --rm zonegen sizes` |
| Deploy a change | Push to `main`. The server picks it up within ~5 minutes of the tests passing. Watch with `journalctl -u pq-update` |
| Logs | `docker compose logs knot caddy` |
