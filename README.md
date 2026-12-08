# PQ-DNSSEC resolver checker

A web page that tells visitors whether their DNS resolver validates **ML-DSA-44**, the
post-quantum DNSSEC algorithm (algorithm 18, [draft-westerbaan-dnssec-mldsa](https://datatracker.ietf.org/doc/draft-westerbaan-dnssec-mldsa/)).

The page asks the browser to fetch names in five test zones, each signed differently: ECDSA, ECDSA with a
broken signature, RSA sized to match ML-DSA's large responses, ML-DSA-44, and ML-DSA-44 with a broken
signature. Which names resolve shows what the visitor's resolver does: a validating resolver refuses the
broken zones it understands and treats zones with an unknown algorithm as unsigned.

```
site/            the checker page (static; Cloudflare Pages)
zonegen/         Python: builds and signs the test zones, writes knot.conf, certbot hooks
ansible/         sets up the server and deploys to it (Ansible playbook + inventory)
deploy/          zonegen image, Quadlet units (Podman services), Caddyfile, Alloy config, timers
tests/           unit tests, the draft's ML-DSA example, e2e/ (real Knot + four resolvers),
                 stack_smoke.sh (the deployment images and units)
```

## Local development

Needs [uv](https://docs.astral.sh/uv/) and Podman (or Docker).

```sh
uv run pytest                     # unit tests (incl. the page's verdict logic, via Node in a container)
uv run python tests/e2e/run.py   # zonegen → Knot → Unbound, PowerDNS, BIND, Knot Resolver
podman build -t localhost/pq-zonegen -f deploy/Containerfile . && tests/stack_smoke.sh
```

To try the page against a deployed server, serve `site/` on localhost (e.g. `python3 -m http.server -d site`) and
add `?base=t.pq.jumpifnotzero.com` to the URL. `?demo=<verdict>` (e.g. `?demo=supports-mldsa`) shows a verdict
without testing. Both work only on localhost.

## How deployment works

The server runs Podman. Each service is a [Quadlet](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
unit in `deploy/quadlet/`, which systemd starts at boot and restarts if it fails. One Ansible playbook sets up a
fresh server and deploys every later change; run it from your machine (no install needed, `uvx` fetches Ansible):

```sh
uvx --from ansible-core ansible-playbook -i ansible/inventory.yml ansible/site.yml
```

It deploys what is on `main` on GitHub, so push first. Re-running it is always safe.

| What | Updated by |
|---|---|
| Checker page | Cloudflare Pages, linked to this repo, redeploys on every push to `main` |
| Server (code, units, Caddy, Knot config) | The playbook |
| Zone signatures | `pq-zonegen.timer`, daily |
| TLS certificate | `pq-certs.timer`, weekly |

## Deploying (one-time install)

### 1. Parent domain

The domain must be DNSSEC-signed. `jumpifnotzero.com` is on Cloudflare DNS with DNSSEC on, so this is done.

### 2. Server

A small x86 VPS with Debian 13, public IPv4 and IPv6, and a firewall allowing in 22/tcp, 53/udp, 53/tcp, 443/tcp
and ICMP (e.g. Hetzner Cloud, cheapest shared x86 plan), with your SSH key installed for root. Give it a name
in DNS (here `ns-pq.jumpifnotzero.com`, A and AAAA, **DNS only** at Cloudflare).

Put that name in `ansible/inventory.yml`; the playbook reads the server's addresses from the server. Ansible connects with plain `ssh`, so your SSH
agent or `~/.ssh/config` decides which key is used. Optionally, put Grafana Cloud credentials in
`~/.config/pq-dnssec/grafana.env` on your machine (`GRAFANA_PROM_URL=`, `GRAFANA_PROM_USER=`, `GRAFANA_PROM_TOKEN=`,
from Grafana Cloud → Connections → Hosted Prometheus metrics); the playbook copies them to the server for Alloy only.
If you're rebuilding a server, first copy the backed-up `parent.json` to `/var/lib/pq-dnssec/keys/` (folder mode 700,
file 600); the playbook refuses to make new keys while Cloudflare still publishes a DS. Then run the playbook. It
installs Podman, frees port 53, starts Knot, and ends by printing the parent-domain records.

### 3. Records at the parent DNS provider (Cloudflare)

In the Cloudflare dashboard, under **DNS → Records**, add the records the playbook printed (also `zonegen records` on
the server). Set the `ns-pq` A/AAAA records to **DNS only (grey cloud)**: a proxied record points at Cloudflare's web
proxy, which doesn't answer DNS queries. The records look like this:

```
ns-pq.jumpifnotzero.com.   300 IN A    <server IPv4>
ns-pq.jumpifnotzero.com.   300 IN AAAA <server IPv6>
t.pq.jumpifnotzero.com.    300 IN NS   ns-pq.jumpifnotzero.com.
t.pq.jumpifnotzero.com.    60  IN DS   <key tag> 13 2 <digest>
```

`/var/lib/pq-dnssec/keys/parent.json` on the server holds the key that the DS record refers to. **Back it up.** If
it's lost, the DS record has to be replaced. The other keys can be regenerated at will.

### 4. Certificate

Once the delegation is live (`dig +dnssec t.pq.jumpifnotzero.com SOA @1.1.1.1` shows the `ad` flag), get a
certificate from Let's Encrypt's staging server first, then the real one. The playbook starts Caddy once one exists.

```sh
uvx --from ansible-core ansible-playbook -i ansible/inventory.yml ansible/site.yml -e issue_cert=true
uvx --from ansible-core ansible-playbook -i ansible/inventory.yml ansible/site.yml -e issue_cert=true -e cert_staging=false
```

### 5. Page

1. In Cloudflare Pages, create a project from this repo with no build command and `site` as the output directory.
2. Add the custom domain `pq.jumpifnotzero.com`. The zone is on Cloudflare, so Pages creates the DNS record itself.
3. Turn on **Web Analytics** for the project, which adds the cookieless analytics script automatically.

## Key management

| Keys | File | Pinned by | If lost |
|---|---|---|---|
| `t.<site>` KSK + ZSK | `keys/parent.json` | The DS record at Cloudflare | Validation fails for every visitor until the DS is replaced |
| Test-zone keys | `keys/<test>.json` | Our own `t.<site>` zone, rebuilt every run | Regenerated automatically; nothing to do |

- **Storage:** keys live only on the server, in `/var/lib/pq-dnssec/keys/` (folder mode 700, files 600). They're never
  in git or in an image. Only the zonegen containers mount them. Knot gets `knot/` (config and zones, read-only), Caddy
  gets the certificate (`letsencrypt/live` and `archive`, read-only), knot-exporter gets only Knot's control socket,
  and Alloy gets `/proc` and `/sys`, running as an unprivileged user so it can't read other processes' files.
- **Backup:** keep one encrypted copy of `/var/lib/pq-dnssec/keys/parent.json` (under 1 KB) somewhere off the server,
  e.g. a password-manager entry. Nothing else needs backing up.
- **Safety net:** if `parent.json` is missing while Cloudflare still publishes a DS for `t.<site>`, `zonegen` refuses to
  generate new keys and says to restore the backup.
- **Rotation:** no schedule. Current guidance doesn't require routine rotation of ECDSA keys. Rotate if a key may
  have been exposed or the algorithm changes:
  - **Test-zone keys:** delete `keys/<test>.json` and run `zonegen build`. Resolvers may fail that zone
    for up to the 60-second TTL.
  - **`t.<site>` keys** (double-DS rollover, no outage):
    1. Make new keys in a copy of the data, and note the new DS it prints:
       ```sh
       cp -a /var/lib/pq-dnssec /root/rollover && rm /root/rollover/keys/parent.json
       PQ_DATA=/root/rollover ALLOW_NEW_PARENT_KEYS=1 zonegen records
       ```
    2. Add the new DS at Cloudflare *alongside* the old one. Wait for the DS record's TTL, as set at Cloudflare.
    3. Move `/root/rollover/keys/parent.json` into `/var/lib/pq-dnssec/keys/` and run `zonegen build`.
    4. Wait for the DNSKEY TTL (60 seconds), then delete the old DS at Cloudflare.
- **Compromise:** if the server itself is compromised, rebuild it, generate new keys with
  `ALLOW_NEW_PARENT_KEYS=1 zonegen records`, and replace the DS at Cloudflare. A stolen key only affects names under `t.<site>`.

## Operations

On the server, `zonegen <command>` runs the zonegen image with the server's settings and data.

| What | How |
|---|---|
| Deploy a change | Push to `main`, wait for the `test` workflow, then run the playbook |
| Re-sign zones | `pq-zonegen.timer`, daily; signatures last 21 days. By hand: `systemctl start pq-zonegen` |
| Renew the certificate | `pq-certs.timer`, weekly; certbot renews within 30 days of expiry, then Caddy restarts |
| Check RSA/ML-DSA size match | `zonegen sizes` |
| Status | `systemctl status 'pq-*'`, `systemctl list-timers 'pq-*'` |
| Logs | `journalctl -u pq-knot -u pq-caddy -u pq-zonegen` |
