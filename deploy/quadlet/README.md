# Quadlet units

Podman's systemd integration: Ansible copies these to `/etc/containers/systemd/`, and systemd generates a
`<name>.service` for each. Paths on the server:

- `/opt/pq-dnssec`      this repo, checked out by Ansible
- `/var/lib/pq-dnssec`  data: keys, zones, certificates (`DATA_DIR`, mounted at `/data` in zonegen only)
- `/etc/pq-dnssec`      `pq.env` (settings) and `alloy.env` (Grafana Cloud credentials, Alloy only)

| Unit | What |
|---|---|
| `pq-zonegen.build` | builds the zonegen image from the checkout |
| `pq-zonegen-init.container` | one-shot: builds the zones before Knot starts |
| `pq-knot.container` | Knot, serving the zones (runs as the `knot` user after binding port 53) |
| `pq-zonegen.container` | one-shot: rebuild and re-sign the zones, reload Knot (daily, `pq-zonegen.timer`) |
| `pq-certs.container` | one-shot: renew the certificate, restart Caddy (weekly, `pq-certs.timer`) |
| `pq-caddy.container` | the HTTPS test endpoints (starts once a certificate exists) |
| `pq-knot-exporter.container` | Knot metrics for Alloy, on 127.0.0.1:9433 |
| `pq-alloy.container` | pushes metrics to Grafana Cloud (starts once `alloy.env` exists) |
