# Deploy CTH TAXII on a personal Oracle Always Free VM

This runbook stages a private, detection-only lab. **No cloud resources are
provisioned by the repository**. Do not create paid resources or serve
personal VirusTotal public-API intelligence to an employer/customer.
Keep the GitHub repository private and leave the approved registry untouched.

## 1. Provision a zero-estimate VM

In the personal OCI tenancy home region, use a compartment for this lab.
Under Compute → Instances → Create instance:

- Name: `cth-taxii-lab`.
- Shape: Always Free eligible `VM.Standard.A1.Flex`, 1 OCPU, 2 GB RAM;
  fallback `VM.Standard.E2.1.Micro` if A1 capacity is unavailable.
- Image: eligible Ubuntu 24.04 LTS (Arm64 for A1, amd64 for Micro).
- Boot volume: standard 50 GB, within tenancy's shared Always Free allowance.
- Use an existing personal VCN or new minimal public subnet with an Internet
  Gateway. One public IPv4 for initial SSH. Restrict TCP 22 to your own
  public IP; remove default wide-open SSH rules. No inbound 8443.
- Upload only an SSH **public** key. Keep the private key locally. Leave
  paid add-ons and third-party software images disabled.
- Confirm the Always Free eligibility label, remaining account allowances,
  and zero estimate before creating. If capacity or allowance is unavailable,
  stop rather than selecting a billed shape.

Oracle may reclaim idle free instances. Maintain backups and do not rely
on the free resource for production availability.
[Current Always Free limits](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm).

## 2. Prepare the local runtime

SSH in using your own key (Ubuntu default user is `ubuntu`). On the newly
authorized dedicated VM only, install Git, Python 3.12, OpenSSL, SQLite and
security updates. The runtime scripts are standard library only. Create a
separate non-login service account and private state directory:

```bash
sudo apt update
sudo apt install -y git python3 openssl sqlite3
sudo useradd --system --user-group --create-home --home-dir /var/lib/cth \
  --shell /usr/sbin/nologin cth
sudo chmod 700 /var/lib/cth
sudo install -d -o cth -g cth -m 700 /var/lib/cth/.ssh
sudo install -d -o root -g root -m 755 /opt/cth-app /etc/cth
sudo -u cth ssh-keygen -t ed25519 -N '' -f /var/lib/cth/.ssh/github_readonly
sudo cat /var/lib/cth/.ssh/github_readonly.pub
```

Add only that **public** key to the private CTH repository under Settings →
Deploy keys. Leave write access unchecked. It is a repository-scoped
credential; the private key must never leave the VM. For GitHub's SSH host,
copy its current ED25519 known_hosts line from the
[official fingerprints page](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints)
into `/var/lib/cth/.ssh/known_hosts` (owner cth, mode 600). Do not disable host
verification or trust an unverified ssh-keyscan result.

```bash
sudo -u cth git init --bare /var/lib/cth/mirror.git
sudo -u cth git -C /var/lib/cth/mirror.git remote add origin \
  git@github.com:MIT-SOC-CTH/CTH.git
sudo -u cth env GIT_TERMINAL_PROMPT=0 \
  GIT_SSH_COMMAND='ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/var/lib/cth/.ssh/known_hosts -i /var/lib/cth/.ssh/github_readonly' \
  git -C /var/lib/cth/mirror.git fetch --depth=1 --no-tags origin +refs/heads/main:refs/remotes/origin/main
```

The read-only deploy key allows read access to the entire private repository,
so authorize it only for this personal VM. Shallow, no-tag fetches limit copied
history; they are not a file-level permission boundary.

Install code from the reviewed and merged commit of this deployment change,
**not** arbitrary future main changes. Substitute its exact commit SHA:

```bash
RELEASE_SHA='<approved merge commit SHA>'
sudo -u cth git -C /var/lib/cth/mirror.git archive "$RELEASE_SHA" scripts/agentic_ai deploy/oci | \
  sudo tar -x -C /opt/cth-app
sudo chown -R root:root /opt/cth-app
```

If that commit is no longer the fetched main tip, use the same verified SSH
configuration to fetch that specific approved commit before archiving it.
The service runs installed code only; scheduled refreshes fetch data refs,
never checkout or execute later code. For upgrades, review and pin a new
release deliberately. Run as non-root service user.

## 3. Start private lab services

Create root-owned `/etc/cth/scope.env` containing `CTH_PERSONAL_VT=false` (default). Personal
testing of the optional separate VT collection requires explicitly setting
it to true; never enable this for commercial use. The same scope applies to
both refresh and serve. Neither service uses a VirusTotal API key.

Create a new strong, unique password (16+ ASCII characters) and configure
`/etc/cth/taxii.env` with `CTH_TAXII_USER` and `CTH_TAXII_PASSWORD`. Use
root-only file permissions (0600); do not send the password in chat, paste
it into command history or store it in Git. Example configuration **names
only**, not actual values:

```text
CTH_TAXII_USER=cth-lab
CTH_TAXII_PASSWORD=<set-locally>
```

A separate origin certificate secures the loopback reverse-proxy connection.
Generate a self-signed certificate with loopback IP SAN; the reverse proxy
will trust that exact cert, not disable verification.

```bash
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 90 \
  -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout /etc/cth/origin.key -out /etc/cth/origin.crt
sudo chown root:cth /etc/cth/origin.key
sudo chmod 640 /etc/cth/origin.key
sudo chmod 644 /etc/cth/origin.crt
sudo install -m 644 /opt/cth-app/deploy/oci/*.service /etc/systemd/system/
sudo install -m 644 /opt/cth-app/deploy/oci/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start cth-taxii-refresh.service
sudo journalctl -u cth-taxii-refresh.service -n 20 --no-pager
sudo systemctl enable --now cth-taxii.service
sudo systemctl enable --now cth-taxii-refresh.timer
```

If the first refresh reports missing or mismatched snapshots, the store can
remain empty. Do not bypass snapshot verification; wait for an accepted
matching main catalog and feed report. On Git fetch failure, investigate
network/credential configuration instead of expanding permissions.

Test from the VM using the origin cert (curl prompts for password):

```bash
curl --cacert /etc/cth/origin.crt --user cth-lab \
  -H 'Accept: application/taxii+json;version=2.1' \
  https://127.0.0.1:8443/taxii2/
sudo ss -ltnp
systemctl list-timers cth-taxii-refresh.timer
```

Confirm TCP 8443 listens only on 127.0.0.1. On each timer the host fetches fixed
read-only refs, pins their commit SHAs, verifies the exact main catalog, and
imports each matching report independently. It never triggers provider
requests or GitHub Actions. Reports for unmerged upstream snapshots wait
until committed main matches; stale evidence is not renewed. Repeated
imports are idempotent. If a provider fetch fails, a cached report may only
be used until its original expiry; failure is logged.

## 4. Publicly trusted HTTPS is a separate controlled step

First confirm the local service and the intended consumer (personal test
workspace only). Choose an authorized hostname and point its DNS at the
VM's public IP, then install a supported Caddy release from the
[official documentation](https://caddyserver.com/docs/install). A template
`deploy/oci/Caddyfile.example` proxies only allowed TAXII routes and restricts
client source IPs; the reserved name and IP ensure it cannot be used unchanged
to expose the real endpoint. Replace those placeholders with the authorized
DNS name and verified test-client CIDRs. Use `caddy validate` **on the VM**
before any service reload. Do not use TLS skip-verification.

Allow public TCP 443 only from the intended clients (and accommodate the chosen
ACME validation method); keep 8443 closed and SSH restricted. Caddy handles
public certificate issuance/renewal for the authorized DNS hostname. If no
domain is available, evaluate publicly trusted short-lived IP certificates
with an explicitly supported ACME client and automatic renewal instead;
do not assume a self-signed certificate will work with Microsoft Sentinel.
See [Let's Encrypt IP certificates](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability).

Validate unauthorized HTTPS requests return 401/404, authorized requests
return the discovery and API root, incremental poll works over TLS, and
network restrictions/expiry are honored. Only then set the connector in a
personal lab workspace using the documented TAXII API root and collection ID.
Do not connect a production firewall or workspace; ensure relevant sources'
redistribution/usage terms permit the intended feed.

## 5. Keep the state recoverable

Store SQLite in the persistent boot volume, not temporary directories.
Create consistent backups using SQLite's backup command into a private
directory. Review OCI free backup allowances and storage limits before
enabling any volume backup. Keep trusted backups, monitor timer failures,
certificate expiry (including the 90-day private origin cert), free-tier use
and idle-reclamation notices. Renovate the origin cert before expiration
and update the proxy's trust file and service together. Never generate
unnecessary workload to circumvent platform reclamation rules.

To pause the endpoint without deleting state:

```bash
sudo systemctl disable --now cth-taxii.service cth-taxii-refresh.timer
```

Retain the SQLite database and disable/revoke the repo deploy key if the
VM is decommissioned. Revoke connection-specific credentials on retirement.

References: [OCI Free Tier](https://www.oracle.com/cloud/free/),
[GitHub deploy keys](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys),
[Caddy reverse proxy TLS](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy),
[Sentinel TAXII connector](https://learn.microsoft.com/en-us/azure/sentinel/connect-threat-intelligence-taxii).
