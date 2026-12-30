# Free, always-on hosting on Oracle Cloud

Runs the full CloudGuard stack (the same `docker-compose.yml` as local development, plus
`docker-compose.prod.yml`) on one **Oracle Cloud Always Free** VM, with HTTPS on a free
**DuckDNS** subdomain such as `https://cloudguard-yourname.duckdns.org`. It does not sleep, and every
merge to `main` that passes CI redeploys automatically.

Cost: USD 0. Oracle asks for a card to verify your identity at sign-up; Always Free resources are not
charged.

```
Internet ─► :443 Caddy (HTTPS, Let's Encrypt) ─► frontend (Next.js, host check) ─► api (private)
                                                      scanner worker (no internet) · jobs worker · scheduler
                                                      Postgres · Redis (internal network only)
```

## What you do (about 45 minutes, once)

### 1. Oracle Cloud account
1. Sign up at <https://signup.cloud.oracle.com> (free tier). Pick a **home region** close to you; it
   cannot be changed later. Free ARM capacity is sometimes short in busy regions.
2. Optional but recommended: *Billing → Upgrade to Pay As You Go*. Always Free resources stay free, and
   Oracle no longer reclaims "idle" free VMs (a free-tier account's VM can be reclaimed after 7 days of
   very low CPU, network and memory use).

### 2. Create the VM
*Compute → Instances → Create instance*
- **Image:** Canonical Ubuntu 24.04 (or 22.04).
- **Shape:** *Ampere* → `VM.Standard.A1.Flex`, **4 OCPU, 24 GB** (shown as "Always Free-eligible").
  If you get "out of capacity", try 2 OCPU / 12 GB, another availability domain, or retry later.
- **Networking:** create a new VCN with a **public subnet**, *Assign a public IPv4 address*: yes.
- **SSH keys:** *Generate a key pair for me* → download the private key (keep it safe).
- Boot volume: default (about 47 GB) is enough.

Note the instance's **public IP address**.

### 3. Open ports 80 and 443 in Oracle's network firewall
*Networking → Virtual cloud networks → your VCN → Subnets → public subnet → Security lists → Default
security list → Add ingress rules*: Source `0.0.0.0/0`, TCP, destination port `80`; add another for `443`.
(Port 22 is already open. The setup script opens the same ports in the VM's own firewall.)

### 4. Free domain name (DuckDNS)
1. Sign in at <https://www.duckdns.org> (GitHub or Google login).
2. Add a sub domain, e.g. `cloudguard-yourname` → set **current ip** to the VM's public IP → *update ip*.
3. Copy your **token** from the top of the page.

### 5. Install CloudGuard on the VM
Merge the `feat/oracle-free-hosting` pull request first (the script deploys `main`). Then, from your PC:

```bash
ssh -i <downloaded-private-key> ubuntu@<vm-public-ip>
```

On the VM:

```bash
curl -fsSL https://raw.githubusercontent.com/DibyoGit/cloudguard-auditor/main/infrastructure/oracle/setup-vm.sh -o setup-vm.sh
less setup-vm.sh        # read it before running it as root
sudo CLOUDGUARD_DOMAIN=cloudguard-yourname.duckdns.org \
     ADMIN_EMAIL=you@example.com \
     DUCKDNS_TOKEN=<your-duckdns-token> \
     bash setup-vm.sh
```

The first build takes 10–20 minutes. The script prints the **platform admin** and **demo user**
passwords once; they are also in `/opt/cloudguard/.env` (readable only by `ubuntu`). Add
`SEED_DEMO=false` to the command if you do not want the labelled demo organization.

### 6. First sign-in
1. Open `https://cloudguard-yourname.duckdns.org`. (Let the HTTPS certificate settle for a minute.)
2. Sign in with `ADMIN_EMAIL` and the printed password. As a platform admin in production mode you must
   **enrol MFA** (authenticator app) first. Then change the password (*Settings → Security*).
3. Create an organization for your real apps: *Admin → Tenants → Onboard a customer* (name, your e-mail,
   package **Advanced**). Without SMTP the invitation link appears in *Admin → E-mail outbox*; open it, set a
   password, and you are the owner of that organization. Self sign-up is disabled.
4. The demo organization (login printed by the script) contains fictional, labelled data.

### 7. Automatic deploys on merge (optional, 10 minutes)
On your PC, create a key used only for deployments:
```bash
ssh-keygen -t ed25519 -f cloudguard-deploy -N "" -C cloudguard-deploy
ssh -i <downloaded-private-key> ubuntu@<vm-ip> "cat >> ~/.ssh/authorized_keys" < cloudguard-deploy.pub
ssh-keyscan -t ed25519 <vm-ip>        # copy the output line
```
GitHub → repository → *Settings → Secrets and variables → Actions*:

| Type | Name | Value |
|---|---|---|
| Secret | `ORACLE_HOST` | VM public IP |
| Secret | `ORACLE_USER` | `ubuntu` |
| Secret | `ORACLE_SSH_KEY` | contents of `cloudguard-deploy` (private key) |
| Secret | `ORACLE_KNOWN_HOSTS` | the `ssh-keyscan` line |
| Variable | `ORACLE_DEPLOY` | `true` |
| Variable | `CLOUDGUARD_URL` | `https://cloudguard-yourname.duckdns.org` |

From then on: pull request → CI green → merge → *Deploy (Oracle VM)* workflow pulls that commit on the
VM, rebuilds and checks `/healthz`. Run it by hand from the *Actions* tab with *Run workflow*.

## Connecting your apps

Same as local, with the public URL. Create an API key in your organization's settings, and register each
cloud account or cluster in CloudGuard first (collector mode) so `--account` matches its name.

```bash
export CLOUDGUARD_URL=https://cloudguard-yourname.duckdns.org
export CLOUDGUARD_API_KEY=cg_...
cloudguard scan ./your-app --project your-app --upload                     # code, IaC, CI files, dependencies
cloudguard collect gcp --project <non-prod-project> --account "<name>" --upload
cloudguard collect aws --profile <profile> --region <region> --account "<name>" --upload
cloudguard collect k8s --context <ctx> --account "<cluster>" --upload
```
CI pipelines can now upload too (`integrations/github/action.yml`, `integrations/gitlab/`).

## Day-to-day operations (on the VM, in `/opt/cloudguard`)

```bash
alias cg='docker compose -f docker-compose.yml -f docker-compose.prod.yml'
cg ps                       # status
cg logs -f api caddy        # logs
cg up -d --build            # manual redeploy after `git pull`
ls backups/                 # daily pg_dump, 14 days
# restore a backup (stops writes while restoring):
cg stop api worker jobs-worker scheduler
docker exec -i cloudguard-postgres pg_restore -U cloudguard -d cloudguard --clean --if-exists < backups/cloudguard-YYYY-MM-DD.dump
cg start api worker jobs-worker scheduler
```
Backups stay on the VM's disk. Copy them elsewhere (e.g. `scp` to your PC, or an Object Storage bucket,
which Always Free also includes) if the data matters.

OS security updates install automatically (`unattended-upgrades`); reboot occasionally
(`sudo reboot`; containers restart on their own).

## Security notes

- **The login page is public.** Anyone who finds the URL can reach it. Protections: invitation-only
  sign-up, MFA for platform admins (enable *Require MFA* for your organization too), login rate limits
  and lockout, HTTPS with HSTS, only ports 22/80/443 open, database and Redis not exposed, the scanner
  worker without internet access. For a login wall in front of the site, use your own domain on
  Cloudflare with Cloudflare Access (see deploy-render.md, section 3: the same Transform-Rule origin
  secret works here via `ORIGIN_SECRET` on the frontend).
- **Requests for the bare IP address are refused** (`ALLOWED_HOSTS` = your domain).
- **Use only non-production cloud accounts** until the checklist in security-model.md is complete
  (scanner sandboxing, malware scanning of evidence, penetration test, …).
- Keep the VM's SSH private keys off shared machines. Remove the deploy key from
  `~/.ssh/authorized_keys` to stop automatic deploys.

## Limitations

- One VM: no high availability. If the VM or its disk fails, restore from a backup copied elsewhere.
- Hosted cloud modes need a platform identity: use collector mode (as above).
- Images are built on the VM (ARM64). All base images and scanner packages publish ARM64 builds, but
  this setup has not yet been run on a real Oracle VM from this repository; if the scanner image fails to
  build, the API and cloud features still work and the logs name the failing package.
