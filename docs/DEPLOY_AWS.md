# Deploying SENTINEL on AWS: one machine, Docker Compose, Caddy

This is the simplest and cheapest route: one Ubuntu 24.04 machine on **EC2** (or **Lightsail**) runs the repository's tested
Docker image, Caddy in front gets a free Let's Encrypt certificate, and the event log sits on its own disk that you snapshot.
`deploy/aws/setup_ec2.sh` does everything on the machine; this page covers the AWS account and console steps around it.

**Status.** An earlier version of the script was run end to end in a Linux sandbox with real Docker (`.env`, the pinned network,
the health check, the forwarded-address check confirmed both ways, a re-run, adding an operator, verifying the event log), with a
smaller image (no model, no build-time tests) because that sandbox's network blocks the full build. The current version is tested
against stand-in system commands (`tests/docker/test_deploy_aws.py`: disks, DNS, Caddy, failures, re-runs). It has **not** been run
on AWS, and the Caddy/TLS step needs a real domain. Treat your first deploy as a test and check each "Check" line below.

Why one machine and nothing that scales: the hub keeps pending calls, sessions and timers in memory (exactly one process), the
event log is SQLite on a local disk, and an approval can hold a WebSocket open for up to an hour. See `docs/RUNNING.md` section 7.

Rough cost (on-demand, us-east-1, check the pricing pages): t3.large about $61/month, 40 GiB of gp3 disk about $3, the public IPv4
address about $4, snapshots a few cents. Lightsail's 8 GB plan is a flat monthly price that includes the address and traffic.

---

## Part 0. Your AWS account (once)

1. **Sign in** at <https://console.aws.amazon.com> with the account's root email (create an account there if you have none).
2. **Protect the root user.** Account menu (top right) -> **Security credentials** -> **Assign MFA device**. Use an authenticator app.
3. **Create a day-to-day admin and stop using root.** Either:
   - **IAM Identity Center** (recommended): search "IAM Identity Center" -> **Enable**, and choose to enable it **with AWS
     Organizations** (an account-only instance cannot give access to the AWS console). Then **Permission sets -> Create permission
     set -> Predefined -> AdministratorAccess**; **Users -> Add user** (you get an email to set a password and MFA); **AWS
     accounts** -> select your account -> **Assign users or groups** -> your user -> the AdministratorAccess permission set. Sign in
     through the access-portal URL it shows you.
   - or **IAM -> Users -> Create user**, attach **AdministratorAccess**, enable console access, then add MFA to that user too.
4. **Set a budget alarm.** **Billing and Cost Management -> Budgets -> Create budget -> Use a template -> Monthly cost budget**,
   amount e.g. $100, your email. You get mail at 85% and 100%, and when the forecast passes it.
5. **Pick one region** close to you and your operators (top-right selector, e.g. us-east-1) and stay in it for every step below.
6. **A domain name.** You need one (e.g. `sentinel.example.com`). Use one you own at any registrar, or **Route 53 -> Registered
   domains -> Register domain**. Caddy cannot get a certificate for a bare IP address.

---

## Part 1. EC2 (recommended)

### 1.1 A role so you can log in without SSH keys
**IAM -> Roles -> Create role** -> Trusted entity **AWS service**, use case **EC2** -> Next -> attach
`AmazonSSMManagedInstanceCore` -> name it `sentinel-ec2` -> **Create role**.

### 1.2 Launch the machine
**EC2 -> Instances -> Launch instances**:
- **Name:** `sentinel`
- **Application and OS Images:** **Ubuntu**, *Ubuntu Server 24.04 LTS*, 64-bit (x86)
- **Instance type:** `t3.large` (2 vCPU, 8 GiB; the embedding model runs on the CPU)
- **Key pair:** *Proceed without a key pair* (you will use Session Manager)
- **Network settings -> Edit:** create a security group `sentinel-sg` with inbound **HTTP (80)** and **HTTPS (443)** from
  *Anywhere*. Remove the SSH (22) rule. (80 is needed by Let's Encrypt and for the redirect to HTTPS.)
- **Configure storage:** root volume **30 GiB gp3**; **Add new volume** -> **10 GiB gp3** (the event log and identity file).
  Turn on **Encrypted** for both if the option is shown.
- **Advanced details -> IAM instance profile:** `sentinel-ec2`. Leave *Metadata version* at *V2 only*.
- **Launch instance.**

### 1.3 A fixed public address and DNS
- **EC2 -> Network & Security -> Elastic IPs -> Allocate Elastic IP address -> Allocate**, then **Actions -> Associate Elastic IP
  address** -> instance `sentinel` -> **Associate**. Note the address.
- At your DNS provider (or **Route 53 -> Hosted zones -> your domain -> Create record**): an **A** record `sentinel` ->
  that address, TTL 300.
- **Check:** on your computer `nslookup sentinel.example.com` prints the Elastic IP (can take a few minutes).

### 1.4 Connect and run the script
**EC2 -> Instances -> sentinel -> Connect -> Session Manager -> Connect** (if the button is greyed out, wait two minutes after
launch; the role must be attached). In the browser terminal (`tmux` keeps the script running if the tab closes or the session
times out; reconnect, then `sudo -i` and `tmux attach`):

```bash
sudo -i
tmux
lsblk                                        # the 10G disk with no MOUNTPOINTS and no partitions (often nvme1n1; the order can vary)
git clone https://github.com/Kminhas21/AirLock.git /opt/sentinel && cd /opt/sentinel
git checkout alpha                           # or a commit you have tested
deploy/aws/setup_ec2.sh --domain sentinel.example.com --data-device /dev/nvme1n1
```

It installs Docker, Compose and Caddy; checks that the data disk is a whole, unmounted, empty disk (it refuses anything else, such as
the root or `/boot` partition), formats it only if it has no filesystem yet and mounts it at `/var/lib/sentinel`; writes `.env` with
fresh secrets (the admin and agent tokens and the event-log key also go to `/root/sentinel-initial-tokens.txt`);
builds the image (about 2,000 tests run inside the build, so allow 15-30+ minutes on a t3.large; the image only exists if they
pass); waits for `/health` and prints its `status` (`ok`; `degraded` is a warning with the reason codes; `unavailable` stops the
script with them); checks that the backend sees each real client address behind Caddy; then configures Caddy and waits
for `https://sentinel.example.com/health`.

- **Check:** the script ends with `done` and `https://sentinel.example.com is up`. Warnings are printed as `setup: warning: ...`.
- **Copy all three secrets** from `/root/sentinel-initial-tokens.txt` into a password manager, then
  `rm /root/sentinel-initial-tokens.txt`. The event-log key (`SENTINEL_LOG_KEY`) is what lets you verify the audit log if this
  machine is lost; the snapshots below cover the data disk, not `/opt/sentinel/.env`. The secrets also stay in `/opt/sentinel/.env`
  (0600, root only), because the container needs them; deleting the tokens file only removes the extra copy.
- If the data disk is ever not mounted at boot, the container refuses to start (`/health` stops answering) rather than starting an
  empty audit log on the root disk: check `lsblk` and `mount -a`, then `docker compose up -d`.

If the build stops with `429 Too Many Requests` from `registry-1.docker.io`, Docker Hub is rate-limiting anonymous pulls from your
address: wait a few minutes and run the same command again (it is safe to re-run).

---

## Part 1 (alternative). Lightsail

Same script, a simpler console, flat pricing.
1. **Lightsail -> Create instance** -> your region -> **Linux/Unix** -> **OS Only -> Ubuntu 24.04 LTS** -> the **8 GB RAM** plan ->
   name `sentinel` -> **Create instance**.
2. **Storage -> Create disk** -> same availability zone, **8 GB** or more -> **Create**, then attach it to `sentinel`.
3. **Networking -> Create static IP** -> attach to `sentinel`. Point the DNS **A** record at it (as in 1.3).
4. Instance -> **Networking** tab -> IPv4 firewall: keep **HTTP 80**, **add HTTPS 443**; restrict **SSH 22** to
   *Lightsail browser SSH/RDP* only.
5. Instance -> **Connect using SSH** (browser), then the commands of 1.4 (`lsblk` shows the attached disk, e.g. `nvme1n1` or `xvdf`).
6. Instance -> **Snapshots** -> enable **Automatic snapshots**; for the disk, take manual snapshots under **Storage** (or check
   whether your console offers automatic ones for disks).

---

## Part 2. After the script

**Sign in.** Open `https://sentinel.example.com`, go to the **Inbox** tab, paste the admin token (operator `admin`, tenant `default`) and click **Sign in**.

**Check the sign-in lockout sees real addresses** (the script checks this automatically; this is the by-hand version): from your
phone, sign in with a wrong token 5 times; then sign in from your computer with the right one. It must work. If your computer is
locked out too, every user looks like one address: re-run the script and read its warnings.

**Add operators and agents** (each command prints a token once; the hub picks up the change without a restart: the next sign-in
uses the new file, and `revoke` / `rotate` also close the open connections of that credential within about 2 s, `docs/identity.md`):
```bash
cd /opt/sentinel
docker compose exec -w /app/server sentinel python -m identity_cli add-operator alice --tenant default --role approver --file /var/lib/sentinel/identity.json
docker compose exec -w /app/server sentinel python -m identity_cli add-agent my-laptop --tenant default --file /var/lib/sentinel/identity.json
```
Roles: `viewer`, `approver`, `admin`. More in `docs/identity.md` (tenants, server scopes, escalation webhooks).

**The demo agent (`wss://sentinel.example.com/ws`, Session tab) is behind the same sign-in.** It is reachable on the public
address, and if you give the container a model key (`OPENROUTER_API_KEY` / `OLLAMA_BASE_URL`) every run spends it, so only a
signed-in **approver or admin** may run it (sign in on the Inbox tab first; viewers and unauthenticated clients are refused, failed
attempts count toward the lockout above and are audited). Without a model key it can only run the cached replay.

**Connect an agent** (on the agent's own machine, not on AWS):
```bash
git clone https://github.com/Kminhas21/AirLock.git && cd AirLock && git checkout alpha
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-proxy.txt
```
In its `proxy.json` set `"backend": "wss://sentinel.example.com/proxy/ws"`, and give the proxy `SENTINEL_AGENT_TOKEN=<agent token>`
in its environment; the rest is `docs/RUNNING.md` section 3. **Check:** one write call shows a card in the Inbox.

**Backups.** EC2: **Volumes** -> select the 10 GiB volume -> **Tags** -> add `Backup` = `sentinel`. Then **EC2 -> Elastic Block
Store -> Lifecycle Manager -> Create lifecycle policy** -> *EBS snapshot policy*, target resource type **Volume**, tag
`Backup=sentinel`, every 24 hours, keep 14 -> **Create**. (If the wizard first asks for a *default* or *custom* policy, choose
**custom**, then *EBS snapshot policy*.)

**Verify the audit log** now and then (exit 0 = intact, 1 = tampering):
```bash
cd /opt/sentinel && docker compose exec -w /app/server sentinel python -m eventlog_cli verify /var/lib/sentinel/events.db
```

**Re-running the script** is safe (it keeps `.env`, the override, the disk and the data). It reloads Caddy only when the Caddyfile
changes (it replaces `/etc/caddy/Caddyfile` and keeps a `.bak` copy of one it did not write), because a reload of Ubuntu's Caddy (2.6) closes open WebSocket connections: connected proxies then reconnect.

**Update** to a newer tested commit (a restart denies calls that are waiting, so do it when the Inbox is empty):
```bash
cd /opt/sentinel && git fetch && git checkout <commit> && docker compose up -d --build
```

**Optional:** an uptime alarm: **CloudWatch -> Synthetics** or **Route 53 -> Health checks** on `https://sentinel.example.com/health`
with an email notification.

**Tear it all down** (stops all charges): terminate the instance, delete the 10 GiB volume if it was not deleted with it, release
the Elastic IP, delete the snapshots and the lifecycle policy, remove the DNS record.

## Troubleshooting
- *The script stops with "the Docker network sentinel_default exists with subnet ..."*: an earlier `docker compose up` created it
  without the pinned subnet: `docker compose down`, then re-run. The pinned subnet is `172.30.255.0/24`; if your VPC uses exactly that
  range, change `NET_SUBNET`/`NET_GATEWAY` at the top of the script before the first run.
- *Session Manager "Connect" is greyed out*: the role from 1.1 is not attached (**Actions -> Security -> Modify IAM role**), or the
  machine is still starting.
- *Browser says the certificate is invalid or the site does not load*: DNS does not point at this machine yet, or port 80/443 is
  closed; `journalctl -u caddy -n 50` on the machine says which.
- *Sign-in loops or "Disconnected"*: the address you opened is not exactly `SENTINEL_ALLOWED_ORIGINS` in `/opt/sentinel/.env`
  (`https://` and the same host name), see `docs/RUNNING.md` section 8.
- *`/health` says `"monitor":"rules"`*: the embedding model did not load, so auto-approvals are off; `docker compose logs sentinel`.
- *The container is `unhealthy` / `/health` answers 503 `"status":"unavailable"`*: the hub refuses every session; `reasons` says
  why (`event_log_unavailable`: usually `SENTINEL_LOG_KEY` in `/opt/sentinel/.env` no longer matches the log; `identity_unusable`:
  the identity file is broken). See `docs/RUNNING.md` section 8.
