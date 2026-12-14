"""deploy/aws/setup_ec2.sh, run for real against stand-in system commands.

Each test copies the script into a temporary "repository", puts stubs for docker, lsblk, blkid, mount, mountpoint, mkfs.ext4,
getent, curl, caddy, systemctl, chown, id and sleep first on PATH, and points the data directory, tokens file, fstab and Caddyfile
into the temporary directory (SENTINEL_SETUP_* overrides). No root, no Docker, nothing on the machine is touched. The stubs log
every call, so a test can assert what the script did (formatted a disk, mounted, reloaded Caddy) and, above all, what it refused
to do. The real end-to-end run (real Docker, real image, real network) was done by hand: see docs/DEPLOY_AWS.md "Status"."""
import ipaddress
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy/aws/setup_ec2.sh"
DOC = ROOT / "docs/DEPLOY_AWS.md"
TEXT = SCRIPT.read_text()
HEX48 = re.compile(r"^[0-9a-f]{48}$")

STUBS = {
    "id": 'echo 0',
    "sleep": 'exit 0',
    "chown": 'echo "chown $*" >> "$S/calls"',
    "caddy": 'exit "${STUB_CADDY_RC:-0}"',
    "findmnt": '[ -n "${STUB_MOUNTS:-}" ] && printf "%s\\n" "$STUB_MOUNTS" || exit 1',     # exit 1 = mounted nowhere
    "systemctl": 'echo "systemctl $*" >> "$S/calls"; exit 0',
    "getent": '[ -n "${STUB_DNS:-}" ] && echo "$STUB_DNS STREAM $2" || exit 2',
    "mkfs.ext4": 'echo "mkfs $*" >> "$S/calls"; echo ext4 > "$S/fstype"',
    "mount": 'echo "mount $*" >> "$S/calls"; touch "$S/mounted"',
    "mountpoint": '[ -f "$S/mounted" ] || [ "${STUB_MOUNTED:-0}" = 1 ]',
    "blkid": '''case "$*" in
  *TYPE*) cat "$S/fstype" 2>/dev/null || echo -n "${STUB_FSTYPE:-}";;
  *UUID*) echo "${STUB_UUID:-1111-2222}";;
esac''',
    "lsblk": '''case "$*" in
  *TYPE*) echo "${STUB_DISK_TYPE:-disk}";;
  *NAME*) echo disk0; [ -z "${STUB_CHILDREN:-}" ] || echo "$STUB_CHILDREN";;
esac''',
    "curl": '''case "$*" in
  *api/token*) echo tok;;
  *public-ipv4*) echo "${STUB_MYIP:-198.51.100.7}";;
  *https://*) exit "${STUB_HTTPS_RC:-0}";;
  *X-Forwarded-For:*127.0.0.1:8080/health*) for a in "$@"; do case "$a" in X-Forwarded-For:*) echo "${a#*: }" > "$S/xff";; esac; done;;
  *127.0.0.1:8080/health*) if [ -n "${STUB_HEALTH_BODY:-}" ]; then echo "$STUB_HEALTH_BODY"; else echo '{"status":"ok","reasons":[],"monitor":"action_sim"}'; fi;;
esac''',
    "docker": '''echo "docker $*" >> "$S/calls"
case "$*" in
  "compose version") exit 0;;
  "compose build"*) exit "${STUB_BUILD_RC:-0}";;
  "compose up"*) touch "$S/up"; exit 0;;
  "compose ps -q sentinel") echo cid123;;
  "compose logs --since"*) if [ "${STUB_XFF_OK:-1}" = 1 ] && [ -f "$S/xff" ]; then echo "INFO: $(cat "$S/xff"):0 - \"GET /health HTTP/1.1\" 200"; else echo 'INFO: 172.30.255.1:5 - "GET /health"'; fi;;
  "compose logs"*) echo 'a log';;
  "image inspect"*) exit 0;;
  network\\ inspect*Subnet*) if [ -f "$S/up" ]; then echo 172.30.255.0/24; elif [ -n "${STUB_NET_EXISTING:-}" ]; then echo "$STUB_NET_EXISTING"; else exit 1; fi;;
  network\\ inspect*Gateway*) echo 172.30.255.1;;
  inspect*Health*) echo "${STUB_HEALTH:-healthy}";;
  inspect*RestartCount*) echo "${STUB_RESTARTS:-0}";;
  inspect*Running*) echo true;;
esac''',
}


class Box:
    """A temporary repository plus stubbed system; .run(*args, **stub_env) runs the setup script in it."""

    def __init__(self, tmp: Path):
        self.repo, self.bin, self.state = tmp / "repo", tmp / "bin", tmp / "state"
        for d in (self.repo / "deploy/aws", self.bin, self.state):
            d.mkdir(parents=True)
        shutil.copy(SCRIPT, self.repo / "deploy/aws/setup_ec2.sh")
        for f in ("docker-compose.yml", ".env.example"):
            shutil.copy(ROOT / f, self.repo / f)
        for name, body in STUBS.items():
            p = self.bin / name
            p.write_text(f'#!/usr/bin/env bash\nS="{self.state}"\n{body}\n')
            p.chmod(0o755)
        self.data, self.tokens = tmp / "var-lib-sentinel", tmp / "root-tokens.txt"
        self.fstab, self.caddyfile = tmp / "fstab", tmp / "caddy/Caddyfile"
        self.fstab.write_text("LABEL=cloudimg-rootfs / ext4 defaults 0 1\n")

    def run(self, *args, **stub):
        env = {**{k: v for k, v in os.environ.items() if not k.startswith(("STUB_", "SENTINEL_"))},
               "PATH": f"{self.bin}:{os.environ['PATH']}", "SENTINEL_SETUP_DATA_DIR": str(self.data),
               "SENTINEL_SETUP_TOKENS_FILE": str(self.tokens), "SENTINEL_SETUP_FSTAB": str(self.fstab),
               "SENTINEL_SETUP_CADDYFILE": str(self.caddyfile), **stub}
        return subprocess.run(["bash", "deploy/aws/setup_ec2.sh", *args], cwd=self.repo, env=env,
                              capture_output=True, text=True, timeout=60)

    def calls(self):
        p = self.state / "calls"
        return p.read_text() if p.exists() else ""

    def env_file(self):
        return dict(l.split("=", 1) for l in (self.repo / ".env").read_text().splitlines() if l and not l.startswith("#"))


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def a_block_device():
    for p in sorted(Path("/dev").iterdir()):
        try:
            if stat.S_ISBLK(p.stat().st_mode):
                return str(p)
        except OSError:
            continue
    pytest.skip("no block device in /dev to stand in for the data disk")


LOCAL = ("--no-tls", "--skip-apt")


# --- the happy path, and a re-run ---------------------------------------------------------------------------------------

def test_a_local_run_creates_private_secrets_the_override_and_checks_the_forwarded_address(box):
    r = box.run(*LOCAL)
    assert r.returncode == 0, r.stderr + r.stdout
    env = box.env_file()
    for k in ("SENTINEL_BOOTSTRAP_ADMIN_TOKEN", "SENTINEL_BOOTSTRAP_AGENT_TOKEN", "SENTINEL_LOG_KEY"):
        assert HEX48.match(env[k]), k
    assert len({env["SENTINEL_BOOTSTRAP_ADMIN_TOKEN"], env["SENTINEL_BOOTSTRAP_AGENT_TOKEN"], env["SENTINEL_LOG_KEY"]}) == 3
    assert env["FORWARDED_ALLOW_IPS"] == "172.30.255.1" and env["SENTINEL_ALLOWED_ORIGINS"] == "http://127.0.0.1:8080"
    assert stat.S_IMODE((box.repo / ".env").stat().st_mode) == 0o600
    tokens = box.tokens.read_text()
    assert stat.S_IMODE(box.tokens.stat().st_mode) == 0o600
    for k in ("SENTINEL_BOOTSTRAP_ADMIN_TOKEN", "SENTINEL_BOOTSTRAP_AGENT_TOKEN", "SENTINEL_LOG_KEY"):
        assert env[k] in tokens and env[k] not in r.stdout + r.stderr     # in the 0600 file, never on the terminal
    override = (box.repo / "docker-compose.override.yml").read_text()
    assert f"source: {box.data}/data" in override and "create_host_path: false" in override and "subnet: 172.30.255.0/24" in override
    assert (box.data / "data").is_dir() and f"chown 10001:10001 {box.data}/data" in box.calls()
    assert "docker compose build" in box.calls() and "docker compose up -d --no-build" in box.calls()
    assert "forwarded client addresses are trusted from 172.30.255.1 (checked)" in r.stdout
    assert "the event log lives on the root disk" in r.stdout
    assert not list(box.repo.glob(".env.*")) or list(box.repo.glob(".env.*")) == [box.repo / ".env.example"]


def test_a_re_run_keeps_secrets_and_override_byte_for_byte(box):
    assert box.run(*LOCAL).returncode == 0
    env1, ov1 = (box.repo / ".env").read_bytes(), (box.repo / "docker-compose.override.yml").read_bytes()
    box.tokens.unlink()                                                   # the operator deleted it, as told
    r = box.run(*LOCAL)
    assert r.returncode == 0, r.stderr
    assert (box.repo / ".env").read_bytes() == env1 and (box.repo / "docker-compose.override.yml").read_bytes() == ov1
    assert ".env exists: keeping its secrets" in r.stdout and not box.tokens.exists()


def test_a_wrong_forwarded_value_from_an_old_env_is_corrected(box):
    shutil.copy(box.repo / ".env.example", box.repo / ".env")
    (box.repo / ".env").write_text((box.repo / ".env").read_text().replace("SENTINEL_BOOTSTRAP_ADMIN_TOKEN=", "SENTINEL_BOOTSTRAP_ADMIN_TOKEN=" + "a" * 48))
    assert box.run(*LOCAL).returncode == 0
    assert box.env_file()["FORWARDED_ALLOW_IPS"] == "172.30.255.1"


# --- secrets are never half-written ---------------------------------------------------------------------------------------

def test_a_failing_openssl_leaves_no_env_behind(box):
    (box.bin / "openssl").write_text("#!/bin/sh\nexit 1\n")
    (box.bin / "openssl").chmod(0o755)
    r = box.run(*LOCAL)
    assert r.returncode == 1 and "openssl failed to generate a secret" in r.stderr
    assert not (box.repo / ".env").exists() and not list(box.repo.glob(".env.??????")) and not box.tokens.exists()
    assert "docker compose up" not in box.calls()


def test_a_half_written_env_is_refused_not_kept(box):
    shutil.copy(box.repo / ".env.example", box.repo / ".env")         # empty secrets, as an interrupted older version left it
    r = box.run(*LOCAL)
    assert r.returncode == 1 and "looks half-written" in r.stderr
    assert "docker compose" not in box.calls().replace("docker compose version", "")


# --- the data disk --------------------------------------------------------------------------------------------------------

def test_an_empty_disk_is_formatted_mounted_and_listed_in_fstab_once(box):
    dev = a_block_device()
    r = box.run(*LOCAL, "--data-device", dev)
    assert r.returncode == 0, r.stderr + r.stdout
    calls = box.calls()
    assert f"mkfs -q -L sentinel-data {dev}" in calls and f"mount -t ext4 UUID=1111-2222 {box.data}" in calls
    line = f"UUID=1111-2222 {box.data} ext4 defaults,nofail,x-systemd.before=docker.service 0 2"
    assert box.fstab.read_text().count(line) == 1
    assert "the event log lives on the root disk" not in r.stdout
    r2 = box.run(*LOCAL, "--data-device", dev)                           # re-run: no second format, mount or fstab line
    assert r2.returncode == 0, r2.stderr
    assert box.calls().count("mkfs") == 1 and box.calls().count("mount -t") == 1 and box.fstab.read_text().count(line) == 1
    assert "already has a ext4 filesystem: keeping it" in r2.stdout


def test_a_disk_with_a_filesystem_is_never_formatted(box):
    r = box.run(*LOCAL, "--data-device", a_block_device(), STUB_FSTYPE="xfs")
    assert r.returncode == 0, r.stderr
    assert "mkfs" not in box.calls() and " xfs defaults,nofail" in box.fstab.read_text()


@pytest.mark.parametrize("stub, message", [
    ({"STUB_DISK_TYPE": "part"}, "is a part, not a whole disk"),               # /boot, the root partition, a by-uuid link to one
    ({"STUB_MOUNTS": "/boot"}, "is mounted at /boot"),
    ({"STUB_MOUNTS": "/"}, "is mounted at /"),
    ({"STUB_CHILDREN": "disk0p1"}, "has partitions"),
])
def test_a_disk_in_use_is_refused_before_anything_is_written(box, stub, message):
    r = box.run(*LOCAL, "--data-device", a_block_device(), **stub)
    assert r.returncode == 1 and message in r.stderr, r.stderr
    assert "mkfs" not in box.calls() and "mount" not in box.calls() and "chown" not in box.calls()
    assert box.fstab.read_text() == "LABEL=cloudimg-rootfs / ext4 defaults 0 1\n" and not (box.repo / ".env").exists()


def test_mounting_over_existing_data_is_refused(box):
    (box.data / "data").mkdir(parents=True)
    (box.data / "data" / "events.db").write_text("an earlier run's log")
    r = box.run(*LOCAL, "--data-device", a_block_device())
    assert r.returncode == 1 and "mounting over it would hide that data" in r.stderr
    assert "mount -t" not in box.calls()


def test_an_fstab_without_a_final_newline_gets_a_separate_line(box):
    box.fstab.write_text("LABEL=cloudimg-rootfs / ext4 defaults 0 1")
    assert box.run(*LOCAL, "--data-device", a_block_device()).returncode == 0
    lines = box.fstab.read_text().splitlines()
    assert lines[0] == "LABEL=cloudimg-rootfs / ext4 defaults 0 1" and lines[1].startswith("UUID=1111-2222 ")


def test_a_re_run_while_the_listed_data_disk_is_unmounted_stops_instead_of_using_the_root_disk(box):
    # after a reboot where the disk did not mount, a plain re-run must not create an empty audit log on the root disk
    box.fstab.write_text(box.fstab.read_text() + f"UUID=1111-2222 {box.data} ext4 defaults,nofail 0 2\n")
    r = box.run(*LOCAL)
    assert r.returncode == 1 and "is not mounted: run 'mount -a'" in r.stderr
    assert not (box.data / "data").exists() and "compose up" not in box.calls()


def test_a_disk_already_mounted_at_the_data_directory_is_accepted_on_a_re_run(box):
    r = box.run(*LOCAL, "--data-device", a_block_device(), STUB_FSTYPE="ext4", STUB_MOUNTS=str(box.data), STUB_MOUNTED="1")
    assert r.returncode == 0, r.stderr
    assert "mount -t" not in box.calls() and "mkfs" not in box.calls()


def test_a_different_disk_already_in_fstab_for_the_directory_is_refused(box):
    box.fstab.write_text(box.fstab.read_text() + f"UUID=9999-0000 {box.data} ext4 defaults 0 2\n")
    r = box.run(*LOCAL, "--data-device", a_block_device(), STUB_FSTYPE="ext4")
    assert r.returncode == 1 and "a different disk" in r.stderr and "mount -t" not in box.calls()


def test_the_container_never_gets_a_directory_that_exists_without_the_disk(box):
    # the bind source is a SUBdirectory created on the mounted disk, and Docker must not create it: an unmounted disk then
    # stops the start instead of silently starting a fresh identity file and event log on the root disk
    assert box.run(*LOCAL).returncode == 0
    override = (box.repo / "docker-compose.override.yml").read_text()
    assert re.search(r"source: \S+/data\n\s+target: /var/lib/sentinel\n\s+bind:\n\s+create_host_path: false", override)


# --- the container ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("stub, message", [
    ({"STUB_RESTARTS": "1", "STUB_HEALTH": "starting"}, "restarts: 1"),     # a crash loop never reports healthy
    ({"STUB_HEALTH": "unhealthy"}, "the container is unhealthy"),
])
def test_a_failing_container_is_reported_at_once_with_its_log(box, stub, message):
    r = box.run(*LOCAL, **stub)
    assert r.returncode == 1 and message in r.stderr and "docker compose logs --tail 30 sentinel" in box.calls()


UNAVAILABLE = '{"status":"unavailable","reasons":["event_log_unavailable"],"monitor":"action_sim","event_log":{"events":3,"keyed":true,"ok":false}}'
DEGRADED = '{"status":"degraded","reasons":["monitor_fallback","embedder_fallback"],"monitor":"rules","requested_monitor":"action_sim"}'


def test_an_unhealthy_container_says_why_from_health(box):
    # /health answers 503 "unavailable" (e.g. the event log does not verify under SENTINEL_LOG_KEY): the operator sees the reason
    r = box.run(*LOCAL, STUB_HEALTH="unhealthy", STUB_HEALTH_BODY=UNAVAILABLE)
    assert r.returncode == 1 and "the container is unhealthy" in r.stderr
    assert "unavailable" in r.stderr and "event_log_unavailable" in r.stderr and "docs/RUNNING.md" in r.stderr


def test_a_healthy_ok_hub_reports_status_ok(box):
    r = box.run(*LOCAL)
    assert r.returncode == 0, r.stderr
    assert "/health status: ok" in r.stdout and "WARNING" not in r.stdout.split("/health status")[1].split("\n")[0]


def test_a_degraded_hub_finishes_with_a_loud_warning_and_the_reasons(box):
    r = box.run(*LOCAL, STUB_HEALTH_BODY=DEGRADED)
    assert r.returncode == 0, r.stderr
    assert "/health status: degraded" in r.stdout and "monitor_fallback, embedder_fallback" in r.stdout
    assert "auto-approvals are off" in r.stdout


def test_an_unavailable_hub_is_never_reported_as_done_even_if_docker_said_healthy(box):
    # the HEALTHCHECK can lag by an interval: the script reads the status itself
    r = box.run(*LOCAL, STUB_HEALTH_BODY=UNAVAILABLE)
    assert r.returncode == 1 and "event_log_unavailable" in r.stderr and "== done" not in r.stdout


@pytest.mark.parametrize("rc, message", [("124", "took longer than 3600s"), ("1", "the build failed (exit 1")])
def test_build_failures_and_the_time_limit_have_their_own_message(box, rc, message):
    r = box.run(*LOCAL, STUB_BUILD_RC=rc)
    assert r.returncode == 1 and message in r.stderr and "compose up" not in box.calls()


def test_an_old_network_with_another_subnet_stops_with_the_fix(box):
    r = box.run(*LOCAL, STUB_NET_EXISTING="172.18.0.0/16")
    assert r.returncode == 1 and "docker compose down" in r.stderr and "compose up" not in box.calls()


def test_an_unconfirmed_forwarded_address_is_a_loud_warning(box):
    r = box.run(*LOCAL, STUB_XFF_OK="0")
    assert r.returncode == 0 and "could not confirm X-Forwarded-For" in r.stdout


def test_skip_build_uses_the_existing_image_and_never_builds(box):
    r = box.run(*LOCAL, "--skip-build")
    assert r.returncode == 0 and "compose build" not in box.calls() and "image inspect sentinel:local" in box.calls()


# --- Caddy -----------------------------------------------------------------------------------------------------------------

def test_a_domain_that_does_not_resolve_yet_still_finishes_with_caddy_started(box):
    r = box.run("--skip-apt", "--domain", "sentinel.example.com", STUB_HTTPS_RC="7")
    assert r.returncode == 0, r.stderr + r.stdout
    assert "sentinel.example.com does not resolve yet" in r.stdout and "== done" in r.stdout
    assert "systemctl reload caddy" in box.calls()
    assert "sentinel.example.com {" in box.caddyfile.read_text() and "reverse_proxy 127.0.0.1:8080" in box.caddyfile.read_text()
    assert box.env_file()["SENTINEL_ALLOWED_ORIGINS"] == "https://sentinel.example.com"


def test_a_caddyfile_caddy_rejects_stops_the_run(box):
    r = box.run("--skip-apt", "--domain", "sentinel.example.com", STUB_CADDY_RC="1")
    assert r.returncode == 1 and "Caddy rejected" in r.stderr and "systemctl reload caddy" not in box.calls()


def test_dns_pointing_elsewhere_is_named(box):
    r = box.run("--skip-apt", "--domain", "sentinel.example.com", STUB_DNS="203.0.113.5", STUB_MYIP="198.51.100.7")
    assert r.returncode == 0 and "resolves to 203.0.113.5, but this machine is 198.51.100.7" in r.stdout


def test_an_unchanged_caddyfile_is_not_reloaded_because_a_reload_drops_websockets(box):
    assert box.run("--skip-apt", "--domain", "sentinel.example.com", STUB_DNS="198.51.100.7").returncode == 0
    r = box.run("--skip-apt", "--domain", "sentinel.example.com", STUB_DNS="198.51.100.7")
    assert r.returncode == 0 and "Caddyfile unchanged" in r.stdout
    assert box.calls().count("systemctl reload caddy") == 1


# --- arguments ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("args, message", [
    ([], "--domain is required"),
    (["--domain"], "--domain needs a value"),
    (["--domain", "--no-tls"], "--domain needs a value"),
    (["--no-tls", "--data-device"], "--data-device needs a value"),
    (["--domain", "localhost"], "is not a host name"),
    (["--domain", "bad host.example.com"], "is not a host name"),
    (["--domain", "x.example.com;rm -rf /"], "is not a host name"),
    (["--domain", "sentinel.example.com", "--build-timeout", "soon"], "--build-timeout needs a number"),
    (["--domain", "sentinel.example.com", "--build-timeout", "0"], "--build-timeout needs a number"),
    (["--bogus"], "unknown option"),
])
def test_bad_arguments_stop_before_anything_is_touched(box, args, message):
    r = box.run(*args)
    assert r.returncode == 1 and message in r.stderr, (r.stdout, r.stderr)
    assert "==" not in r.stdout and box.calls() == ""


def test_help_lists_every_option_the_parser_accepts(box):
    r = box.run("--help")
    assert r.returncode == 0
    parsed = set(re.findall(r"^\s+(--[a-z-]+)\)", TEXT, re.M))
    assert parsed == {"--domain", "--data-device", "--no-tls", "--skip-apt", "--build-timeout", "--skip-build"}
    for opt in parsed:
        assert opt in r.stdout, opt


def test_trusted_forwarder_is_the_gateway_of_the_pinned_network():
    subnet = ipaddress.ip_network(re.search(r"^NET_SUBNET=(\S+)", TEXT, re.M).group(1))
    gateway = ipaddress.ip_address(re.search(r"^NET_GATEWAY=(\S+)", TEXT, re.M).group(1))
    assert gateway == next(subnet.hosts())          # Docker gives the first host address to the gateway


def test_every_slow_command_has_a_time_limit():
    def runs(line, cmd):          # the command itself, not a mention of it inside a quoted message
        i = line.find(cmd)
        return i >= 0 and not line.lstrip().startswith("#") and line[:i].count('"') % 2 == 0
    for cmd in ("apt-get update", "apt-get install", "docker compose build", "docker compose up"):
        lines = [l for l in TEXT.splitlines() if runs(l, cmd)]
        assert lines, cmd
        for line in lines:
            assert re.search(r"\btimeout\b", line), line
    for line in (l for l in TEXT.splitlines() if re.search(r"\bcurl -", l) and not l.lstrip().startswith("#")):
        assert re.search(r"\s-m \d", line), line


def test_the_guide_matches_the_script():
    doc = DOC.read_text()
    assert "deploy/aws/setup_ec2.sh --domain" in doc and "tmux" in doc
    for opt in re.findall(r"(--[a-z-]+)", "\n".join(l for l in doc.splitlines() if "setup_ec2.sh" in l)):
        assert f"{opt})" in TEXT, opt
    assert "/root/sentinel-initial-tokens.txt" in doc and "SENTINEL_LOG_KEY" in doc
