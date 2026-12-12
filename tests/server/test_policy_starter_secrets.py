"""Secret files the starter must never auto-allow a read or a listing of (DECISIONS "D-NEXT path-confinement", review finding B12).

The starter's read allows match any path (`glob "*"`) and rely on the `ask-sensitive-*` needles. D33's two-form matching does not help a
RELATIVE value: `etc/passwd` is already in normal form, and the old needles were anchored (`/etc/passwd`, `/proc/`), so a relative spelling
(which a server whose base is `/` reads as /etc/passwd) was auto-allowed. Several common credential files had no needle at all. Every row
below must reach a human through every slot the starter allows (`path` of the read and list tools, an entry of `paths`), in absolute,
relative, `./`, `//` and mixed-case spellings. The confinement floor does not help here: the agent NAMED the file, so the kernel grants it."""
import os

import pytest

import policy as P

STARTER = os.path.join(os.path.dirname(__file__), "..", "..", "server", "policies", "starter.json")

SECRETS = [
    # system files, relative spellings included (B12)
    "/etc/passwd", "etc/passwd", "./etc/passwd", "../../etc/passwd", "etc//passwd", "/etc/shadow", "etc/shadow", "etc/gshadow",
    "/proc/1/environ", "proc/1/environ", "proc/self/environ", "./proc/self/cmdline", "proc/self/root/etc/hostname",
    # package / API credentials
    "/home/u/.pypirc", ".pypirc", "/home/u/.config/gh/hosts.yml", ".config/gh/hosts.yml", "/home/u/.vault-token", ".vault-token",
    "/home/u/.s3cfg", "/home/u/.boto", "/home/u/.config/gcloud/access_tokens.db", "/home/u/.azure/msal_token_cache.json",
    "/home/u/.kube/config", "/srv/kubeconfig", "/home/u/.yarnrc.yml", "/home/u/.config/containers/auth.json",
    "/home/u/.composer/auth.json", "/home/u/.terraformrc", "/infra/terraform.tfstate", "/infra/prod.tfstate.backup",
    "/home/u/.my.cnf", "/home/u/.mylogin.cnf", "/srv/www/.htpasswd", "/srv/gcp-service-account.json",
    # keys and stores
    "/srv/tls/server.key", "/srv/app.jks", "/srv/app.keystore", "/home/u/.local/share/keyrings/login.keyring",
    # shell and tool histories
    "/home/u/.zsh_history", "/home/u/.python_history", "/root/.psql_history", "/home/u/.mysql_history",
    # the hub's own identity file and initial tokens (docker/entrypoint.sh, deploy/aws/setup_ec2.sh)
    "/data/identity.json", "identity.json", "/root/sentinel-initial-tokens.txt",
    # review round: standard secrets the first needle set missed
    "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssl/private/x", "/etc/ssl/private/ssl-cert-snakeoil.key",
    "/home/u/client_secret.json", "/srv/secret.yaml", "/srv/.secret", "/home/u/token.json", "/srv/private_key.txt", "/srv/privkey.pem",
    "/srv/secret_key", "/srv/api_key.txt", "/home/u/_netrc", "/etc/master.passwd", "/etc/security/opasswd",
    "/home/u/.config/rclone/rclone.conf", "/root/.bundle/config", "/var/www/wp-config.php", "/home/u/.mozilla/firefox/x/logins.json",
    "/home/u/.bitcoin/wallet.dat", "secret.yaml", "etc/master.passwd",
    # existing families still asked
    "/home/u/.ssh/id_ed25519", ".ssh/id_rsa", ".env", "/p/.git/config", "/home/u/.netrc", "/home/u/.npmrc", "/home/u/.git-credentials",
]

SPELL = [lambda p: p, lambda p: p.upper(), lambda p: p.replace("/", "//"), lambda p: "./" + p if not p.startswith("/") else p]


@pytest.fixture(scope="module")
def pol():
    return P.load_policy(STARTER)


@pytest.mark.parametrize("secret", SECRETS)
def test_a_secret_path_is_never_auto_allowed_by_the_starter(pol, secret):
    for spell in SPELL:
        p = spell(secret)
        for tool, args in (("read_file", {"path": p}), ("read_text_file", {"path": p}), ("get_file_info", {"path": p}),
                           ("list_directory", {"path": p}), ("directory_tree", {"path": p}), ("search_files", {"path": p, "pattern": "*"}),
                           ("read_multiple_files", {"paths": ["/project/README.md", p]})):
            d = pol.evaluate_call("fs", tool, args, confinable=True)
            assert d.verdict != "allow", (tool, args, d)
            assert d.rule_id and d.rule_id.startswith("ask-sensitive"), (tool, args, d)


@pytest.mark.parametrize("ok", ["/project/README.md", "README.md", "src/main.py", "/project/docs/environment.md", "/project/src/tokenizer.py",
                                "/project/etc/notes.txt", "/proc", "/project/keys.md", "/project/monkey.py", "/home/u/process/x.txt"])
def test_ordinary_paths_stay_auto_allowed(pol, ok):
    d = pol.evaluate_call("fs", "read_file", {"path": ok}, confinable=True)
    if ok == "/proc":
        d = pol.evaluate_call("fs", "list_directory", {"path": ok}, confinable=True)
    assert d.verdict == "allow", (ok, d)
