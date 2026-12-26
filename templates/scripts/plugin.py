from pathlib import Path
from typing import Any

import base64
import datetime
import hashlib
import hmac
import ipaddress
import makejinja
import re
import sys
import json


# Return the filename of a path without the j2 extension
def basename(value: str) -> str:
    return Path(value).stem


# Base64-encode a string
def b64encode(value: str) -> str:
    return base64.b64encode(value.encode('utf-8')).decode('utf-8')


# The `# enabled: …` / `# disabled: …` line rendered above each Kustomization
# patch in kubernetes/flux/cluster/ks.yaml. That comment is the only place a
# per-user repo says what this cluster turned on and why, and the people who
# read it are usually asking why something is missing -- so a label that says
# the opposite of the truth reads exactly like a measured fact.
#
# jgct#94: the template asked `position == 'enabled'` and let every other name
# fall through to "disabled (…pruned)", which announced claudecode-db -- the
# always-on explicit-memory database, position `app` -- as disabled and about
# to be pruned, three lines above its own `suspend: false`.
#
# Positions are a vocabulary, not a two-state switch. One of them names a
# directory that renders nothing, which is what makes Flux prune whatever the
# patch previously applied; the rest name a directory with resources in it.
# The distinction the comment is trying to state is EMPTY vs NOT, so classify
# on that and nothing else.
#
# 'nfs' and 'none' lived here until 2026-09-10, classifying the NFS pg_dump
# CronJob that ferry133/jg-base#82 (B) retired. They left with the directories
# they described (jg-base PR#88), in this same commit as their rows in the
# CASES table of scripts/check-ks-position-labels.py -- directories first,
# names after. Recorded in one line rather than deleted silently, because the
# next person adding a position will look for precedent on how one leaves.
EMPTY_POSITIONS = frozenset({'disabled'})
# 'netdev' (jgct#249): claude-code-im's third position, jg-base's im/netdev
# overlay -- im/enabled plus the netdev-mcp sidecar, so it renders resources.
LIVE_POSITIONS = frozenset({'enabled', 'app', 'netdev'})

DISABLED_LABEL = 'disabled (empty path, so anything previously applied is pruned)'


# Label one position for that comment. Unknown positions ABORT the render.
def ks_position_label(position: str) -> str:
    if position in EMPTY_POSITIONS:
        return DISABLED_LABEL
    if position in LIVE_POSITIONS:
        return 'enabled'
    # Deliberately fatal rather than a guess. makejinja runs with
    # `undefined = "chainable"`, so anything the template cannot resolve
    # renders as an empty string without a word of warning -- a lookup table
    # living in the .j2 would meet a newly added position by labelling it
    # silently, which is this very bug with a different trigger. Raising here
    # stops `task configure` (measured: plugin.py's auth0_config() raises the
    # same way and makejinja exits 1), so whoever adds a position is told to
    # say which kind it is instead of finding out from a wrong comment later.
    raise KeyError(
        f"Unknown Kustomization position {position!r}: it is in neither "
        f"EMPTY_POSITIONS {sorted(EMPTY_POSITIONS)} nor LIVE_POSITIONS "
        f"{sorted(LIVE_POSITIONS)} in templates/scripts/plugin.py. The caller "
        f"is either ks.yaml.j2 or the CASES table in "
        f"scripts/check-ks-position-labels.py, and which one it is decides "
        f"the fix -- so read this in both directions before editing. ADDING a "
        f"position: classify it here, EMPTY if ./<basepath>/{position}/ "
        f"renders no resources (the comment then says Flux prunes what was "
        f"applied), LIVE if it renders any. RETIRING one: you have removed it "
        f"here and its CASES row is still asking for it -- delete that row "
        f"too. Do not put the name back to make this stop. Guessing either "
        f"way is what jgct#94 was.")


# Return the nth host in a CIDR range
def nthhost(value: str, query: int) -> str:
    try:
        network = ipaddress.ip_network(value, strict=False)
        if 0 <= query < network.num_addresses:
            return str(network[query])
    except ValueError:
        pass
    return False


# Return the age public or private key from age.key
def age_key(key_type: str, file_path: str = 'age.key') -> str:
    try:
        with open(file_path, 'r') as file:
            file_content = file.read().strip()
        if key_type == 'public':
            key_match = re.search(r"# public key: (age1[\w]+)", file_content)
            if not key_match:
                raise ValueError("Could not find public key in the age key file.")
            return key_match.group(1)
        elif key_type == 'private':
            key_match = re.search(r"(AGE-SECRET-KEY-[\w]+)", file_content)
            if not key_match:
                raise ValueError("Could not find private key in the age key file.")
            return key_match.group(1)
        else:
            raise ValueError("Invalid key type. Use 'public' or 'private'.")
    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: {file_path}")
    except Exception as e:
        raise RuntimeError(f"Unexpected error while processing {file_path}: {e}")


# Return cloudflare tunnel fields from cloudflare-tunnel.json
def cloudflare_tunnel_id(file_path: str = 'cloudflare-tunnel.json') -> str:
    try:
        with open(file_path, 'r') as file:
            data = json.load(file)
        tunnel_id = data.get("TunnelID")
        if tunnel_id is None:
            raise KeyError(f"Missing 'TunnelID' key in {file_path}")
        return tunnel_id

    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: {file_path}")
    except json.JSONDecodeError:
        raise ValueError(f"Could not decode JSON file: {file_path}")
    except KeyError as e:
        raise KeyError(f"Error in JSON structure: {e}")
    except Exception as e:
        raise RuntimeError(f"Unexpected error while processing {file_path}: {e}")


# Return cloudflare tunnel fields from cloudflare-tunnel.json in TUNNEL_TOKEN format
def cloudflare_tunnel_secret(file_path: str = 'cloudflare-tunnel.json') -> str:
    try:
        with open(file_path, 'r') as file:
            data = json.load(file)
        transformed_data = {
            "a": data["AccountTag"],
            "t": data["TunnelID"],
            "s": data["TunnelSecret"]
        }
        json_string = json.dumps(transformed_data, separators=(',', ':'))
        return base64.b64encode(json_string.encode('utf-8')).decode('utf-8')

    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: {file_path}")
    except json.JSONDecodeError:
        raise ValueError(f"Could not decode JSON file: {file_path}")
    except KeyError as e:
        raise KeyError(f"Missing key in JSON file {file_path}: {e}")
    except Exception as e:
        raise RuntimeError(f"Unexpected error while processing {file_path}: {e}")


# Return the GitHub deploy key from github-deploy.key
def github_deploy_key(file_path: str = 'github-deploy.key') -> str:
    try:
        with open(file_path, 'r') as file:
            return file.read().strip()
    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: {file_path}")
    except Exception as e:
        raise RuntimeError(f"Unexpected error while reading {file_path}: {e}")


# A tenant's key material, from the git-ignored `tenants/` directory the
# provisioning skill writes (jgct#214 task 3.4; `.gitignore` `/tenants*/`,
# task 3.5). The file names ARE the contract with that skill:
#   tenants/<name>.age.key     the tenant's age identity (design D2)
#   tenants/<name>.deploy.key  read-only deploy key Flux pulls with
#   tenants/<name>.write.key   kind: agent only — im's write deploy key (D5)
# The shape check catches the likeliest mistake, a public half under the
# private name, without ever putting the content into the message.
TENANT_KEY_FILES = {
    'age': ('{}.age.key', 'AGE-SECRET-KEY-'),
    'deploy': ('{}.deploy.key', 'PRIVATE KEY-----'),
    'write': ('{}.write.key', 'PRIVATE KEY-----'),
}


def tenant_key(name: str, kind: str, directory: str = 'tenants') -> str:
    pattern, marker = TENANT_KEY_FILES[kind]
    path = Path(directory) / pattern.format(name)
    if not path.is_file():
        raise FileNotFoundError(
            f"{path} not found: app_repos[{name}] needs its {kind} key there. "
            f"The tenant provisioning skill (fleet-ops) writes it; this "
            f"directory is git-ignored and travels in the escrow bundle.")
    text = path.read_text().strip()
    if marker not in text:
        raise ValueError(
            f"{path} does not look like a private {kind} key (no "
            f"{marker!r} line) — a public half under the private name?")
    return text


# Apps that graduated from extras to base. Dates and reasons are in the
# comment above the extras loop in ks.yaml.j2.
EXTRAS_NOW_BASE = ['claudecode/claude-code', 'monitoring/daily-check',
                   'storage/local-path-provisioner', 'default/echo']


# This cluster's read-only deploy key for jg-extras (jgct#217), git-ignored in
# the cluster repo directory and carried by the escrow bundle like the others.
# Refuses a missing file or a public half under the private name, and never
# puts the content in a message.
def extras_deploy_key(file_path: str = 'jg-extras.deploy.key') -> str:
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(
            f"{file_path} not found: this cluster lists extras, which come from "
            f"the private repo ferry133/jg-extras. Generate a read-only deploy "
            f"key here (ssh-keygen -t ed25519 -N '' -f {file_path}), register "
            f"{file_path}.pub on ferry133/jg-extras, then re-run.")
    text = path.read_text().strip()
    if 'PRIVATE KEY-----' not in text:
        raise ValueError(
            f"{file_path} does not look like a private SSH key (no "
            f"'PRIVATE KEY-----' line) — a public half under the private name?")
    return text


# The im/netdev position of claude-code-im (jgct#249, the jgct half of
# ferry133/jg-base#222): im plus the netdev-mcp sidecar, which reads this
# cluster's UniFi console. jg-base's contract is in
# kubernetes/apps/base/claudecode/claude-code/im/netdev/netdev-mcp.yaml: three
# optional Secrets in `claudecode` (unifi-reader: ca.crt + reader, two lines;
# unifi-operator: operator, two lines; im-fac-ticket: token) and four
# cluster-secrets values.
#
# Two groups, and each is all-or-nothing:
#   reader  unifi_controller_url + unifi_ca_cert + unifi_reader_user +
#           unifi_reader_password (a View Only local account, jgct#261)
#   writer  unifi_operator_user + unifi_operator_password +
#           im_fac_ticket_repo + im_fac_ticket_token + netdev_outside_probes
# The server registers write tools only when every writer input is usable, so
# a half-set writer is safe on the cluster -- but it renders a cluster.yaml
# that reads as "operator on" while the tools are absent, and the startup line
# that would say why is in a pod log nobody reads at render time. So a half-set
# is refused here, before any file is written, naming the missing FIELDS and
# never a value.
#
# The recorded console is what selects the path: no separate on/off switch,
# because two fields for one fact diverge (base_repo_dir's reasoning).
NETDEV_READER = ('unifi_controller_url', 'unifi_ca_cert', 'unifi_reader_user',
                 'unifi_reader_password')
NETDEV_WRITER = ('unifi_operator_user', 'unifi_operator_password',
                 'im_fac_ticket_repo', 'im_fac_ticket_token',
                 'netdev_outside_probes')


def netdev_config(data: dict) -> None:
    def present(f):
        return bool(data.get(f))

    reader = [f for f in NETDEV_READER if present(f)]
    writer = [f for f in NETDEV_WRITER if present(f)]
    data['netdev_enabled'] = bool(reader)
    data['netdev_writer'] = bool(writer)
    if not reader and not writer:
        return
    if writer and not reader:
        raise KeyError(
            f"cluster.yaml sets {', '.join(writer)} but no UniFi console "
            f"({', '.join(NETDEV_READER)}). The write release is an addition to "
            "the reader, not a substitute for it -- record the console first.")
    if len(reader) != len(NETDEV_READER):
        missing = [f for f in NETDEV_READER if f not in reader]
        raise KeyError(
            f"cluster.yaml records a UniFi console but is missing "
            f"{', '.join(missing)}. All four are needed for the netdev-mcp "
            "reader: the URL, the console's certificate (or its CA) as PEM, "
            "and the user and password of a View Only local account on the "
            "console (not an API key: the console has no read-only one).")
    if writer and len(writer) != len(NETDEV_WRITER):
        missing = [f for f in NETDEV_WRITER if f not in writer]
        raise KeyError(
            f"cluster.yaml sets part of the netdev-mcp write release "
            f"({', '.join(writer)}) and is missing {', '.join(missing)}. "
            "Set all five, or none for a reader-only cluster. A half-set "
            "renders a cluster that reads as 'operator on' while the server "
            "registers no write tool.")
    if not data['claudecode_auth0_enabled']:
        # im/disabled has no im for the sidecar to join. Ignoring the console
        # would be a field that renders nothing and says nothing.
        raise KeyError(
            "cluster.yaml records a UniFi console but claudecode_auth0 is "
            "false, so the base im is on its empty im/disabled path and there "
            "is no pod for the netdev-mcp sidecar to run in. Remove the unifi_* "
            "fields, or turn the base im on.")
    # Shapes the server would refuse, caught here. Messages name the field and
    # what is wrong with it, never the value: several of these are credentials.
    if '-----BEGIN CERTIFICATE-----' not in data['unifi_ca_cert']:
        raise ValueError(
            "unifi_ca_cert has no '-----BEGIN CERTIFICATE-----' line: it must "
            "be the console's certificate or its CA, as PEM.")
    single = ['unifi_reader_user', 'unifi_reader_password']
    if writer:
        single += ['unifi_operator_user', 'unifi_operator_password',
                   'im_fac_ticket_token']
    multi = [f for f in single if '\n' in str(data[f]).strip()]
    if multi:
        raise ValueError(
            f"{', '.join(multi)} span more than one line; each is a single "
            "value. (unifi-reader's and unifi-operator's files are user and "
            "password on two lines, and the template builds each from its two "
            "fields.)")
    if writer:
        probes = data['netdev_outside_probes']
        if len(probes) != 3 or len(set(probes)) != 3:
            raise ValueError(
                "netdev_outside_probes must name exactly three DIFFERENT "
                f"targets (got {len(probes)}, {len(set(probes))} distinct): the "
                "server checks outside reachability on three paths before "
                "and after a write.")


# The base im's Home Assistant MCP connection (jgct#237, fleet-ops
# im-home-automation; jg-base#221/#232). jg-base reads two things: HA_MCP_URL
# from cluster-secrets (empty = unset, nothing registered) and Secret
# `ha-im-token` (key `token`) in claudecode, mounted optional on the app
# container.
#
# The URL is derived, never typed: under ferry133's ruling on jgct#245 (A) im
# reaches a tenant's API only through the tenant's own HTTPRoute, so it is
# https://<ha_app>.<tenant>.<domain>/api/mcp -- the hostname the tenant
# hostname policy admits and the gateway certificate covers (jg-base#229).
# `ha_app` on the app_repos entry names the HA app's label; it is the one fact
# the template cannot see, because the vendor writes the HTTPRoute.
#
# Rendered only with ha_im_token. The token is minted inside HA after HA runs
# (fleet-ops skill `ha-im-credential`), so the first render of a cluster with
# an HA tenant has none, and the URL stays empty until it does -- the order
# "deploy HA, then mint the token" is the only one that works, and it must not
# be refused (the claim on jgct#237).
#
# The jg-extras HA extra gets no URL: it has no tenant HTTPRoute, and whether
# it gets a public route or none is not ruled yet (k8scc-c7 on jgct#237,
# 2026-10-26 20:04). A token with only the extra is therefore refused rather
# than rendered into a Secret nothing would read.
def ha_mcp_config(data: dict) -> None:
    ha = [r for r in (data.get('app_repos') or []) if r.get('ha_app')]
    data['ha_mcp_url'] = ''
    token = data.get('ha_im_token')
    if not token:
        return
    if '\n' in str(token).strip():
        raise ValueError("ha_im_token spans more than one line; it is a single "
                         "long-lived access token.")
    # The default/home-assistant extra (jg-extras) serves HTTPRoute
    # `ha.${SECRET_DOMAIN}` on envoy-internal, the same gateway a tenant's
    # route uses; ferry133 ruled 2026-10-27 that it gets MCP too (jgct#237).
    extra = 'default/home-assistant' in (data.get('extras') or [])
    if not ha and not extra:
        raise KeyError(
            "ha_im_token is set but neither an app_repos entry declares ha_app "
            "nor is the default/home-assistant extra listed, so there is no Home "
            "Assistant URL for im to use the token against. Declare ha_app on "
            "the tenant that runs HA, list the extra, or remove the token.")
    if len(ha) + extra > 1:
        raise KeyError(
            "im takes one Home Assistant, and this cluster has "
            + ", ".join([f"app_repos entry {r['name']} (ha_app)" for r in ha]
                        + (["the default/home-assistant extra"] if extra else []))
            + ". Keep exactly one of them.")
    data['ha_mcp_url'] = (f"https://{ha[0]['ha_app']}.{ha[0]['name']}."
                          f"{data['cloudflare_domain']}/api/mcp" if ha else
                          f"https://ha.{data['cloudflare_domain']}/api/mcp")


# Registry pull credentials (jgct#272; first use jg-extras#23). cluster.yaml
# `registry_pull_secrets` is a list of {name, registry, username, token,
# namespaces}; each renders one kubernetes.io/dockerconfigjson Secret `name`
# per namespace into kubernetes/registry-pull, applied by Kustomization
# registry-pull-secrets. The workload side (imagePullSecrets) is not rendered
# here: it lives with the manifest that needs the image.
#
# The JSON is built here, not in the template: `auth` is base64 of
# `username:token`, and Jinja has no filter for it. Refusals name the entry by
# its position and `name`, never by username or token.
def registry_pull_config(data: dict) -> None:
    import base64
    import json
    data['registry_pull_rendered'] = []
    seen = set()
    for i, entry in enumerate(data.get('registry_pull_secrets') or []):
        name = str(entry.get('name') or '')
        where = f"registry_pull_secrets[{i}] ({name or 'no name'})"
        registry = str(entry.get('registry') or '')
        username = str(entry.get('username') or '')
        token = str(entry.get('token') or '')
        namespaces = entry.get('namespaces') or []
        if not (name and registry and username and token and namespaces):
            raise KeyError(
                f"{where} needs name, registry, username, token and at least "
                "one namespace.")
        if '/' in registry or registry != registry.strip():
            raise ValueError(
                f"{where}: registry is the host a pull is addressed to "
                "(ghcr.io), with no scheme and no path.")
        if token != token.strip() or len(token.split()) != 1:
            raise ValueError(
                f"{where}: token must be one token with no whitespace around "
                "or inside it.")
        if username != username.strip() or ':' in username or len(username.split()) != 1:
            raise ValueError(
                f"{where}: username must be one word without a colon (the "
                "registry reads `username:token`).")
        auth = base64.b64encode(f"{username}:{token}".encode()).decode()
        config = json.dumps(
            {"auths": {registry: {"username": username, "password": token,
                                  "auth": auth}}},
            separators=(',', ':'))
        for ns in namespaces:
            if (name, ns) in seen:
                raise KeyError(
                    f"{where}: Secret {name} in namespace {ns} is declared "
                    "twice. One Secret holds one credential; give the second "
                    "another name.")
            seen.add((name, ns))
            data['registry_pull_rendered'].append(
                {'name': name, 'namespace': str(ns), 'dockerconfigjson': config})


# im's chamber identity (jgct#263; jg-base#248, sub-change im-chamber-identity;
# fleet-ops agent-delegation-envelope). ferry133 approved the design on
# 2026-11-22 ("照這四點做"):
#
#   1. one field, chamber_mode: off | observe | deliver, default off. off renders
#      byte-identically to before this field existed. observe/deliver add
#      `components: [../chamber]` to claude-code-im and CHAMBER_MODE to
#      cluster-secrets -- connecting and delivering are two decisions, and a
#      three-valued field states both.
#   2. the login credential: chamber_token and chamber_url in cluster.yaml,
#      rendered into Secret im-chamber (keys token, url) in claudecode and
#      applied by its own Kustomization, the ha-im-token path. jg-base only
#      references that Secret by name, optional (its design D2). fleet-ops fills
#      the two fields from `chamber-members mint`. A mode other than off WITHOUT
#      them still renders: the bridge idles and says so, and im keeps serving.
#   3. SESSION_KEEP is NOT tied to this field.
#   4. im/disabled (claudecode_auth0 false) with a mode other than off is
#      refused here: jg-base's component copies app's image pin by replacement,
#      im/disabled has no app, so the build fails and claude-code-im is never
#      pruned (measured twice, jgct#263). The template also never writes
#      `components` on the disabled position (check-chamber-render.py).
#
# Two refusals beyond the four, both of the "a field that renders nothing and
# says nothing" kind this file already refuses for netdev: credentials with
# chamber_mode off, and one of the two credentials without the other. Messages
# name fields, never values.
CHAMBER_MODES = ('off', 'observe', 'deliver')
CHAMBER_CREDENTIALS = ('chamber_token', 'chamber_url')


# Keeping im's session up (jgct#276). jcom and jg-jiahd turned SESSION_KEEP on
# by hand on 2026-11-25 (ferry133: "6. set it") with a patch written into the
# rendered ks.yaml, which the next `task configure` drops without a word.
#
# The field renders ONE key into cluster-secrets and nothing into ks.yaml:
# jg-base's im reads SESSION_KEEP: "${IM_SESSION_KEEP:=}", the way it reads
# IM_APPS_REPO and HA_MCP_URL. A patch on claude-code-im would be the other
# way to say it, and it has a measured trap (fleet-ops-02, jgct#276): written
# as a strategic merge, `spec.patches` replaces the Kustomization's whole
# list and the HelmRelease-strategy patch is gone.
#
# Not derived from chamber_mode: point 3 of the chamber design above. A
# cluster in deliver without this still works, for as long as someone has the
# terminal open.
#
# true on im/disabled is refused for this file's usual reason: it would render
# a key nothing reads, and say nothing.
def im_session_keep_config(data: dict) -> None:
    keep = data.get('im_session_keep', False)
    if not isinstance(keep, bool):
        raise ValueError("im_session_keep must be true or false.")
    data['im_session_keep'] = keep
    if keep and not data['claudecode_auth0_enabled']:
        raise KeyError(
            "im_session_keep is true but claudecode_auth0 is false, so the base "
            "im is on its empty im/disabled path: there is no session to keep. "
            "Remove im_session_keep, or turn the base im on.")


def chamber_config(data: dict) -> None:
    mode = data.get('chamber_mode') or 'off'
    if mode not in CHAMBER_MODES:
        raise ValueError(
            f"chamber_mode must be one of {', '.join(CHAMBER_MODES)}.")
    data['chamber_mode'] = mode
    data['chamber_enabled'] = mode != 'off'
    creds = [f for f in CHAMBER_CREDENTIALS if data.get(f)]
    data['chamber_secret'] = False
    if not data['chamber_enabled']:
        if creds:
            raise KeyError(
                f"cluster.yaml sets {', '.join(creds)} but chamber_mode is off, "
                "so nothing would mount the Secret. Set chamber_mode to observe "
                "or deliver, or remove the credential.")
        return
    if not data['claudecode_auth0_enabled']:
        raise KeyError(
            f"chamber_mode is {mode} but claudecode_auth0 is false, so the base "
            "im is on its empty im/disabled path: there is no im for the "
            "chamber bridge to join, and jg-base's chamber component cannot "
            "build without im's app container (the build fails and the im is "
            "never pruned). Set chamber_mode to off, or turn the base im on.")
    if creds and len(creds) != len(CHAMBER_CREDENTIALS):
        missing = [f for f in CHAMBER_CREDENTIALS if f not in creds]
        raise KeyError(
            f"cluster.yaml sets {', '.join(creds)} and is missing "
            f"{', '.join(missing)}. Secret im-chamber carries both; set both "
            "(from chamber-members mint), or neither for a bridge that idles.")
    if not creds:
        return
    multi = [f for f in CHAMBER_CREDENTIALS if '\n' in str(data[f]).strip()]
    if multi:
        raise ValueError(
            f"{', '.join(multi)} span more than one line; each is a single value.")
    if not str(data['chamber_url']).strip().startswith('https://'):
        raise ValueError(
            "chamber_url must start with https:// -- it is the chamber "
            "server's public address.")
    data['chamber_secret'] = True


# The chamber-sign account's credential (jg-extras#32; ferry133 had this started
# on 2026-12-07). jg-extras' chamber/chamber-sign-notify runs
# as that account and reads Secret chamber-sign-notify (key token) in namespace
# chamber, mounted optional. One field, chamber_sign_token, renders that Secret
# and its own Kustomization; absent renders nothing.
#
# The value is an existing credential, never a fresh one: `chamber-members
# mint` replaces the account's password, and the signing app on the phone
# signs in as that account with a password (fleet-ops-b5, 2026-12-07).
#
# Refused, the "a field that renders nothing and says nothing" kind: the token
# without chamber/chamber in extras (the namespace and the Kustomization this
# one depends on would not exist) or without chamber/chamber-sign-notify
# (nothing would mount it). The extra WITHOUT the token is allowed: its pod
# runs and its log says the credential is missing, as im's bridge does.
CHAMBER_SIGN_EXTRAS = ('chamber/chamber', 'chamber/chamber-sign-notify')


def chamber_sign_config(data: dict) -> None:
    data['chamber_sign_secret'] = False
    if not data.get('chamber_sign_token'):
        return
    extras = data.get('extras') or []
    missing = [e for e in CHAMBER_SIGN_EXTRAS if e not in extras]
    if missing:
        raise KeyError(
            f"cluster.yaml sets chamber_sign_token but extras does not list "
            f"{', '.join(missing)}, so nothing would run or mount it. Add "
            f"{', '.join(missing)} to extras, or remove the credential.")
    if '\n' in str(data['chamber_sign_token']).strip():
        raise ValueError("chamber_sign_token spans more than one line; it is a single value.")
    data['chamber_sign_secret'] = True


# jg-extras' rakazo/rakazo and hindsight/hindsight (jg-extras#34). Their
# generated secrets are DERIVED from age.key, like claudecode_postgres_password
# (jgct#85): HMAC-SHA256 of the age private key over a labelled cluster name,
# hex. Derived rather than generated so it is stable across `task configure`
# and recoverable from the escrowed age.key; hex because two of them are
# interpolated into postgres:// URLs.
#
# ⚠️ Derived from age.key means a rotated age.key changes every one of them:
# ENCRYPTION_KEY changing makes everything rakazo stored unreadable, and the
# two PostgreSQL owner passwords are read only at initdb. Each therefore has a
# cluster.yaml override, and the age.key rotation procedure must pin the
# current values there FIRST. An override is the same shape as a derived value
# (64 lowercase hex) -- so a pin of the old value always fits, and nothing
# that would need URL-encoding can reach the URLs.
#
# Refused, the "a field that renders nothing and says nothing" kind: any
# rakazo_* / hindsight_* field set while its extra is not listed.
RAKAZO_EXTRA = 'rakazo/rakazo'
HINDSIGHT_EXTRA = 'hindsight/hindsight'
RAKAZO_DERIVED = ('postgres_password', 'app_db_password', 'encryption_key',
                  'better_auth_secret', 'screen_proxy_secret', 'owner_password')
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def derived_hex(label: str, cluster_name: str, file_path: str = 'age.key') -> str:
    key = age_key('private', file_path)
    return hmac.new(key.encode('utf-8'), f"{label}:{cluster_name}".encode('utf-8'),
                    hashlib.sha256).hexdigest()


def _pinned_or_derived(data: dict, field: str, label: str) -> str:
    value = data.get(field)
    if value is None or value == '':
        return derived_hex(label, data['cluster_name'])
    if not HEX64.match(str(value)):
        # The value is never echoed: these are credentials.
        raise ValueError(
            f"{field} is set but is not 64 lowercase hex characters. It pins a "
            f"value this template would otherwise derive from age.key, so it "
            f"has that value's shape (openssl rand -hex 32 makes a new one).")
    return str(value)


# rakazo's public route behind an Auth0 gate (jg-extras#41). Off unless
# cluster.yaml says `rakazo_external: true`; listing the extra alone never puts
# it on the internet. When on, the gate's four Auth0 values default to the
# cluster's own claude-code customer tenant (claudecode_auth0_* and
# claudecode_allowed_emails -- ferry133 chose sharing that app for jg-jiahd,
# 2026-12-10) and each can be pinned with rakazo_*. The cookie secret is
# derived from age.key under its own label, so it never equals the
# claude-code instances' cookie.
#
# Refused: a rakazo_auth0_* / rakazo_allowed_emails pin while the route is off
# (it would render nothing and say nothing), and a route that is on with any
# of the four still empty after the fallback (an empty issuer or allowlist is
# a gate that either fails to start or admits nobody -- better at render time).
RAKAZO_EXTERNAL_FIELDS = (
    ('auth0_domain', 'claudecode_auth0_domain'),
    ('auth0_client_id', 'claudecode_auth0_client_id'),
    ('auth0_client_secret', 'claudecode_auth0_client_secret'),
    ('allowed_emails', 'claudecode_allowed_emails'),
)


#
# rakazo_external_gate: false (jg-extras#44) keeps the public route and drops
# the gate: state `open`, Rakazo's own login only. The mobile app cannot pass
# the Auth0 gate (its server probe gets a login redirect, not JSON). Default
# is the gate. Refused: rakazo_external_gate set while the route is off, and
# a gate pin while the gate is off -- both would render nothing.
def rakazo_external_config(data: dict) -> None:
    external = data.get('rakazo_external') is True
    gate = data.get('rakazo_external_gate')
    on = external and gate is not False
    data['rakazo_external_state'] = 'on' if on else ('open' if external else 'off')
    pins = [f'rakazo_{f}' for f, _ in RAKAZO_EXTERNAL_FIELDS
            if data.get(f'rakazo_{f}') not in (None, '')]
    if not external and gate is not None:
        raise KeyError(
            "cluster.yaml sets rakazo_external_gate but rakazo_external is not "
            "true, so there is no public route for it to gate or ungate. Set "
            "rakazo_external: true, or remove it.")
    if not on:
        if pins and external:
            raise KeyError(
                f"cluster.yaml sets {', '.join(pins)} but rakazo_external_gate is "
                f"false, so the login gate that reads them is not deployed and "
                f"they would render nothing. Remove them, or drop "
                f"rakazo_external_gate: false.")
        if pins:
            raise KeyError(
                f"cluster.yaml sets {', '.join(pins)} but rakazo_external is not "
                f"true, so the public route that reads them is off and they "
                f"would render nothing. Set rakazo_external: true, or remove them.")
        return
    missing = []
    for field, fallback in RAKAZO_EXTERNAL_FIELDS:
        value = data.get(f'rakazo_{field}') or data.get(fallback)
        if value in (None, ''):
            missing.append(f'rakazo_{field} (or {fallback})')
        data[f'rakazo_{field}'] = value
    if missing:
        raise KeyError(
            "rakazo_external is true but the login gate has no value for: "
            + ", ".join(missing) + ". Set them, or leave rakazo_external off.")
    key = age_key('private')
    digest = hmac.new(key.encode('utf-8'),
                      f"rakazo-oauth2-cookie:{data['cluster_name']}".encode('utf-8'),
                      hashlib.sha256).digest()
    data['rakazo_oauth2_cookie_secret'] = base64.urlsafe_b64encode(digest).decode('utf-8')


def rakazo_config(data: dict) -> None:
    extras = data.get('extras') or []
    rakazo = RAKAZO_EXTRA in extras
    hindsight = HINDSIGHT_EXTRA in extras
    stray = [k for k in sorted(data) if
             (k.startswith('rakazo_') and not rakazo) or
             (k.startswith('hindsight_') and not hindsight)]
    stray = [k for k in stray if data.get(k) not in (None, '')]
    if stray:
        raise KeyError(
            f"cluster.yaml sets {', '.join(stray)} but extras does not list "
            f"the extra that reads it ({RAKAZO_EXTRA} / {HINDSIGHT_EXTRA}), so "
            f"it would render nothing. Add the extra, or remove the field.")
    data['rakazo_enabled'] = rakazo
    data['hindsight_enabled'] = hindsight
    if rakazo:
        for name in RAKAZO_DERIVED:
            data[f'rakazo_{name}'] = _pinned_or_derived(
                data, f'rakazo_{name}', f'rakazo-{name.replace("_", "-")}')
        # Both halves of the Hindsight wiring follow one switch (jg-extras#34).
        data['rakazo_hindsight'] = 'on' if hindsight else 'off'
        rakazo_external_config(data)
    if hindsight:
        data['hindsight_postgres_password'] = _pinned_or_derived(
            data, 'hindsight_postgres_password', 'hindsight-postgres-password')


# Return the Flux / GitHub push token from github-push-token.txt
def github_push_token(file_path: str = 'github-push-token.txt') -> str:
    try:
        with open(file_path, 'r') as file:
            return file.read().strip()
    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: {file_path}")
    except Exception as e:
        raise RuntimeError(f"Unexpected error while reading {file_path}: {e}")


# Return a claude-code Auth0 application's fields from auth0.json
#
# ⚠️ This is the SHARED-tenant path and it is now opt-in. Reading it is gated on
# `claudecode_auth0_shared` in cluster.yaml; see the caller.
#
# The paragraph that used to be here said "every cluster fronts claude-code with
# the same Auth0 application". That was true when it was written and was
# overturned on 2026-08-25 — `fleet-ops docs/operations/provision-customer-cluster.md`
# Step 2: *this cluster gets its own Auth0 tenant*. The code kept implementing
# the old design for eight days, and `#64` is what that cost: three clusters
# shared one tenant, the runbook's own assertion passed over it, and it took
# ferry133 asking "are these the customer's values?" to find out.
#
# A local file rather than cluster.yaml fields because this template repo is
# public: a client secret does not belong in a public repo even per-cluster.
# Same idiom as cloudflare-tunnel.json — gitignored, read at render time, never
# committed.
#
# Missing here is a hard stop, not an empty default: OIDC mode gives ttyd no
# fallback (it binds loopback), so a cluster rendered with a blank client
# secret deploys a terminal nobody can reach.
def auth0_config(file_path: str = 'auth0.json') -> dict[str, str]:
    try:
        with open(file_path, 'r') as file:
            data = json.load(file)
    except FileNotFoundError:
        raise FileNotFoundError(
            f"File not found: {file_path} — since 2026-09-06 (jgct#84) this is "
            f"the FACTORY Auth0 tenant's file and it gates the base im, the "
            f"factory's support agent that jg-base ships on every cluster. It "
            f"is required whenever claudecode_auth0 is on (the factory supplies "
            f"it at provisioning; it stays gitignored). A cluster that will not "
            f"have an Auth0-gated terminal sets `claudecode_auth0: false` and "
            f"supplies ttyd_credential instead.")
    except json.JSONDecodeError:
        raise ValueError(f"Could not decode JSON file: {file_path}")

    # allowed_emails counts among the required keys since jgct#84: it IS the
    # base im's door. A file with the three OIDC values and no list renders a
    # gate that admits nobody, and an unreachable rescue terminal is
    # indistinguishable from a broken cluster.
    missing = [k for k in ('domain', 'client_id', 'client_secret',
                           'allowed_emails')
               if not data.get(k)]
    if missing:
        raise KeyError(
            f"Missing or empty in {file_path}: {', '.join(missing)}. This file "
            f"is the factory Auth0 tenant that gates the base im (jgct#84); "
            f"allowed_emails is the login allowlist and an empty one locks "
            f"everyone out of the cluster's rescue terminal.")
    return data


# Derive oauth2-proxy's cookie secret from the cluster's own age key
#
# Derived rather than generated so it is stable: a fresh random value on every
# render would sign every session out at each `task configure` and rewrite the
# encrypted secret for no reason. Derived rather than shared so a cookie minted
# for one cluster cannot be replayed at another — jg-jiahd and jgtest were
# hand-copied the same value, which is the mistake this closes.
#
# 32 bytes, base64url — the one length oauth2-proxy accepts besides 16 and 24.
def oauth2_cookie_secret(cluster_name: str, file_path: str = 'age.key') -> str:
    key = age_key('private', file_path)
    digest = hmac.new(key.encode('utf-8'),
                      f"claudecode-oauth2-cookie:{cluster_name}".encode('utf-8'),
                      hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode('utf-8')


def claudecode_postgres_password(cluster_name: str,
                                 file_path: str = 'age.key') -> str:
    """Derive the explicit-memory PostgreSQL password, like the oauth2 cookie
    secret: HMAC of age.key over a labelled cluster name (jgct#85).

    Hex output, NOT base64url: this value is interpolated into a DATABASE_URL,
    and hex (0-9a-f) has no character that would need percent-encoding there.
    base64url's `-`/`_`/`=` are a trap waiting for a URL parser."""
    key = age_key('private', file_path)
    digest = hmac.new(key.encode('utf-8'),
                      f"claudecode-postgres:{cluster_name}".encode('utf-8'),
                      hashlib.sha256).digest()
    return digest.hex()


# Return a list of files in the talos patches directory
def talos_patches(value: str) -> list[str]:
    path = Path(f'templates/config/talos/patches/{value}')
    if not path.is_dir():
        return []
    return [str(f) for f in sorted(path.glob('*.yaml.j2')) if f.is_file()]



# The one place the default instance list is written. `claude_instances` and
# `claude_code_always_on` both default to it, and the Jinja template no longer
# carries a `default(...)` of its own -- three copies of ['im'] is how they
# drifted apart (jg-cluster-template#57).
#
# [] since 2026-09-06: the default `im` instance ships from jg-base
# (kubernetes/apps/base/claudecode/claude-code/im/), switched on per cluster
# by the claude-code-im patch in flux/cluster/ks.yaml.j2. This template now
# renders EXTRA instances only, and "im" in claude_instances is refused below
# -- it would fight the base HelmRelease over the same object name.
DEFAULT_CLAUDE_INSTANCES = []


# Defaults for one `app_repos` entry's ResourceQuota (fleet-ops root
# `standalone-app-repos`, design D4). Strings: they are written into the
# ResourceQuota verbatim.
APP_REPO_QUOTA_DEFAULTS = {'cpu': '4', 'memory': '8Gi', 'pods': 50}

# `grants.devices` (ferry133/jg-base#188): the device classes jg-base's
# generic-device-plugin advertises, each as the extended resource
# `devic.es/<class>` (kube-system/generic-device-plugin/enabled/daemonset.yaml,
# its `--device` args). A class named here that jg-base does not ship would
# render a quota for a resource no node ever has: the pod stays Pending with
# nothing saying why. Refused here, not in the schema, so the refusal can list
# what exists.
DEVICE_CLASSES = ('serial',)


# `grants.l2` (ferry133/jg-base#187, jgct#240). jg-base ships Multus + macvlan
# behind the `multus` switch and admits a pod's secondary network only in a
# namespace labelled `jg.tenant-l2: granted`, naming a NAD in its own namespace.
# This renders those NADs: one per address in the tenant's `l2_network` range,
# static IPAM, because host-local IPAM keeps its allocations per NODE and two
# nodes would hand out the same LAN address. One NAD per address makes the
# address the thing a pod asks for, so a collision is two pods naming the same
# NAD rather than two allocators disagreeing.
#
# Capped: every address is an object in the tenant namespace, and a range wide
# enough to need more is a different design (a cluster-wide allocator).
L2_MAX_ADDRESSES = 16
# lan-address-probe scans this window of the node's /24, from the top, for the
# appliance's LoadBalancer addresses (jg-base network/lan-address/app,
# SCAN_FROM / SCAN_TO, not overridden anywhere). An l2 address inside it is one
# the probe can take for envoy whenever the tenant pod happens to be down.
L2_APPLIANCE_PROBE_WINDOW = (200, 254)


def _l2_nad_name(addr: Any) -> str:
    return 'lan-' + str(addr).replace('.', '-')


def _tenant_l2(data: dict[str, Any], repo: dict[str, Any], pool: list,
               pool_text: str, claimed: list) -> None:
    """Refuse an `l2_network` that would collide with something on the LAN the
    render can see, and fill `repo['l2_nads']` for the template."""
    name = repo['name']
    l2 = repo.get('l2_network')
    if l2 is None:
        raise KeyError(
            f"app_repos[{name}].grants.l2 is set without l2_network. The pod's "
            f"LAN address comes from that range; there is no default for an "
            f"address on someone else's LAN.")
    start = ipaddress.ip_address(l2['start'])
    stop = ipaddress.ip_address(l2['stop'])
    span = f"{start}-{stop}"
    if stop < start:
        raise KeyError(f"app_repos[{name}].l2_network {span}: stop is below start.")
    size = int(stop) - int(start) + 1
    if size > L2_MAX_ADDRESSES:
        raise KeyError(
            f"app_repos[{name}].l2_network {span} holds {size} addresses; at most "
            f"{L2_MAX_ADDRESSES} (one NetworkAttachmentDefinition each).")
    node_net = ipaddress.ip_network(str(data.get('node_cidr')), strict=False)
    if start not in node_net or stop not in node_net:
        raise KeyError(
            f"app_repos[{name}].l2_network {span} is not inside node_cidr "
            f"{node_net}. macvlan puts the pod on the node's own LAN segment.")
    if start in (node_net.network_address, node_net.broadcast_address) or \
            stop in (node_net.network_address, node_net.broadcast_address):
        raise KeyError(
            f"app_repos[{name}].l2_network {span} includes the network or "
            f"broadcast address of {node_net}.")
    gw = ipaddress.ip_address(data['node_default_gateway'])
    if start <= gw <= stop:
        raise KeyError(
            f"app_repos[{name}].l2_network {span} includes node_default_gateway {gw}.")
    for node in data.get('nodes') or []:
        addr = ipaddress.ip_address(node['address'])
        if start <= addr <= stop:
            raise KeyError(
                f"app_repos[{name}].l2_network {span} includes node "
                f"{node.get('name', addr)} ({addr}).")
    if data.get('deployment_profile') == 'appliance':
        lo, hi = L2_APPLIANCE_PROBE_WINDOW
        prefix = int(start) & ~0xFF
        window = (ipaddress.ip_address(prefix + lo), ipaddress.ip_address(prefix + hi))
        if start <= window[1] and window[0] <= stop:
            raise KeyError(
                f"app_repos[{name}].l2_network {span} overlaps {window[0]}-{window[1]}, "
                f"where lan-address-probe looks for this appliance's LoadBalancer "
                f"addresses. It would take an l2 address whenever the tenant pod "
                f"is down. Choose addresses below .{lo}.")
    for lo, hi in pool:
        if start <= hi and lo <= stop:
            raise KeyError(
                f"app_repos[{name}].l2_network {span} overlaps lb_pool_blocks "
                f"({pool_text}). Cilium would announce the same address the pod "
                f"answers ARP for.")
    for lo, hi, other in claimed:
        if start <= hi and lo <= stop:
            raise KeyError(
                f"app_repos[{name}].l2_network {span} overlaps {other} {lo}-{hi}.")
    claimed.append((start, stop, f"app_repos[{name}].l2_network"))
    repo['l2_nads'] = [
        {'name': _l2_nad_name(ipaddress.ip_address(int(start) + i)),
         'address': f"{ipaddress.ip_address(int(start) + i)}/{node_net.prefixlen}"}
        for i in range(size)]


def lan_routed_cidrs(data: dict[str, Any]) -> list[str]:
    """The customer LAN's OTHER subnets, which every tenant NAD routes back to
    through node_default_gateway (jgct#240, ferry133 chose explicit routes).

    Without them a client on another subnet reaches the pod and never gets an
    answer: the reply leaves through the pod's default route on eth0 (Cilium),
    not through net1. Measured on jg-jcc2 2026-10-26 (jg-base#187
    issuecomment-6404527846; the route fixed it, jgct#240
    issuecomment-6404752339).

    Required, with no default, as soon as any tenant holds grants.l2: whether a
    subnet was left out depends on the router's tables, which nothing in the
    render or the cluster can read. An explicit `[]` is the way to say "this
    LAN has one subnet", so the omission is always a decision someone wrote.
    """
    if 'lan_routed_cidrs' not in data:
        raise KeyError(
            "lan_routed_cidrs is not set, and an app_repos entry holds grants.l2. "
            "List every other subnet the customer's router connects to this LAN "
            "(for example a separate Wi-Fi or office segment), or [] if there is "
            "none. A subnet left out cannot reach the tenant's pods, and nothing "
            "reports it.")
    node_net = ipaddress.ip_network(str(data.get('node_cidr')), strict=False)
    gw = ipaddress.ip_address(data['node_default_gateway'])
    if gw not in node_net:
        raise KeyError(
            f"node_default_gateway {gw} is outside node_cidr {node_net}; the "
            f"tenant NAD routes through it from the node's segment.")
    seen: list[Any] = []
    for cidr in data['lan_routed_cidrs']:
        try:
            net = ipaddress.ip_network(cidr, strict=True)
        except ValueError as e:
            raise KeyError(f"lan_routed_cidrs entry {cidr!r}: {e}.") from None
        if net.overlaps(node_net):
            raise KeyError(
                f"lan_routed_cidrs entry {net} overlaps node_cidr {node_net}; the "
                f"node's own segment is reached directly, not through a route.")
        for other in seen:
            if net.overlaps(other):
                raise KeyError(f"lan_routed_cidrs entries {other} and {net} overlap.")
        seen.append(net)
    return [str(n) for n in seen]


def _block_range(block: dict[str, str]) -> tuple[Any, Any]:
    """First and last address of one Cilium pool block ({cidr} or {start, stop})."""
    if 'cidr' in block:
        net = ipaddress.ip_network(block['cidr'], strict=False)
        return net[0], net[-1]
    return ipaddress.ip_address(block['start']), ipaddress.ip_address(block['stop'])


def _fmt_block(block: dict[str, str]) -> str:
    return block['cidr'] if 'cidr' in block else f"{block['start']}-{block['stop']}"


def app_repos(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Fill each `app_repos` entry's defaults, derive its PSA level, and refuse
    the declarations that would render a broken or unsafe tenant.

    Mutates the entries in place and returns the list. Reads `lb_pool_blocks`,
    so it must run after that is set.
    """
    repos = data.get('app_repos') or []
    pool = [_block_range(b) for b in json.loads(data['lb_pool_blocks'])]
    pool_text = ', '.join(_fmt_block(b) for b in json.loads(data['lb_pool_blocks']))
    claimed: list[tuple[Any, Any, str]] = []
    for repo in repos:
        name = repo['name']
        repo.setdefault('branch', 'main')
        repo.setdefault('namespaces', [name])
        quota = repo.setdefault('quota', {})
        for key, value in APP_REPO_QUOTA_DEFAULTS.items():
            quota.setdefault(key, value)
        grants = repo.setdefault('grants', {})
        grants.setdefault('lan_ip', 0)

        devices = grants.setdefault('devices', {})
        unknown = sorted(set(devices) - set(DEVICE_CLASSES))
        if unknown:
            raise KeyError(
                f"app_repos[{name}].grants.devices names {', '.join(unknown)}, which "
                f"jg-base's device plugin does not advertise (it has: "
                f"{', '.join(DEVICE_CLASSES)}). A quota for it would admit a pod "
                f"no node can ever run.")
        # Every class gets a quota line, 0 where not granted: a second fence
        # behind jg-base's tenant-device-requests policy, on a different
        # premise (the quota counts resources; the policy reads a label).
        repo['device_quota'] = {c: devices.get(c, 0) for c in DEVICE_CLASSES}

        # The level is a consequence of the grants, never an input (design
        # D9): the schema has no field for it, so nothing in cluster.yaml can
        # disagree with what is rendered here.
        if grants.get('host_network'):
            repo['psa_level'] = 'privileged'
        elif grants.get('baseline'):
            repo['psa_level'] = 'baseline'
        else:
            repo['psa_level'] = 'restricted'

        if grants.get('l2'):
            _tenant_l2(data, repo, pool, pool_text, claimed)
        elif 'l2_network' in repo:
            raise KeyError(
                f"app_repos[{name}].l2_network is set but grants.l2 is not. "
                f"Nothing would render from it.")

        if not grants['lan_ip']:
            continue
        # An appliance's shared pool is discovered at runtime by
        # lan-address-probe (lb_pool_blocks is empty there, see above), so
        # there is nothing to prove this range disjoint from — and an overlap
        # is the failure that reports nothing.
        if data.get('deployment_profile') == 'appliance':
            raise KeyError(
                f"app_repos[{name}].grants.lan_ip is {grants['lan_ip']} on an "
                f"appliance. Its LoadBalancer pool is discovered at runtime, so "
                f"render time cannot prove lan_ip_range disjoint from it, and an "
                f"overlapping pool fails silently (PoolConflict). Not supported "
                f"on appliances.")
        rng = repo['lan_ip_range']
        start = ipaddress.ip_address(rng['start'])
        stop = ipaddress.ip_address(rng['stop'])
        if stop < start:
            raise KeyError(
                f"app_repos[{name}].lan_ip_range {start}-{stop}: stop is below start.")
        size = int(stop) - int(start) + 1
        if size < grants['lan_ip']:
            raise KeyError(
                f"app_repos[{name}].lan_ip_range {start}-{stop} holds {size} "
                f"address(es) but grants.lan_ip is {grants['lan_ip']}; the quota "
                f"would allow Services the pool can never address.")
        # Disjoint from the shared pool. Cilium reports an overlap as
        # PoolConflict and the narrower pool never allocates, with no other
        # symptom — 2026-08-12 (jg-base networks.yaml) and jgct#10.
        for lo, hi in pool:
            if start <= hi and lo <= stop:
                raise KeyError(
                    f"app_repos[{name}].lan_ip_range {start}-{stop} overlaps "
                    f"lb_pool_blocks ({pool_text}). Overlapping Cilium pools "
                    f"report PoolConflict and the narrower one never allocates. "
                    f"Choose addresses outside the shared pool; a cluster still "
                    f"on the whole node_cidr pool must first declare its "
                    f"LoadBalancer addresses so the pool narrows.")
        # And from every other tenant's pool, for the same reason.
        for lo, hi, other in claimed:
            if start <= hi and lo <= stop:
                raise KeyError(
                    f"app_repos[{name}].lan_ip_range {start}-{stop} overlaps "
                    f"{other} {lo}-{hi}.")
        claimed.append((start, stop, f"app_repos[{name}].lan_ip_range"))
    if any(r['grants'].get('l2') for r in repos):
        data['lan_routed_cidrs'] = lan_routed_cidrs(data)
        routes = [{'dst': c, 'gw': data['node_default_gateway']}
                  for c in data['lan_routed_cidrs']]
        # The CNI config is a JSON string inside YAML. Built here, not in the
        # template, so it is json.dumps output and never hand-quoted; the
        # template wraps it in single quotes, which compact JSON cannot contain.
        #
        # A conflist with `sbr` after macvlan (jgct#244): a macvlan child
        # cannot reach its own parent, so with net1's subnet route in the main
        # table the kubelet's probe replies to the node address went out net1
        # and were lost -- every network probe failed. sbr moves net1's routes,
        # the lan_routed ones included, into a table used only for source
        # <address>; the main table keeps the eth0 default alone.
        for repo in repos:
            for nad in repo.get('l2_nads', []):
                nad['config'] = json.dumps({
                    'cniVersion': '0.3.1', 'name': nad['name'],
                    'plugins': [
                        {'type': 'macvlan',
                         'master': repo['l2_network']['interface'], 'mode': 'bridge',
                         'ipam': {'type': 'static',
                                  'addresses': [{'address': nad['address']}],
                                  'routes': routes}},
                        {'type': 'sbr'}]}, separators=(',', ':'))
    return repos


class Plugin(makejinja.plugin.Plugin):
    def __init__(self, data: dict[str, Any]):
        self._data = data


    def data(self) -> makejinja.plugin.Data:
        data = self._data

        # Omni SA key expiries (ferry133/fleet-ops#11). jg-base's daily-check
        # row 24 reads each key's expiry from an annotation on the workload that
        # holds it, because that check reads no Secrets. The recorded date is
        # therefore the only thing it can see: a key rendered without one would
        # expire unwatched, and a date rendered without a key would report on a
        # key this cluster does not hold. Both are refused here -- the one place
        # that sees the key and the date together. The messages name fields,
        # never values: these fields sit next to credentials.
        # factory_github_token joined them for ferry133/jg-base#99: same
        # shape, worse timing. An expired Omni key breaks a diagnostic tool;
        # an expired PAT breaks provisioning halfway through creating a
        # customer's repo. It is also the weakest of the three to revoke —
        # a fine-grained PAT has no key id — which is why daily-check row 25
        # says that in its own output.
        for key_field in ('talos_mcp_sa_key', 'factory_omni_sa_key',
                          'factory_github_token'):
            exp_field = f'{key_field}_expires'
            exp = data.get(exp_field)
            # makejinja loads cluster.yaml with yaml.safe_load_all, which reads
            # an unquoted 2027-07-30 as a datetime.date (measured). Normalise it
            # here so every consumer gets the string the check parses.
            if isinstance(exp, datetime.date) and not isinstance(exp, datetime.datetime):
                exp = data[exp_field] = exp.isoformat()
            has_key, has_exp = bool(data.get(key_field)), bool(exp)
            if has_key and not has_exp:
                raise KeyError(
                    f"{key_field} is set but {exp_field} is not. Record the "
                    "key's expiry next to it (YYYY-MM-DD: the expiry picked when "
                    "the service account was created; fleet-ops "
                    "docs/operations/handover-inventory.md records it). jg-base's "
                    "daily-check row 24 reads that date and cannot see the key "
                    "itself, so a key without one would expire unwatched "
                    "(ferry133/fleet-ops#11).")
            if has_exp and not has_key:
                raise KeyError(
                    f"{exp_field} is set but {key_field} is not. A date with no "
                    "key would have daily-check report an expiry for a key this "
                    "cluster does not hold. Drop the date, or set the key.")
            if has_exp and not re.fullmatch(r'\d{4}-\d{2}-\d{2}', str(exp)):
                raise ValueError(
                    f"{exp_field} must be YYYY-MM-DD, got {str(exp)!r}. "
                    "daily-check refuses any other shape and would report this "
                    "key's expiry as unknown every day.")

        # Set default values for optional fields.
        # These must match the defaults documented in cluster.sample.yaml —
        # a documented default the code does not apply is a defect.
        # `.1` of node_cidr is an ASSUMPTION about someone else's LAN, not a
        # measurement, and `#49` measured every one of the twelve cluster.yaml
        # on the operator's machine relying on it. It is right here because
        # ferry133's LANs are `.1` — which is also why nothing has caught it:
        # the assumed value and the true one are the same string, so every test
        # this lab can run passes either way. A customer on `.254` (common)
        # gets `task configure` success, `cue vet` pass, a cluster that boots,
        # and no route off the LAN.
        #
        # It stays a default rather than becoming required: making it required
        # would stop `task configure` in all twelve repos to catch a value that
        # is, on this fleet, correct — and a guard that fires on correct input
        # gets switched off. What changes is that the assumption stops being
        # silent. `scripts/delivery-check.py gateway` measures the real default
        # route and compares; the notice below marks the render log on the one
        # path where this value reaches a machine.
        assumed_gateway = 'node_default_gateway' not in data
        data.setdefault('node_default_gateway', nthhost(data.get('node_cidr'), 1))
        if assumed_gateway and data.get('provisioning_path') == 'talos':
            # Only this path. On the Omni path `nodes` is empty, so the routes
            # block in talconfig.yaml.j2 never renders, the global Talos
            # patches are not applied, and NODE_DEFAULT_GATEWAY has no reader
            # in jg-base at all (measured 2026-08-30: 0 files, against 17 for
            # NAS_SERVER as a positive control). Announcing there would be a
            # warning about a value nothing consumes.
            print(
                f"NOTE: node_default_gateway is assumed, not measured — "
                f"{data['node_default_gateway']} is .1 of {data.get('node_cidr')}. "
                f"It becomes every node's default route and nameserver. "
                f"Verify with: scripts/delivery-check.py gateway --node <addr>",
                file=sys.stderr,
            )
        # 2026-08-27: the LAN's router, not Cloudflare. Measured on jg-jiahd
        # (Omni path, no Talos patches applied) that the nodes were already on
        # `10.9.9.1` via DHCP while this file rendered `1.1.1.1` -- so the old
        # default was, on half the fleet, a statement about a file nobody
        # applies. On the other half (patches applied, e.g. jcom) it was real,
        # and it is what stopped those nodes from resolving internal names at
        # all: a node on `1.1.1.1` asks Cloudflare, which does not serve the
        # RFC1918 answer (deployment-profiles D29), so `internal.<domain>`
        # is NXDOMAIN from anything running on that node -- including the `im`
        # rescue terminal.
        #
        # Single entry, deliberately. A public fallback was considered and
        # rejected by ferry133 the same day: `all(is_private)` below would then
        # derive `public` and switch check 18 back off, and CoreDNS's forward
        # plugin selects among multiple upstreams at random by default
        # (coredns.io/plugins/forward: "The default is `random`."), so internal
        # names would resolve on roughly half of all queries with the failures
        # cached. Intermittent is worse than absent. The cost of one entry is
        # stated plainly: if the router's resolver dies the nodes lose name
        # resolution -- but so does every other client on that LAN, and the
        # cluster's upstream is gone with it.
        #
        # The address must do BOTH jobs, ordinary recursion and forwarding the
        # cluster domain -- which is why it is the router and not the shared LAN
        # address (`docs/operations/router-dns.md` in fleet-ops). Pointing this
        # at k8s-gateway makes node name resolution depend on the cluster it is
        # meant to bring up.
        data.setdefault('node_dns_servers', [data['node_default_gateway']])
        # Whether the nodes resolve names the way a LAN client does — read
        # AFTER the default above, because the default is what the nodes get.
        #
        # daily-check probes `internal.<domain>` through the node's ordinary
        # resolution path. That probe is only meaningful where that path is the
        # LAN's: nameservers pinned to a public resolver cannot see what a LAN
        # client sees, and Cloudflare will not serve the RFC1918 answer at all
        # (deployment-profiles D29), so the probe would fail every morning on a
        # cluster whose LAN is perfectly healthy. That is the same defect the
        # probe exists to replace, one layer down.
        #
        # Derived, never declared. Asking the operator "how did you wire the
        # router" would store a second copy of a fact that lives in the router,
        # and when the two disagree the check does not go quiet — it makes a
        # confident wrong claim and withholds the dead-man ping.
        #
        # This used to read `node_dns_servers` BEFORE the default and call unset
        # "LAN", on the reasoning that unset means the nodes take DNS from DHCP
        # like every other client on that LAN. That reasoning skipped the very
        # next line: the default is applied unconditionally and
        # talos/patches/global/machine-network.yaml.j2 writes it into every
        # machine config. Measured 2026-08-23 in four rendered repos --
        # jg-jiahd, jcom, jg-janncotcc, jgt-talos-accept -- all four pin
        # `nameservers: [1.1.1.1, 1.0.0.1]`, and not one cluster.yaml in the
        # fleet sets node_dns_servers. So the branch that said "LAN" described
        # no cluster that exists, and the sibling test case immediately below it
        # asserted the opposite answer for the identical machine config.
        #
        # Reading the effective value is also the only spelling that cannot go
        # stale: whatever the default becomes, this says what the nodes got.
        #
        # Consequence, restated 2026-08-27 when the default above changed.
        # It used to read: with the shipping default every cluster derives
        # `public`, so check 18 reports "not measured" rather than probing.
        # That was true and it was the honest answer, but it made "nothing
        # watches the router" the fleet-wide default.
        #
        # With the default now the LAN router, a cluster that declares nothing
        # derives `lan` and check 18 probes. Two things follow, and neither is
        # automatic:
        #
        #   - Re-rendering is what moves a cluster, not this commit. A cluster
        #     that has not run `task configure` since keeps whatever its
        #     `cluster-secrets` already holds.
        #   - On the Omni path no Talos patch is applied, so the nodes take DHCP
        #     DNS regardless of what this file says. There the change corrects
        #     the *declaration* to match what the nodes were already doing; it
        #     does not change resolution. On a patched path (talhelper) it does
        #     change resolution, and the node must be re-applied for it to take
        #     effect.
        #
        # Deriving from the effective value is still the only spelling that
        # cannot go stale, and it is now right for both paths rather than
        # understating one of them.
        data['node_dns_path'] = 'lan' if all(
            ipaddress.ip_address(s).is_private
            for s in data['node_dns_servers']) else 'public'
        # Where the shared base manifests come from. Defaulted HERE and not only
        # in cluster.schema.cue: CUE's `*default` never reaches this file —
        # plugin.py reads cluster.yaml, not CUE's unified value (the same trap
        # the longhorn selector documents in .taskfiles/template/Taskfile.yaml).
        # Without these three lines every existing cluster.yaml, none of which
        # names them, renders a GitRepository with an empty url.
        data.setdefault('base_repo_url', 'https://github.com/ferry133/jg-base')
        data.setdefault('base_repo_ref', 'main')
        data.setdefault('base_repo_ref_kind', 'branch')
        # Where the optional apps come from (jgct#217, fleet-ops root
        # `split-extras-repo`). Defaulted here for the same reason as the three
        # lines above. SSH, because jg-extras is private.
        data.setdefault('extras_repo_url', 'ssh://git@github.com/ferry133/jg-extras.git')
        data.setdefault('extras_repo_ref', 'main')
        data.setdefault('extras_repo_ref_kind', 'branch')
        # The extras that actually render a Kustomization: `extras` minus the
        # apps that graduated to base (a cluster.yaml still listing one must not
        # point at a path jg-extras does not have). One list, read by BOTH
        # ks.yaml.j2 (the loop and GitRepository jg-extras) and the deploy-key
        # Secret template: two copies of this filter would drift, and a Secret
        # rendered without its GitRepository, or the reverse, is the jgct#56
        # shape (a credential nothing references / `unable to list remote`).
        data['extras_from_repo'] = [
            e for e in (data.get('extras') or []) if e not in EXTRAS_NOW_BASE]
        # The same repo as a directory next to this one, for bootstrap's helmfile
        # — it reads HelmRelease values off disk before the cluster can fetch
        # anything. Derived from the URL rather than declared: two fields for one
        # fact diverge, and this one only shows up at a re-bootstrap.
        data.setdefault(
            'base_repo_dir',
            data['base_repo_url'].rstrip('/').rsplit('/', 1)[-1].removesuffix('.git'))
        data.setdefault('node_ntp_servers', ['162.159.200.1', '162.159.200.123'])
        data.setdefault('cluster_pod_cidr', '10.42.0.0/16')
        # cluster_svc_cidr is required (no default) — see cluster.schema.cue.
        # coredns must sit at .10 of whatever service CIDR the cluster actually
        # uses, so derive it rather than hardcoding a value that is only correct
        # for one provisioning path. An explicit coredns_cluster_ip still wins.
        data.setdefault('coredns_cluster_ip', nthhost(data.get('cluster_svc_cidr'), 10))
        # Storage class for PVCs that do not pick one explicitly. Databases are
        # block-backed regardless — this selects what bulk media and file shares
        # get, which is the only thing the backend axis decides.
        _backend = data.get('storage_backend')
        data.setdefault('default_storage_class', {
            'nfs': 'sc-nas',
            'replicated': 'longhorn',
        }.get(_backend, 'local-path'))
        # Whether the workspace PVC is rendered at all. True, and the sample
        # says in words that false deletes data: on the NFS class the
        # provisioner's archiveOnDelete catches it, on local-path and
        # longhorn-static nothing does.
        data.setdefault('claudecode_workspace', True)
        # Where the workspace PVC lands. Defaults to default_storage_class —
        # what the template rendered verbatim before this field existed, so a
        # cluster that does not name it renders byte-identically (#191).
        #
        # A separate knob from the default because the default is not safe to
        # FOLLOW: storageClassName is immutable on a bound claim, so flipping
        # storage_backend under an existing workspace PVC wedges the helm
        # upgrade (`spec is immutable after creation`) and the HelmRelease
        # stops converging. Measured on the bench 2026-09-22, #191.
        #
        # Must sit AFTER the default_storage_class setdefault above — it reads
        # the resolved value. Same ordering constraint, same reason, as
        # claudecode_config_storage_class reading db_storage_class below.
        data.setdefault('claudecode_workspace_storage_class',
                        data['default_storage_class'])
        # The block tier, for anything that needs fsync durability and file
        # locking. Not derived from storage_backend: NFS is never a valid answer
        # here, whatever the cluster uses for bulk data. An existing cluster
        # whose database is already on NFS overrides this until it can be dumped
        # and restored — a PVC's storageClassName is immutable, so the move is
        # not something a re-render can perform.
        data.setdefault('db_storage_class', 'local-path')
        # claude-code's config PVC (~/.claude plus the keyring on a subPath).
        # Defaults to db_storage_class — the block tier — since 2026-09-05
        # (#76): ferry133 ruled claude's auto & explicit memory never live on
        # NFS. Changing this default was gated on every pre-ruling cluster
        # migrating first and RECORDING its class in cluster.yaml, because
        # `storageClassName` is immutable: on an unmigrated cluster the new
        # default moves nothing — it renders a PVC the cluster cannot accept,
        # and the only symptom is a pod that never starts while every
        # Kustomization reads Ready. The previous default (default_storage_class,
        # "whatever it renders TODAY") existed for exactly that reason; the
        # gate was jg-jiahd#4 and jcom#5 both closing.
        #
        # Must sit AFTER the db_storage_class setdefault above — it reads the
        # resolved value.
        data.setdefault('claudecode_config_storage_class',
                        data['db_storage_class'])
        # explicit-memory PostgreSQL moved into jg-base as a base app (jgct#85).
        # UNCONDITIONAL -- every default im has memory regardless of auth0, so
        # this is here and NOT inside `if claudecode_auth0_enabled` (where a
        # first draft wrongly put it: auth0:false clusters would then ship no
        # password and memory would silently not connect).
        if 'claudecode/postgres' in (data.get('extras') or []):
            raise KeyError(
                "extras contains 'claudecode/postgres', but since 2026-09-06 "
                "the explicit-memory PostgreSQL ships from jg-base as a base "
                "app (jgct#85). Drop it from extras -- the base app replaces it "
                "and its Kustomization/PVCs are adopted by name.")
        # Password derived like the cookie secret; cluster.yaml may override to
        # rotate. The DATABASE_URL is DERIVED from it, never a field -- a
        # hand-written URL would drift from the password it carries. Form (no
        # port, .svc short name) matches jcom's hand-set value, measured working
        # with memory MCP. Composed here, not in jg-base from the password,
        # because the conditional envsubst that would need parses wrong on both
        # branches in flux v2.7.4 (jg-base#73).
        if not data.get('claudecode_postgres_password'):
            data['claudecode_postgres_password'] = \
                claudecode_postgres_password(data['cluster_name'])
        data['claude_code_database_url'] = (
            f"postgresql://claudecode:{data['claudecode_postgres_password']}"
            f"@postgres.claudecode.svc/claudecode")
        # Whether the database extras render their NAS backup CronJob:
        # 'nfs' or 'none'. Derived, never declared — it is a restatement of
        # "is there a NAS", and a second copy of that fact would eventually
        # disagree with the first.
        #
        # It has to be a value rather than a condition because **Flux cannot
        # branch on "is NAS_SERVER set"**. Flux substitutes with drone/envsubst,
        # where `${VAR:+alt}` is not implemented and behaves exactly like
        # `${VAR:-alt}`; measured with `flux envsubst` (flux 2.7.4, the same
        # code path). So jg-base selects a directory by this word instead:
        # kubernetes/apps/extras/<ns>/postgres/backup/${NAS_BACKUP:=nfs}.
        # (Checking that with a shell gives the POSIX answer, not Flux's. They
        # are opposites. See ferry133/jg-base#17.)
        #
        # 'none' rather than '' or false: the value lands in a stringData field
        # on the way through, and an empty scalar is YAML null while `false` is
        # a YAML boolean — either one gets the whole Secret rejected, which is
        # what ferry133/jg-base#16 cost.
        #
        # jg-base defaults the variable to 'nfs' where it is absent, so a
        # cluster that has not re-rendered keeps its backup rather than losing
        # it silently. That default is why this can ship without touching every
        # per-user repo at once.
        data['nas_backup'] = 'nfs' if data.get('nas_server') else 'none'
        # Which claude-code instances stay up. Empty by default: each is a root
        # shell with cluster-admin that the tunnel makes reachable. Named here
        # rather than scaled by hand, which works until the next reconcile.
        # list() because the constant is module-level and mutable: without the
        # copy every cluster rendered in one process shares one list, and an
        # append anywhere edits the default for all of them. Do not "tidy" it.
        data.setdefault('claude_instances', list(DEFAULT_CLAUDE_INSTANCES))
        # "im" is the base instance's name and the base HelmRelease is also
        # named `im` in the same namespace -- a rendered twin would have two
        # Flux Kustomizations fighting over one object, each apply flipping
        # ownership labels, and which one wins depends on reconcile timing.
        # Refused at data() time, before any file is written. A cluster that
        # wants a differently-configured default terminal renames its
        # instance; a cluster that cannot accept the base im's hardwired
        # Auth0 sets claudecode_auth0: false (which parks the base im on the
        # empty im/disabled path) and names a basic-auth instance here.
        if 'im' in data['claude_instances']:
            raise KeyError(
                "claude_instances contains 'im', but since 2026-09-06 the "
                "default im instance ships from jg-base and this template no "
                "longer renders it. Drop 'im' from claude_instances (and from "
                "claude_code_always_on) -- the base instance replaces it, "
                "PVCs are adopted by name -- or rename this instance.")
        # Exactly one instance -> that one. More than one -> do not guess.
        #
        # `[:1]` was the first attempt and it is wrong, with the only two real
        # examples against it: jg-jiahd and jcom both declare ["cc","im"] and
        # both run **im**, the second one -- and the schema says why, four lines
        # above this field: "jcom keeps `im` up for support and leaves `cc` at
        # zero until it is needed." Picking first encodes the opposite rule, and
        # the stray check below cannot catch it because `cc` IS in the list.
        #
        # Refusing to pick is this repo's existing answer to the same shape --
        # provision.py `derive` refuses when more than one subnet is a candidate.
        # It costs a cluster that declares two instances a `[]` default, which
        # Step 5's "the instance actually answers" assertion then catches. That
        # is the loud failure; a silently-wrong root shell is the quiet one.
        if 'claude_code_always_on' not in data:
            _inst = data['claude_instances']
            data['claude_code_always_on'] = list(_inst) if len(_inst) == 1 else []
            # `> 1`, deliberately not `!= 1`. Zero instances is a legal and
            # deliberate configuration -- claude_instances: [] means this cluster
            # does not want a web terminal, the schema puts no non-empty
            # constraint on the field, and the template renders zero
            # HelmReleases for it. Flagging it would fire on every render of a
            # cluster that did nothing wrong, and the advice ("Name one") cannot
            # be followed: there is nothing to name, and naming anything trips
            # the stray-name KeyError below. That is jg-base#18's shape exactly
            # -- a guard that flags correct input got silenced, and a silenced
            # guard reads like coverage. Do not merge these two branches.
            if len(_inst) > 1:
                print(
                    f"NOTE: claude_code_always_on is unset and claude_instances "
                    f"names {len(_inst)} ({', '.join(_inst)}), so no EXTRA "
                    f"instance is kept running (the base im from jg-base still "
                    f"is, when claudecode_auth0 is on). Name one to keep: "
                    f"claude_code_always_on: [\"<instance>\"]",
                    file=sys.stderr,
                )
        # ⚠️ This default moved on 2026-08-31 (#57): it used to be []. An already
        # delivered cluster that re-renders for an unrelated reason therefore
        # gains a standing root shell it never asked for -- the same "a default
        # only moves on re-render" note NAS_BACKUP, LONGHORN_BACKUP and #29's
        # node_dns_servers each carry. Measured 2026-08-31: all five existing
        # clusters already declare claude_code_always_on explicitly, so none of
        # them moves today. That is true until one of them drops the line.
        #
        # And it moved AGAIN on 2026-09-06, with claude_instances itself: both
        # default to [] now that the standing terminal is jg-base's im. The
        # ratchet still holds -- nothing changes anywhere until a cluster
        # re-renders, and the re-render that picks this up is the same one
        # that flips claude-code-im on, so the swap is one commit per cluster.
        # An always-on name that is not an instance renders nothing and says
        # nothing -- the same shape as the allowlist override check further down,
        # and the same fix: refuse at data() time, before any file is written.
        stray = [n for n in data['claude_code_always_on']
                 if n not in data['claude_instances']]
        if stray:
            raise KeyError(
                f"claude_code_always_on names {', '.join(sorted(stray))}, which "
                f"is not in claude_instances ({', '.join(data['claude_instances'])}). "
                "That instance would render no replicas and no error, which is "
                "indistinguishable from a cluster that was never given a way in.")
        # Auth0 OIDC in front of every claude-code instance, on by default.
        #
        # The alternative is ttyd basic auth, a single shared password in front
        # of a root shell with cluster-admin that the tunnel publishes to the
        # internet — one credential for every operator, rotated by editing
        # twenty configs, and no record of who opened the terminal. OIDC gives
        # per-person accounts, an email allowlist, and revocation in one place.
        #
        # What it costs: OIDC mode leaves ttyd on loopback with no fallback, so
        # the instance is reachable only while oauth2-proxy can reach Auth0 and
        # the callback URL is registered. claude-code is the rescue path for a
        # cluster whose Omni/SideroLink is down, so that path now depends on a
        # third party being up. A cluster that will not accept the trade turns
        # it off with `claudecode_auth0: false` and supplies ttyd_credential.
        data.setdefault(
            'claudecode_auth0_enabled',
            bool(data['claudecode_auth0']) if 'claudecode_auth0' in data
            else True)
        if data['claudecode_auth0_enabled']:
            # The paragraph that stood here justified reading auth0.json for
            # whatever cluster.yaml left out, on the grounds that requiring the
            # file would break `task configure` for clusters that already spell
            # everything out inline. Those clusters are unaffected — they set
            # all four. What it also protected was the cluster that set none,
            # and breaking THAT one is the point of `#64`. Removed rather than
            # left to contradict the paragraph below it.
            #
            # 2026-08-25 ruling: each cluster gets its OWN Auth0 tenant. Until
            # `#64` this block read auth0.json for whatever cluster.yaml had
            # left out, which made "forgot to set it" and "deliberately shares
            # a tenant" produce identical output — and the identical output was
            # the shared one. Three clusters ended up on one tenant that way,
            # past a runbook assertion whose prose said "registered under the
            # same Google account" while nothing checked it.
            #
            # Sharing is still allowed, because a cluster may genuinely want it
            # — it just has to say so. The flag is the whole difference between
            # a decision and an accident.
            # TWO TENANTS since 2026-09-06 (jgct#84, ferry133): auth0.json is
            # the FACTORY tenant's file, and the base im -- the factory's own
            # support agent, shipped by jg-base on every cluster -- is gated by
            # it. cluster.yaml's claudecode_auth0_* are the CUSTOMER tenant, for
            # the extra instances a cluster names in claude_instances.
            #
            # Reading auth0.json is therefore no longer opt-in and no longer a
            # fallback for the customer fields: it is required whenever OIDC is
            # on, because every cluster ships the base im. `#64`'s rule is not
            # weakened, it is pointed the other way -- it stopped auth0.json
            # silently becoming the customer's values; this stops the customer's
            # values silently becoming the factory agent's gate.
            factory = auth0_config()
            for field in ('domain', 'client_id', 'client_secret'):
                data[f'factory_auth0_{field}'] = factory[field]
            # The allowlist is the door itself. Absent it, oauth2-proxy admits
            # nobody and the base im -- the rescue path for a cluster whose
            # Omni/SideroLink is down -- is unreachable, which reads from
            # outside exactly like a broken cluster (measured 2026-09-06: an
            # empty list gave a 403 that looked like a deployment fault). Fail
            # loud at render instead of fail-closed at the door.
            data['factory_allowed_emails'] = factory['allowed_emails']

            # claudecode_auth0_shared meant "read the customer fields out of
            # auth0.json". That is now precisely the thing that must not happen,
            # so the flag is refused rather than ignored: ignoring it would
            # leave a cluster believing it had opted into something.
            if data.get('claudecode_auth0_shared'):
                raise KeyError(
                    "claudecode_auth0_shared is set, but since 2026-09-06 "
                    "(jgct#84) auth0.json is the FACTORY tenant's file and the "
                    "base im is gated by it on every cluster. The flag used to "
                    "mean 'take my customer values from that file', which would "
                    "now put a customer's extra instance behind the factory "
                    "tenant. Drop the flag; set claudecode_auth0_* only if this "
                    "cluster names extra instances in claude_instances.")

            # The customer tenant is required only when there is a customer
            # instance to gate. Every cluster used to need these four because
            # every cluster rendered its own im; since #81 the im is a base app
            # and a cluster with `claude_instances: []` has nothing of its own
            # to put behind Auth0 -- demanding them there is asking for a tenant
            # that nothing would use (all three live clusters are in that state
            # today). `#64` still applies to instances that DO exist: declared,
            # never inherited.
            if data['claude_instances']:
                fields = ('domain', 'client_id', 'client_secret')
                missing = [f'claudecode_auth0_{f}' for f in fields
                           if not data.get(f'claudecode_auth0_{f}')]
                if not data.get('claudecode_allowed_emails'):
                    missing.append('claudecode_allowed_emails')
                if missing:
                    raise KeyError(
                        "claude_instances names "
                        f"{', '.join(data['claude_instances'])}, and those are "
                        "CUSTOMER instances behind the customer's own Auth0 "
                        "tenant, but cluster.yaml is missing: "
                        + ", ".join(missing)
                        + ". They are not inherited from auth0.json -- that "
                        "file is the factory tenant, which gates the base im "
                        "only (jgct#84). Set them from this cluster's own "
                        "tenant, or drop the extra instances.")
            if not data.get('claudecode_oauth2_cookie_secret'):
                data['claudecode_oauth2_cookie_secret'] = oauth2_cookie_secret(
                    data['cluster_name'])
            # Resolve the allowlist ONCE PER INSTANCE, here, so the template
            # cannot silently fall back.
            #
            # The allowlist is the whole door: every other layer of separation
            # between two instances on one cluster is already real (each has its
            # own claude-config and claude-workspace PVC, so its own ~/.claude,
            # keyring, login and history), and none of it means anything if both
            # doors admit the same people. An address on the support instance
            # that also opens the owner's instance drops the operator into the
            # owner's signed-in session, on the owner's account and billing.
            #
            # An unknown key is a hard error, not a no-op. A misspelt instance
            # name renders, deploys, and admits the global list — indis-
            # tinguishable from working right up until someone tries the wrong
            # door, and by then the wrong person is already inside. Raised from
            # data(), which runs before any file is written, so a bad override
            # costs a message rather than a half-written kubernetes/ tree.
            instances = data['claude_instances']
            by_instance = data.get('claudecode_allowed_emails_by_instance') or {}
            unknown = [k for k in by_instance if k not in instances]
            if unknown:
                raise KeyError(
                    "claudecode_allowed_emails_by_instance names "
                    f"{', '.join(sorted(unknown))}, which is not in "
                    f"claude_instances ({', '.join(instances)}). An override "
                    "for an instance that does not exist would leave that "
                    "instance on the global allowlist and say nothing.")
            data['claudecode_allowed_emails_by_instance'] = {
                name: by_instance.get(name, data.get('claudecode_allowed_emails', ''))
                for name in instances
            }
        netdev_config(data)
        ha_mcp_config(data)
        chamber_config(data)
        chamber_sign_config(data)
        rakazo_config(data)
        im_session_keep_config(data)
        registry_pull_config(data)
        # Backups are encrypted to the cluster's own age public key, taken from
        # .sops.yaml rather than added as another field to fill in. The key is
        # already there, it is already the thing that travels with the cluster
        # at handover, and a public key is not a secret. The consequence worth
        # stating: whoever holds age.key can read the backups, and nobody else
        # can — including the operator holding the R2 credentials.
        #
        # Read from age.key first, .sops.yaml only as a fallback. `.sops.yaml`
        # is ITSELF a makejinja output (templates/config/.sops.yaml.j2), so on
        # the first `task configure` of a fresh repo it does not exist yet when
        # data() runs, and this derived ''. Every later run found the file and
        # derived correctly — so the only run that got it wrong was the one
        # whose output the cluster gets bootstrapped from, and `task configure`
        # still exited 0. The backup CronJob then refuses to upload every night
        # for the life of the appliance (jg-base backup/app/configmap.yaml:49).
        #
        # Reproduced on jg-janncotcc 2026-08-22: remove .sops.yaml, run
        # makejinja, and BACKUP_AGE_RECIPIENT renders as "".
        #
        # age.key is an input, never an output, and `age-keygen` writes the
        # public half into it as a comment — so it is readable at the moment
        # data() runs, on the first render as on the hundredth.
        if 'backup_age_recipient' not in data:
            recipient = ''
            for source, pattern in (
                    (Path('age.key'), r'#\s*public key:\s*(age1[a-z0-9]+)'),
                    (Path('.sops.yaml'), r'age:\s*["\']?(age1[a-z0-9]+)')):
                if not source.is_file():
                    continue
                match = re.search(pattern, source.read_text())
                if match:
                    recipient = match.group(1)
                    break
            data['backup_age_recipient'] = recipient
        # The three LAN-facing services listen on non-overlapping ports
        # (80/443, 53, 1883), so one address serves all of them. Collapsing them
        # turns "find several free addresses on a LAN you have never seen" into
        # "find one", which is the difference between a customer-supplied field
        # and a discovered one.
        #
        # Opt-in, because collapsing is a breaking change for anything on the
        # LAN that already talks to the old addresses — a DNS resolver setting,
        # an MQTT broker address, a HomeKit pairing. An appliance has no such
        # history, so it collapses from the start; an existing cluster does it
        # deliberately by setting lan_shared_addr.
        shared = data.get('lan_shared_addr')
        if shared:
            # Unconditional, not "only if already set". An appliance declares
            # none of these — validation forbids them — so a conditional
            # overwrite would leave them empty and the Gateway annotations null,
            # which is the one shape the Gateway CRD rejects. This field is
            # documented as superseding them, so it supersedes an absent one too.
            for field in ('cluster_gateway_addr', 'cluster_dns_gateway_addr',
                          'mqtt_lb_ip'):
                data[field] = shared
        # Empty is not a sharing key that everything shares — Cilium treats it
        # as no key at all, verified on jgt-omni. So the annotations can sit in
        # jg-base unconditionally and stay inert on clusters that do not share.
        # k8s-gateway answers internal names for clients whose resolver points
        # at it. That is the primary path everywhere, including appliance:
        # Cloudflare refuses to publish RFC1918 answers (D29), so there is no
        # public-DNS route to fall back from. The operator points the router's
        # DNS at it once during installation (D32).
        #
        # It costs no extra address — 4.3 shares one with envoy-internal and
        # mqtt — so the only reason to turn it off is a cluster that runs its
        # own resolver.
        data.setdefault(
            'deploy_k8s_gateway',
            bool(data['k8s_gateway']) if 'k8s_gateway' in data else True)
        # A LoadBalancer on every profile, appliance included. The appliance used
        # to make it a ClusterIP on the reasoning that nothing on the LAN
        # connects to it — cloudflared reaches it by in-cluster DNS. That
        # reasoning missed k8s-gateway, which answers a hostname from whatever
        # address its parent Gateway holds: on jgt-appliance every externally
        # routed name resolved to a ClusterIP no LAN client could reach. The
        # probe now finds a second address for it instead.
        data.setdefault('envoy_external_service_type', 'LoadBalancer')
        # An appliance shares whether or not the address is declared yet. It
        # discovers exactly one address, so on the first boot — before anything
        # is pinned — every LAN service has to share that one or all but the
        # first sit <pending> forever. Keying off `shared` alone left them with
        # jg-base's per-service defaults, which differ by service and therefore
        # share nothing: measured on jgt-appliance, k8s-gateway took 10.9.1.254
        # under key "k8s-gateway" and envoy-internal waited under "envoy-internal".
        share_lan = bool(shared) or data.get('deployment_profile') == 'appliance'
        data.setdefault('lan_sharing_key', 'lan' if share_lan else '')
        # An explicit namespace list, never "*": kustomize strips the quotes
        # around a substituted scalar, and a bare `*` is a YAML alias, so the
        # whole manifest fails to parse after substitution. Naming the two
        # namespaces is also the smaller permission.
        data.setdefault('lan_sharing_cross_namespace',
                        'network,mqtt' if share_lan else '')
        # Every address this cluster actually hands to a LoadBalancer, so the
        # pool can stop covering the customer's entire LAN. `cluster_api_addr`
        # is deliberately absent: it is a Talos VIP, not a Service.
        #
        # The wide pool is only disabled once there is something to replace it
        # with. An appliance declares no addresses at all — it discovers its one
        # address at runtime — so it keeps the wide pool until that lands.
        lb_addrs: list[str] = []
        for field in ('cluster_gateway_addr', 'cluster_dns_gateway_addr',
                      'cloudflare_gateway_addr'):
            if data.get(field):
                lb_addrs.append(str(data[field]))
        for extra, field in (('default/mqtt', 'mqtt_lb_ip'),
                             ('ingress-nginx/ingress-nginx', 'ingress_nginx_lb_ip'),
                             ('default/mariadb', 'mariadb_lb_ip'),
                             ('omni/omni', 'omni_udp_lb_ip')):
            if extra in (data.get('extras') or []) and data.get(field):
                lb_addrs.append(str(data[field]))
        seen: set[str] = set()
        addrs = [a for a in lb_addrs if not (a in seen or seen.add(a))]
        # There is exactly one pool per cluster. A second, narrower pool alongside
        # a wide one cannot work — being a subset it overlaps, and Cilium rejects
        # any overlap with PoolConflict whether or not the wide one is disabled.
        # So a cluster with nothing to enumerate writes out the whole node CIDR
        # here, which is what it was getting implicitly anyway.
        #
        # The appliance test comes FIRST, and the order is the whole fix for
        # ferry133/jg-cluster-template#10.
        #
        # It used to sit after `if addrs:` and was therefore unreachable exactly
        # when it mattered. `lan_shared_addr` back-fills cluster_gateway_addr and
        # cluster_dns_gateway_addr about eighty lines above, and those are two of
        # the three fields `addrs` is built from — so declaring the shared address
        # (which fleet-ops docs/operations/router-dns.md tells every appliance operator to
        # do before touching the router) silently populated `addrs` and took the
        # first branch. The result on jgt-appliance: a static `pool` holding
        # 10.9.1.254 overlapping lan-address-probe's `pool-discovered`
        # [10.9.1.254, 10.9.1.253], Cilium disabling the whole discovered pool
        # with PoolConflict=True, and .253 — the only address envoy-external can
        # use — ceasing to exist. Every LAN name in the cluster's domain went
        # NXDOMAIN while the same names answered fine over the public tunnel,
        # because cloudflared's origin is a ClusterIP and never needed the LB.
        #
        # An appliance discovers its addresses at runtime and lan-address-probe
        # owns allocating them, so the static pool must be empty on an appliance
        # unconditionally — whether or not the operator has since declared the
        # address he was told to declare.
        if data.get('deployment_profile') == 'appliance':
            blocks = []
        elif addrs:
            blocks = [{'start': a, 'stop': a} for a in addrs]
        else:
            blocks = [{'cidr': str(data.get('node_cidr'))}]
        data.setdefault('lb_pool_blocks',
                        json.dumps(blocks, separators=(',', ':')))
        # Tenant entries (jgct#214 task 3.2). Defaulted HERE, for the reason the
        # base_repo_* lines give: CUE's `*default` never reaches this file. After
        # lb_pool_blocks because the LAN-IP checks read it. Absent and `[]` stay
        # indistinguishable to the templates, which check-tenant-render.py asserts.
        data['app_repos'] = app_repos(data)
        # Which class is the cluster default (ferry133 2026-11-01, jgct#257).
        # A PVC that names no class is app state nobody thought about, and the
        # rule is that app state lives on the block tier. Until #257,
        # nfs-subdir claimed the default on an NFS cluster, so "did not choose"
        # meant "put it on the NAS". sc-nas is now used only where it is named.
        #
        #   nfs, db_storage_class longhorn  -> longhorn (the block tier this
        #                                      cluster chose; it does not pin)
        #   nfs, anything else              -> local-path
        #   local-path / replicated         -> local-path, unchanged
        #
        # local-path is a base app (EXTRAS_NOW_BASE), so it runs everywhere.
        # On replicated, Longhorn stays non-default; that is jg-base's comment
        # and out of #257's scope.
        #
        # NAS_IS_DEFAULT and LONGHORN_IS_DEFAULT are rendered only on an NFS
        # cluster. jg-base reads them as ${NAS_IS_DEFAULT:=true} and
        # ${LONGHORN_IS_DEFAULT:=false}, so a cluster-secrets rendered before
        # #257 keeps sc-nas as its one default, and the first re-render
        # flips all three keys in one commit. That is why jg-base#242 must
        # reach main BEFORE this template is used. Against an older jg-base
        # the false would be ignored and two classes would be default.
        _db = data.get('db_storage_class')
        _lh_default = data.get('storage_backend') == 'nfs' and _db == 'longhorn'
        data.setdefault('local_path_is_default', 'false' if _lh_default else 'true')
        data.setdefault('longhorn_is_default', 'true' if _lh_default else 'false')
        data.setdefault('nas_is_default', 'false')
        # Whether Longhorn is installed. `storage_backend: "replicated"` implies
        # it, but a NAS-backed cluster can ask for it too — the NAS is right for
        # bulk and wrong for a database, and Longhorn is the one block class that
        # does not pin the pod to a node. Those clusters cannot say so through
        # storage_backend, which also decides whether nfs-subdir runs.
        #
        # This is not db_storage_class: installing the tier and moving a database
        # onto it are separate, because storageClassName is immutable and moving
        # means dump and restore. Keeping them separate is what lets the install
        # be verified before anything depends on it.
        data.setdefault(
            'deploy_longhorn',
            bool(data['replicated_storage']) if 'replicated_storage' in data
            else data.get('storage_backend') == 'replicated')
        # Single-node clusters must not run components that require peers. The
        # node list is only authoritative on the manual path — the Omni path
        # always renders `nodes: []` — so an Omni cluster that is not an
        # appliance has to say so with `single_node`, or it is assumed to have
        # peers. Assuming wrongly here only costs a component that would have
        # worked; assuming the other way silently disables one that was needed.
        if 'single_node' in data:
            data.setdefault('is_single_node', bool(data['single_node']))
        elif data.get('deployment_profile') == 'appliance':
            data.setdefault('is_single_node', True)
        elif data.get('provisioning_path') == 'talos':
            data.setdefault('is_single_node', len(data.get('nodes') or []) <= 1)
        else:
            data.setdefault('is_single_node', False)
        # Down here because is_single_node is only known now. The base im and
        # every claude instance are hostNetwork on :7681 with a REQUIRED pod
        # anti-affinity (hostnetwork-group: claude-code), so on one node a
        # second running instance never schedules -- it sits Pending, forever,
        # and Pending is quiet. Extras kept at replicas 0 never schedule and
        # are fine to declare; only an always-on extra collides with the base
        # im. A note, not an error: the operator may be about to disable one.
        if (data['is_single_node'] and data.get('claudecode_auth0_enabled')
                and data.get('claude_code_always_on')):
            print(
                f"NOTE: single-node cluster with the base im enabled and "
                f"claude_code_always_on="
                f"{data['claude_code_always_on']}: both are hostNetwork on "
                f":7681 with a required anti-affinity, so the always-on extra "
                f"will sit Pending forever on this cluster.",
                file=sys.stderr,
            )
        data.setdefault('repository_branch', 'main')
        data.setdefault('repository_visibility', 'public')

        return data


    def filters(self) -> makejinja.plugin.Filters:
        return [
            basename,
            nthhost,
            b64encode,
            ks_position_label,
        ]


    def functions(self) -> makejinja.plugin.Functions:
        return [
            age_key,
            cloudflare_tunnel_id,
            cloudflare_tunnel_secret,
            github_deploy_key,
            github_push_token,
            talos_patches,
            tenant_key,
            extras_deploy_key,
        ]
