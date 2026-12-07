#!/usr/bin/env python3
"""chamber_sign_token renders Secret chamber-sign-notify in `chamber` and its Kustomization; nothing else moves.

jg-extras#32 (ferry133 2026-12-07). On real makejinja renders of the fixtures
check-tenant-render.py maintains:

1. **Absent, no change**: no fixture -- nor the im-on fixture with both
   chamber extras listed and no token -- renders the kubernetes/chamber-sign
   directory or Kustomization chamber-sign-notify-secret. With
   `--against <ref>` each is byte-identical to the template at <ref>.
2. **The token**: Kustomization chamber-sign-notify-secret applies
   ./kubernetes/chamber-sign with sops after `chamber` (the Kustomization the
   chamber/chamber extra applies, which creates the namespace); that
   directory lists chamber-sign-notify.sops.yaml; Secret chamber-sign-notify
   is in `chamber` with exactly `token`, carrying the fixture's value; the
   value is in no other file; and only ks.yaml and the two new files differ
   from the same cluster without the token.
3. **Refusals**, each for its own reason and with no token in the message:
   the token with neither chamber extra, with chamber/chamber only, with
   chamber/chamber-sign-notify only, and on two lines. cue vet accepts the
   good scenario and refuses an empty token.

Exit 0 pass, 1 fail, 2 could not measure. A failure wins.
"""

from __future__ import annotations

import argparse
import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tr = _load("tr", "check-tenant-render.py")

KS = tr.KS
SECRET = "kubernetes/chamber-sign/chamber-sign-notify.sops.yaml"
CKZ = "kubernetes/chamber-sign/kustomization.yaml"
KS_NAME = "chamber-sign-notify-secret"
TOKEN = "placeholder-chamber-sign-token"
CHAMBER = "chamber/chamber"
NOTIFY = "chamber/chamber-sign-notify"
BASE = "appliance-instances-auth0"


def fixture(name: str) -> dict:
    f = next((f for n, f, _ in tr.FIXTURES if n == name), None)
    if f is None:
        raise tr.CannotMeasure(f"fixture {name!r} is gone from check-tenant-render.py")
    return dict(f)


def with_extras(f: dict, *extras: str) -> dict:
    return dict(f, extras=list(f.get("extras") or []) + list(extras))


def sign_ks(files: dict[str, bytes]) -> dict | None:
    return {tr.ident(d): d for d in tr.docs(files.get(KS, b""))}.get(("Kustomization", KS_NAME))


def check_absent(name: str, files: dict[str, bytes]) -> list[str]:
    bad = []
    if any(n.startswith("kubernetes/chamber-sign/") for n in files):
        bad.append(f"[{name}] no token, yet kubernetes/chamber-sign rendered")
    if sign_ks(files) is not None:
        bad.append(f"[{name}] no token, yet Kustomization {KS_NAME} rendered")
    return bad


def check_secret(label: str, quiet: dict[str, bytes], files: dict[str, bytes]) -> list[str]:
    bad = []
    ks = sign_ks(files)
    if ks is None:
        bad.append(f"[{label}] no Kustomization {KS_NAME} -- nothing would apply the Secret")
    else:
        spec = ks.get("spec") or {}
        if spec.get("path") != "./kubernetes/chamber-sign":
            bad.append(f"[{label}] {KS_NAME} path {spec.get('path')!r}")
        if (spec.get("decryption") or {}).get("provider") != "sops":
            bad.append(f"[{label}] {KS_NAME} does not decrypt with sops")
        if [d.get("name") for d in spec.get("dependsOn") or []] != ["chamber"]:
            bad.append(f"[{label}] {KS_NAME} does not depend on chamber alone")
    # The Kustomization it depends on must be one this same render applies:
    # extras-chamber's path holds jg-extras' ks.yaml, whose Kustomization is
    # named `chamber`. Checked as "the extra is rendered", the half visible here.
    extras_ks = {tr.ident(d)[1] for d in tr.docs(files.get(KS, b"")) if tr.ident(d)[0] == "Kustomization"}
    if "extras-chamber" not in extras_ks:
        bad.append(f"[{label}] extras-chamber not rendered, so `chamber` would never exist")
    listed = next((d.get("resources") or [] for d in tr.docs(files.get(CKZ, b""))), [])
    if listed != ["chamber-sign-notify.sops.yaml"]:
        bad.append(f"[{label}] {CKZ} lists {listed}, expected ['chamber-sign-notify.sops.yaml']")
    sec = {tr.ident(d): d for d in tr.docs(files.get(SECRET, b""))}.get(("Secret", "chamber-sign-notify"))
    if sec is None:
        bad.append(f"[{label}] Secret chamber-sign-notify not rendered in {SECRET}")
    else:
        if sec.get("metadata", {}).get("namespace") != "chamber":
            bad.append(f"[{label}] Secret chamber-sign-notify not in chamber")
        sd = sec.get("stringData") or {}
        if sorted(sd) != ["token"]:
            bad.append(f"[{label}] Secret chamber-sign-notify keys {sorted(sd)}, expected ['token']")
        elif sd["token"] != TOKEN:
            bad.append(f"[{label}] Secret chamber-sign-notify does not carry the fixture's value")
    elsewhere = sorted(n for n, b in files.items() if n != SECRET and TOKEN.encode() in b)
    if elsewhere:
        bad.append(f"[{label}] the token is also in {elsewhere}")
    allowed = {f"differs: {KS}", f"only in second: {SECRET}", f"only in second: {CKZ}"}
    stray = [d for d in tr.diff_names(quiet, files) if d not in allowed]
    if stray:
        bad.append(f"[{label}] the token changed more than its three files: {stray}")
    return bad


REFUSALS = [
    # (name, fixture builder, reason substring)
    ("no-extras", lambda: dict(fixture(BASE), chamber_sign_token=TOKEN),
     f"does not list {CHAMBER}, {NOTIFY}"),
    ("chamber-only", lambda: dict(with_extras(fixture(BASE), CHAMBER), chamber_sign_token=TOKEN),
     f"does not list {NOTIFY},"),
    ("notify-only", lambda: dict(with_extras(fixture(BASE), NOTIFY), chamber_sign_token=TOKEN),
     f"does not list {CHAMBER},"),
    ("token-two-lines", lambda: dict(with_extras(fixture(BASE), CHAMBER, NOTIFY),
                                     chamber_sign_token=TOKEN + "\nx"),
     "spans more than one line"),
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tree", type=Path, default=ROOT)
    ap.add_argument("--against", metavar="REF")
    args = ap.parse_args()
    failures: list[str] = []
    passed = 0
    refusals = 0
    try:
        both = with_extras(fixture(BASE), CHAMBER, NOTIFY)
        with tempfile.TemporaryDirectory(prefix="chamber-sign-render.") as tmp:
            key = Path(tmp) / "age.key"
            subprocess.run([tr.tool("age-keygen"), "-o", str(key)], capture_output=True, check=True)
            ref_tree = None
            if args.against:
                ref_tree = Path(tmp) / "ref"
                ref_tree.mkdir()
                tr.checkout(args.against, ref_tree)

            def render(f):
                return tr.render(args.tree, f, [], key)

            # 1. absent
            population = [(n, f, nodes) for n, f, nodes in tr.FIXTURES]
            population.append(("extras-no-token", both, []))
            for name, fx, nodes in population:
                try:
                    files = tr.render(args.tree, fx, nodes, key)
                    before = tr.render(ref_tree, fx, nodes, key) if ref_tree else None
                except RuntimeError as e:
                    failures.append(f"[{name}] render failed: {e}")
                    continue
                bad = check_absent(name, files)
                if before is not None:
                    bad += [f"[{name}] differs from {args.against}: {d}"
                            for d in tr.diff_names(before, files)]
                failures += bad
                if not bad:
                    passed += 1
                    print(f"ok  [{name}] no chamber-sign directory, no {KS_NAME}"
                          + (f"; byte-identical to {args.against}" if before is not None else ""))

            # 2. the token
            quiet = render(both)
            files = render(dict(both, chamber_sign_token=TOKEN))
            bad = check_secret("token", quiet, files)
            failures += bad
            if not bad:
                passed += 1
                print(f"ok  [token] {KS_NAME} applies chamber-sign-notify in chamber with token, "
                      "after chamber, carrying the fixture's value; nothing else moved")

            # 3. refusals
            for name, build, reason in REFUSALS:
                try:
                    render(build())
                except RuntimeError as e:
                    msg = str(e)
                    if reason not in msg:
                        failures.append(f"[{name}] refused, but not for its own reason "
                                        f"(no {reason!r}): {msg[-200:]}")
                    elif TOKEN in msg:
                        failures.append(f"[{name}] refused, and the message carries the token")
                    else:
                        refusals += 1
                        print(f"ok  [{name}] refused: {reason!r}")
                    continue
                failures.append(f"[{name}] rendered; it must be refused ({reason!r})")
            for name, fx, accept in (
                ("vet-token", dict(both, chamber_sign_token=TOKEN), True),
                ("vet-empty-token", dict(both, chamber_sign_token=""), False),
            ):
                problem = tr.vet(args.tree, fx, [])
                if (problem is None) != accept:
                    failures.append(f"[{name}] cue vet {'refused' if problem else 'accepted'} it"
                                    + (f": {problem}" if problem and TOKEN not in problem else ""))
                else:
                    print(f"ok  [{name}] cue vet {'accepts' if accept else 'refuses'}")
    except tr.CannotMeasure as e:
        if failures:
            print("\n".join("FAIL " + f for f in failures))
            return 1
        print(f"COULD NOT MEASURE: {e}")
        return 2
    except RuntimeError as e:
        failures.append(f"a good scenario failed to render (guard or template defect): {e}")
    if failures:
        print("\n".join("FAIL " + f for f in failures))
        return 1
    print(f"PASS -- {passed} render cases"
          + (f" (absent cases byte-identical to {args.against})" if args.against else "")
          + f"; {refusals}/{len(REFUSALS)} refusals each for its own reason; 2 cue vet verdicts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
