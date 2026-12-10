#!/usr/bin/env python3

import argparse
import base64
import datetime as dt
import hashlib
import html
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import quote

PASSWORD_FILES = ("cert.txt", "password.txt", "pass.txt")
UTC = dt.timezone.utc


class CertError(Exception):
    pass


def pick(directory, stem, suffix):
    files = sorted(f for f in directory.iterdir() if f.suffix.lower() == suffix)
    same = [f for f in files if f.stem == stem]
    if same:
        return same[0]
    return files[0] if len(files) == 1 else None


def find_password(directory, stem):
    named = [directory / f"{stem}.txt"] + [directory / n for n in PASSWORD_FILES]
    for f in named:
        if f.is_file():
            return f.read_text(encoding="utf-8-sig").rstrip("\r\n")
    only = pick(directory, stem, ".txt")
    if only:
        return only.read_text(encoding="utf-8-sig").rstrip("\r\n")
    return None


def find_certs(root):
    p12s = sorted(p for p in root.rglob("*") if p.suffix.lower() == ".p12" and ".git" not in p.parts)
    certs, used = [], set()
    for p12 in p12s:
        directory = p12.parent
        siblings = [p for p in p12s if p.parent == directory]
        name = p12.stem if len(siblings) > 1 or directory == root else directory.name
        base, n = name, 2
        while slugify(name) in used:
            name, n = f"{base} {n}", n + 1
        used.add(slugify(name))
        certs.append({
            "name": name,
            "slug": slugify(name),
            "p12": p12,
            "profile": pick(directory, p12.stem, ".mobileprovision"),
            "password": find_password(directory, p12.stem),
        })
    return certs


def slugify(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "cert"


def read_profile(path):
    data = path.read_bytes()
    start, end = data.find(b"<?xml"), data.find(b"</plist>")
    if start < 0 or end < 0:
        raise CertError("provisioning profile is not readable")
    return plistlib.loads(data[start:end + len(b"</plist>")])


def read_p12(path, password):
    env = {**os.environ, "P12_PASS": password}
    cmd = ["openssl", "pkcs12", "-in", str(path), "-passin", "env:P12_PASS", "-nokeys", "-clcerts"]
    for extra in ([], ["-legacy"]):
        result = subprocess.run(cmd + extra, env=env, capture_output=True)
        pem = re.search(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", result.stdout, re.S)
        if result.returncode == 0 and pem:
            return base64.b64decode(pem.group(1))
    raise CertError("cannot open the .p12 (wrong password?)")


def inspect(cert, now):
    """Fill in the certificate details. Returns False if the profile has expired."""
    if not cert["profile"]:
        raise CertError("no matching .mobileprovision next to the .p12")
    profile = read_profile(cert["profile"])
    cert["expires"] = profile["ExpirationDate"].replace(tzinfo=UTC)
    if cert["expires"] <= now:
        return False

    if cert["password"] is None:
        raise CertError("no password file next to the .p12")
    if read_p12(cert["p12"], cert["password"]) not in profile.get("DeveloperCertificates", []):
        raise CertError("the provisioning profile does not include this certificate")

    cert["team"] = profile.get("TeamName", "")
    if profile.get("ProvisionsAllDevices"):
        cert["devices"] = "Any device (enterprise)"
    elif "ProvisionedDevices" in profile:
        cert["devices"] = f"{len(profile['ProvisionedDevices'])} registered devices"
    else:
        cert["devices"] = "App Store profile, cannot be installed from this page"
    app_id = profile.get("Entitlements", {}).get("application-identifier", "")
    cert["app_id"] = app_id.split(".", 1)[-1]
    return True


def fingerprint(cert):
    """Changes whenever the .p12, profile, password or name changes."""
    digest = hashlib.sha256()
    for part in (cert["name"].encode(), cert["p12"].read_bytes(),
                 cert["profile"].read_bytes(), cert["password"].encode()):
        digest.update(len(part).to_bytes(8, "big") + part)
    return digest.hexdigest()


def bundle_id_for(profile_app_id, original):
    if not profile_app_id.endswith("*"):
        return profile_app_id or original
    prefix = profile_app_id[:-1]
    return original if original.startswith(prefix) else prefix + "feather"


def sign(cert, ipa, out, zsign):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        with zipfile.ZipFile(ipa) as z:
            z.extractall(work)
        app = next((work / "Payload").glob("*.app"))
        info = plistlib.loads((app / "Info.plist").read_bytes())
        (app / info["CFBundleExecutable"]).chmod(0o755)

        assets = app / "signing-assets" / cert["name"]
        assets.mkdir(parents=True)
        shutil.copyfile(cert["p12"], assets / "cert.p12")
        shutil.copyfile(cert["profile"], assets / "cert.mobileprovision")
        (assets / "cert.txt").write_text(cert["password"], encoding="utf-8")

        bundle_id = bundle_id_for(cert["app_id"], info["CFBundleIdentifier"])
        command = [
            zsign, "-f", "-z", "6",
            "-k", str(cert["p12"].resolve()),
            "-p", cert["password"],
            "-m", str(cert["profile"].resolve()),
            "-o", str(out.resolve()),
        ]
        if bundle_id != info["CFBundleIdentifier"]:
            command += ["-b", bundle_id]
        result = subprocess.run(command + [str(work)], cwd=tmp, capture_output=True, text=True)
        if result.returncode != 0 or not out.is_file():
            log = (result.stdout + result.stderr).replace(cert["password"] or "\0", "***")
            raise CertError("zsign failed:\n" + log)
    return bundle_id, info["CFBundleShortVersionString"]


def manifest(url, bundle_id, version, title):
    return plistlib.dumps({"items": [{
        "assets": [{"kind": "software-package", "url": url}],
        "metadata": {
            "bundle-identifier": bundle_id,
            "bundle-version": version,
            "kind": "software",
            "title": title,
        },
    }]})


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Install Feather</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font: 17px/1.5 system-ui, sans-serif; max-width: 34rem; margin: 0 auto; padding: 1.5rem 1rem; }}
ul {{ list-style: none; padding: 0; }}
li {{ border-top: 1px solid #8886; padding: 1rem 0; }}
h2 {{ font-size: 1.1rem; margin: 0; overflow-wrap: anywhere; }}
p {{ margin: .25rem 0; }}
a {{ display: inline-block; padding: .6rem 0; font-weight: 600; }}
</style>
</head>
<body>
<h1>Zomka's Signed Feather Builds</h1>
<p>Certificates were sourced from NexCertifcates.</p>
<ul>
{rows}
</ul>
</body>
</html>
"""


def row(cert):
    expires = cert.get("expires")
    lines = [f"<h2>{html.escape(cert['name'])}</h2>"]
    if expires:
        lines.append(
            f'<p>Expires <time datetime="{expires.isoformat()}">{expires:%d %B %Y, %H:%M} UTC</time></p>'
        )
    if cert.get("install"):
        lines.append(f"<p>{html.escape(cert['team'])} · {html.escape(cert['devices'])}</p>")
        lines.append(f'<a href="{html.escape(cert["install"])}">Install</a>')
    else:
        lines.append("<p>Not available</p>")
    return "<li>" + "".join(lines) + "</li>"


def build(args):
    root = args.repo.resolve()
    folder = (root / args.folder).resolve()
    if not folder.is_relative_to(root) or not folder.is_dir():
        sys.exit(f"'{args.folder}' is not a folder in the certificate repository")

    certs = find_certs(folder)
    if not certs:
        sys.exit(f"No .p12 files found under '{args.folder}'")

    base = args.release_url.rstrip("/")
    if not base.startswith("https://"):
        sys.exit("The release URL must use https, iOS refuses to install over http")

    for directory in (args.out, args.store, args.report):
        directory.mkdir(parents=True, exist_ok=True)
    state_file = args.store / "state.json"
    previous = json.loads(state_file.read_text()) if state_file.is_file() else {}
    state, changed, listed = {}, [], []
    now = dt.datetime.now(UTC)
    for cert in certs:
        if os.environ.get("GITHUB_ACTIONS") and cert["password"]:
            print(f"::add-mask::{cert['password']}", flush=True)
        slug = cert["slug"]
        try:
            if not inspect(cert, now):
                print(f"{cert['name']}: expired {cert['expires']:%Y-%m-%d}, skipping")
                continue
            stored = args.store / f"{slug}.ipa"
            entry = previous.get(slug, {})
            key = {"fingerprint": fingerprint(cert), "feather": args.feather}
            if stored.is_file() and all(entry.get(k) == v for k, v in key.items()):
                print(f"{cert['name']}: already signed with Feather {args.feather}")
            else:
                bundle_id, version = sign(cert, args.ipa, stored, args.zsign)
                entry = {**key, "name": cert["name"], "bundle_id": bundle_id, "version": version,
                         "signed": now.isoformat(timespec="seconds")}
                changed.append(stored.name)
                print(f"{cert['name']}: signed, expires {cert['expires']:%Y-%m-%d}")
            entry["expires"] = cert["expires"].isoformat()
            state[slug] = entry

            plist = manifest(f"{base}/{quote(slug)}.ipa", entry["bundle_id"], entry["version"], "Feather")
            stored_plist = args.store / f"{slug}.plist"
            if not stored_plist.is_file() or stored_plist.read_bytes() != plist:
                stored_plist.write_bytes(plist)
                changed.append(stored_plist.name)
            if not cert["devices"].startswith("App Store"):
                cert["install"] = (
                    "itms-services://?action=download-manifest&url="
                    + quote(f"{base}/{quote(slug)}.plist", safe="")
                )
        except CertError as error:
            print(f"::warning::{cert['name']}: {error}")
        listed.append(cert)

    listed.sort(key=lambda c: c.get("expires", now), reverse=True)
    page = PAGE.format(rows="\n".join(row(c) for c in listed))
    (args.out / "index.html").write_text(page, encoding="utf-8")
    if not state:
        sys.exit("No certificate could be used to sign")

    keep = {f"{slug}{suffix}" for slug in state for suffix in (".ipa", ".plist")}
    for f in args.store.iterdir():
        if f.name not in keep and f.name != "state.json":
            f.unlink()
    if state != previous:
        state_file.write_text(json.dumps(state, indent=2))
        changed.append(state_file.name)
    (args.report / "changed.txt").write_text("".join(f"{name}\n" for name in changed))
    notes = ["| Certificate | Feather | Expires | Signed |", "| --- | --- | --- | --- |"]
    for entry in state.values():
        name = entry["name"].replace("|", "\\|")
        notes.append(f"| {name} | {entry['feather']} | {entry['expires'][:10]} | {entry['signed'][:10]} |")
    (args.report / "notes.md").write_text("\n".join(notes) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="cloned certificate repository")
    parser.add_argument("--folder", default=".", help="folder inside the repository")
    parser.add_argument("--ipa", type=Path, required=True)
    parser.add_argument("--release-url", required=True, help="https download URL of the release holding the IPAs")
    parser.add_argument("--out", type=Path, default=Path("site"))
    parser.add_argument("--zsign", default="zsign")
    parser.add_argument("--feather", required=True, help="Feather release tag of --ipa")
    parser.add_argument("--store", type=Path, required=True, help="files kept in the GitHub release")
    parser.add_argument("--report", type=Path, required=True, help="where to write changed.txt and notes.md")
    build(parser.parse_args())
