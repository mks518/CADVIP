#!/usr/bin/env python3
"""Sync version.json from a published/edited GitHub Release.

Uses only the Python standard library. A workflow_dispatch run reads the latest
published release, or the release selected by the optional `tag` input.
"""

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
import urllib.request


DEFAULT_PROXIES = [
    "[https://gh-proxy.com/](https://gh-proxy.com/)",
    "[https://ghproxy.io/](https://ghproxy.io/)",
    "[https://gh.dpik.top/](https://gh.dpik.top/)",
    "[https://ghproxy.net/](https://ghproxy.net/)",
    "[https://ghproxy.homeboyc.cn/](https://ghproxy.homeboyc.cn/)",
]
BEIJING = dt.timezone(dt.timedelta(hours=8))


def load_release():
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    if event_name == "release" and event_path:
        with open(event_path, "r", encoding="utf-8") as handle:
            return json.load(handle)["release"]

    repo = os.environ.get("GITHUB_REPOSITORY")
    if not repo:
        raise RuntimeError("workflow_dispatch 需要 GITHUB_REPOSITORY 与 GH_TOKEN")
    tag = (os.environ.get("INPUT_TAG") or "").strip()
    endpoint = (
        "repos/{}/releases/tags/{}".format(repo, urllib.parse.quote(tag, safe=""))
        if tag
        else "repos/{}/releases/latest".format(repo)
    )
    result = subprocess.run(
        ["gh", "api", endpoint],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    return json.loads(result.stdout)


def release_version(tag):
    version = (tag or "").strip()
    if version[:1] in ("v", "V"):
        version = version[1:]
    if not re.fullmatch(r"\d+(?:\.\d+){1,3}", version):
        raise ValueError("Release tag 必须是 2~4 段纯数字版本号（如 v6.8.0）：%r" % (tag,))
    return version


def version_key(version):
    parts = [int(part) for part in version.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def parse_changelog(body):
    notes = []
    for raw in (body or "").splitlines():
        line = raw.strip()
        while line:
            cleaned = re.sub(r"^(?:[-*•]|\[force\])\s*", "", line, flags=re.IGNORECASE).strip()
            if cleaned == line:
                break
            line = cleaned
        if line:
            notes.append(line)
    return notes or ["常规更新与优化"]


def pick_exe_asset(release):
    for asset in release.get("assets") or []:
        if (asset.get("name") or "").lower().endswith(".exe") and asset.get("browser_download_url"):
            return asset
    raise RuntimeError("Release 中没有可用的 .exe 附件")


def download_asset(asset, target):
    local_override = os.environ.get("UPDATE_ASSET_FILE")
    if local_override:
        with open(local_override, "rb") as source, open(target, "wb") as output:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                output.write(chunk)
        return

    headers = {"User-Agent": "CADVIP-version-json-bot/1.0", "Accept": "application/octet-stream"}
    token = os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(asset["browser_download_url"], headers=headers)
    with urllib.request.urlopen(request, timeout=180) as response, open(target, "wb") as output:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            output.write(chunk)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


def main():
    release = load_release()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    if event_name == "release" and release.get("prerelease"):
        print("changed=false\nversion={}\nskipped=prerelease".format(release.get("tag_name") or ""))
        return
    version = release_version(release.get("tag_name"))
    title = release.get("name") or ""
    body = release.get("body") or ""
    asset = pick_exe_asset(release)

    repo_root = Path(os.environ.get(
        "VERSION_JSON_ROOT",
        Path(__file__).resolve().parents[2],
    ))
    manifest_path = Path(os.environ.get("VERSION_JSON_PATH", repo_root / "version.json"))
    existing = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    existing_version = release_version(str(existing.get("version") or ""))
    if version_key(version) < version_key(existing_version):
        # 编辑旧 Release 的说明也会触发 edited 事件；不能把线上清单回退成旧版本。
        print("changed=false\nversion={}\nskipped=older-release".format(version))
        return

    # 这些字段归维护者所有，自动工作流永不覆盖。
    pan_url = existing.get("pan_url", "")
    pan_code = existing.get("pan_code", "")
    proxies = existing.get("download_proxies", DEFAULT_PROXIES)
    sponsor_afdian_url = existing.get("sponsor_afdian_url", "")
    sponsor_wechat_qr = existing.get("sponsor_wechat_qr", "")
    sponsor_xianyu_qr = existing.get("sponsor_xianyu_qr", "")
    trial_ep = existing.get("trial_ep")
    trial_cert_sha256 = existing.get("trial_cert_sha256")

    checksum = os.environ.get("UPDATE_ASSET_SHA256", "").strip().lower()
    if not checksum:
        raw_dir = Path(os.environ.get("RUNNER_TEMP", str(manifest_path.parent)))
        raw_dir.mkdir(parents=True, exist_ok=True)
        asset_path = raw_dir / ("cadvip-release-" + version + ".exe")
        download_asset(asset, asset_path)
        checksum = sha256_file(asset_path)
    if not re.fullmatch(r"[0-9a-f]{64}", checksum):
        raise ValueError("SHA-256 必须是 64 位小写十六进制")

    manifest = dict(existing)
    manifest.update({
        "version": version,
        "release_date": dt.datetime.now(BEIJING).strftime("%Y-%m-%d"),
        "force_update": "[force]" in (title + "\n" + body).lower(),
        "sha256": checksum,
        "changelog": parse_changelog(body),
        "github_url": asset["browser_download_url"],
        "download_proxies": proxies,
        "pan_url": pan_url,
        "pan_code": pan_code,
        "sponsor_afdian_url": sponsor_afdian_url,
        "sponsor_wechat_qr": sponsor_wechat_qr,
        "sponsor_xianyu_qr": sponsor_xianyu_qr,
    })
    manifest.pop("sponsor_links", None)
    for trial_key, trial_val in (("trial_ep", trial_ep), ("trial_cert_sha256", trial_cert_sha256)):
        if isinstance(trial_val, str) and trial_val:
            manifest[trial_key] = trial_val
    if existing.get("version") != version or existing.get("sha256") != checksum:
        # 版本或包哈希变化时丢弃旧签名；新签名由后续签名步骤生成并写入 signature 键。
        manifest.pop("signature", None)
    else:
        prev_sig = existing.get("signature")
        if isinstance(prev_sig, str) and prev_sig:
            manifest["signature"] = prev_sig
    serialized = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    old_text = manifest_path.read_text(encoding="utf-8")
    changed = serialized != old_text
    if changed:
        manifest_path.write_text(serialized, encoding="utf-8", newline="\n")

    output = os.environ.get("GITHUB_OUTPUT")
    lines = "changed={}\nversion={}\n".format("true" if changed else "false", version)
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(lines)
    print(lines, end="")


if __name__ == "__main__":
    main()
