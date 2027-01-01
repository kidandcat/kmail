#!/usr/bin/env python3
"""
Consistent encrypted hot backup & restore for kmail (kernite-mail) to S3-compatible
Object Storage (pure Python 3 standard library, AWS SigV4, zero pip dependencies).

Environment variables (or --env-file):
  KM_S3_BUCKET
  KM_S3_ENDPOINT                (e.g. https://s3.example.com)
  KM_S3_REGION                  (e.g. us-east-1)
  KM_S3_PREFIX                  (default: kmail)
  KM_S3_ACCESS_KEY_ID
  KM_S3_SECRET_ACCESS_KEY
  KM_BACKUP_ENC_KEY             (required passphrase for AES-256-CBC PBKDF2 + HMAC-SHA256)
  KM_BACKUP_RETENTION_DAYS      (default: 7, keep all snapshots)
  KM_BACKUP_DAILY_RETENTION_DAYS (default: 30, keep 1 snapshot/day)
  KM_BACKUP_KEEP_MIN            (default: 16, always retain newest N snapshots)
  KM_DATA_DIR                   (default: /var/lib/kernite-mail)
  KM_ETC_DIR                    (default: /etc/kernite-mail)
  KM_API_BASE_URL               (default: https://127.0.0.1:8443)
  KM_TLS_SERVERNAME             (default: KM_HOSTNAME or mail.example.com)
  KM_BACKUP_KEY_FILE            (default: /etc/kernite-mail/keys/ops-full.json)
  KM_BACKUP_BIN                 (default: /opt/kernite-mail/kernite-mail)
  KM_LOCAL_BACKUP_DIR           (optional local encrypted archive cache)
  KM_BACKUP_SSE                 (1 to send x-amz-server-side-encryption: AES256; default: 1)

Subcommands:
  backup [--offline] [--no-prune]
  restore --out-dir <dir> [--key latest|<s3-key>]
  list
  verify-s3 [--key latest|<s3-key>]
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import http.client
import io
import json
import os
import pwd
import grp
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def _hmac_sha256_hex(key: str, data: bytes) -> str:
    mac_key = _hmac_sha256(key.encode("utf-8"), b"kmail-backup-hmac-v1")
    return hmac.new(mac_key, data, hashlib.sha256).hexdigest()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_env_file(path: str) -> None:
    p = Path(path)
    if not p.is_file():
        return
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        if k and k not in os.environ:
            os.environ[k] = v


def sanitize_error(msg: str, secrets_to_scrub: list[str]) -> str:
    out = re.sub(r"[\r\n\t]+", " ", str(msg))
    for s in secrets_to_scrub:
        if s and len(s) >= 6:
            out = out.replace(s, "<redacted>")
    out = re.sub(r"re_km_[A-Za-z0-9_]+", "<redacted>", out)
    return out[:180].strip()


class S3Client:
    """Minimal path-style S3 client with AWS Signature Version 4."""

    def __init__(
        self,
        endpoint: str,
        bucket: str,
        region: str,
        access_key: str,
        secret_key: str,
        timeout_s: int = 60,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.bucket = bucket.strip("/")
        self.region = region or "us-east-1"
        self.access_key = access_key
        self.secret_key = secret_key
        self.timeout_s = timeout_s
        parsed = urllib.parse.urlparse(self.endpoint)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError("Invalid KM_S3_ENDPOINT URL")
        self.host = parsed.netloc

    def _signed_request(
        self,
        method: str,
        key: str = "",
        query: dict[str, str] | None = None,
        body: bytes = b"",
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        now = dt.datetime.now(dt.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        clean_key = key.lstrip("/")
        if clean_key:
            canonical_uri = f"/{urllib.parse.quote(self.bucket, safe='')}/{urllib.parse.quote(clean_key, safe='/~-._')}"
        else:
            canonical_uri = f"/{urllib.parse.quote(self.bucket, safe='')}"

        qitems = sorted((query or {}).items())
        canonical_qs = "&".join(
            f"{urllib.parse.quote(k, safe='~-._')}={urllib.parse.quote(v, safe='~-._')}"
            for k, v in qitems
        )

        payload_hash = _sha256_hex(body)
        headers: dict[str, str] = {
            "host": self.host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if extra_headers:
            for k, v in extra_headers.items():
                headers[k.lower()] = v.strip()

        sorted_h = sorted(headers.items())
        canonical_headers = "".join(f"{k}:{v}\n" for k, v in sorted_h)
        signed_headers = ";".join(k for k, _ in sorted_h)
        canonical_req = "\n".join(
            [method, canonical_uri, canonical_qs, canonical_headers, signed_headers, payload_hash]
        )
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                _sha256_hex(canonical_req.encode("utf-8")),
            ]
        )

        k_date = _hmac_sha256(("AWS4" + self.secret_key).encode("utf-8"), date_stamp.encode("utf-8"))
        k_region = _hmac_sha256(k_date, self.region.encode("utf-8"))
        k_service = _hmac_sha256(k_region, b"s3")
        k_signing = _hmac_sha256(k_service, b"aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        auth_hdr = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        url = f"{self.endpoint}{canonical_uri}"
        if canonical_qs:
            url += f"?{canonical_qs}"

        req_headers = {k: v for k, v in headers.items() if k != "host"}
        req_headers["Authorization"] = auth_hdr
        req = urllib.request.Request(
            url,
            data=body if method in ("PUT", "POST") else None,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                return resp.status, resp.read(), dict(resp.headers.items())
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers.items())

    def put_object(
        self, key: str, data: bytes, content_type: str = "application/octet-stream", sse: bool = True
    ) -> None:
        hdrs = {"content-type": content_type}
        if sse:
            hdrs["x-amz-server-side-encryption"] = "AES256"
        status, body, _ = self._signed_request("PUT", key=key, body=data, extra_headers=hdrs)
        if status not in (200, 201, 204):
            raise RuntimeError(f"S3 PUT {key} failed ({status}): {body[:200]!r}")

    def get_object(self, key: str) -> bytes | None:
        status, body, _ = self._signed_request("GET", key=key)
        if status == 404:
            return None
        if status != 200:
            raise RuntimeError(f"S3 GET {key} failed ({status}): {body[:200]!r}")
        return body

    def delete_object(self, key: str) -> None:
        status, body, _ = self._signed_request("DELETE", key=key)
        if status not in (200, 204, 404):
            raise RuntimeError(f"S3 DELETE {key} failed ({status}): {body[:200]!r}")

    def list_objects(self, prefix: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        token: str | None = None
        while True:
            q: dict[str, str] = {"list-type": "2", "prefix": prefix}
            if token:
                q["continuation-token"] = token
            status, body, _ = self._signed_request("GET", key="", query=q)
            if status != 200:
                raise RuntimeError(f"S3 LIST {prefix} failed ({status}): {body[:200]!r}")
            root = ET.fromstring(body)
            ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
            for item in root.findall(f"{ns}Contents"):
                k_el = item.find(f"{ns}Key")
                lm_el = item.find(f"{ns}LastModified")
                sz_el = item.find(f"{ns}Size")
                if k_el is None or k_el.text is None:
                    continue
                out.append(
                    {
                        "key": k_el.text,
                        "last_modified": lm_el.text if lm_el is not None else "",
                        "size": int(sz_el.text) if (sz_el is not None and sz_el.text) else 0,
                    }
                )
            trunc = root.find(f"{ns}IsTruncated")
            if trunc is not None and (trunc.text or "").lower() == "true":
                nxt = root.find(f"{ns}NextContinuationToken")
                token = nxt.text if nxt is not None else None
                if not token:
                    break
            else:
                break
        return out


def s3_from_env() -> tuple[S3Client, str]:
    bucket = os.environ.get("KM_S3_BUCKET", "").strip()
    endpoint = os.environ.get("KM_S3_ENDPOINT", "").strip()
    region = os.environ.get("KM_S3_REGION", "us-east-1").strip()
    access = os.environ.get("KM_S3_ACCESS_KEY_ID", "").strip()
    secret = os.environ.get("KM_S3_SECRET_ACCESS_KEY", "").strip()
    prefix = os.environ.get("KM_S3_PREFIX", "kmail").strip().strip("/")
    missing = [
        n
        for n, v in [
            ("KM_S3_BUCKET", bucket),
            ("KM_S3_ENDPOINT", endpoint),
            ("KM_S3_ACCESS_KEY_ID", access),
            ("KM_S3_SECRET_ACCESS_KEY", secret),
        ]
        if not v
    ]
    if missing:
        raise RuntimeError(f"Missing S3 environment variables: {', '.join(missing)}")
    return S3Client(endpoint, bucket, region, access, secret), prefix


def encrypt_bytes(data: bytes, passphrase: str) -> bytes:
    env = dict(os.environ)
    env["KM_ENC_PASS"] = passphrase
    p = subprocess.run(
        [
            "openssl", "enc", "-aes-256-cbc", "-pbkdf2",
            "-iter", "200000", "-md", "sha256", "-salt",
            "-pass", "env:KM_ENC_PASS",
        ],
        input=data,
        capture_output=True,
        env=env,
    )
    if p.returncode != 0:
        raise RuntimeError(f"openssl encrypt failed: {p.stderr.decode('utf-8', 'replace')[:120]}")
    if not p.stdout.startswith(b"Salted__"):
        raise RuntimeError("openssl output missing Salted__ header")
    return p.stdout


def decrypt_bytes(data: bytes, passphrase: str) -> bytes:
    if not data.startswith(b"Salted__"):
        raise RuntimeError("Ciphertext missing Salted__ header")
    env = dict(os.environ)
    env["KM_ENC_PASS"] = passphrase
    p = subprocess.run(
        [
            "openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2",
            "-iter", "200000", "-md", "sha256", "-salt",
            "-pass", "env:KM_ENC_PASS",
        ],
        input=data,
        capture_output=True,
        env=env,
    )
    if p.returncode != 0:
        raise RuntimeError("openssl decrypt failed (wrong key or corrupt ciphertext)")
    return p.stdout


def _chown_mail_user(path: Path) -> None:
    if os.geteuid() != 0:
        return
    try:
        uid = pwd.getpwnam("kernite-mail").pw_uid
        gid = grp.getgrnam("kernite-mail").gr_gid
        os.chown(path, uid, gid)
    except KeyError:
        pass


def write_health_status(data_dir: Path, payload: dict[str, Any]) -> None:
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        out = data_dir / "backup-health.json"
        tmp = data_dir / ".backup-health.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        _chown_mail_user(tmp)
        os.replace(tmp, out)
    except OSError as e:
        print(f"warning: failed writing backup-health.json: {e}", file=sys.stderr)


def _dir_bytes(path: Path) -> int:
    total = 0
    if not path.is_dir():
        return 0
    for p in path.rglob("*"):
        if p.is_file():
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def _write_disk_health(data_dir: Path) -> dict[str, Any]:
    data_dir.mkdir(parents=True, exist_ok=True)
    vfs = os.statvfs(str(data_dir))
    total_b = vfs.f_blocks * vfs.f_frsize
    avail_b = vfs.f_bavail * vfs.f_frsize
    free_pct = int((avail_b * 100) // total_b) if total_b > 0 else 0
    free_mb = int(avail_b // (1024 * 1024))
    db_bytes = 0
    for name in ("mail.db", "mail.db-wal", "mail.db-shm"):
        fp = data_dir / name
        if fp.is_file():
            try:
                db_bytes += fp.stat().st_size
            except OSError:
                pass
    spool_bytes = _dir_bytes(data_dir / "inbound") + _dir_bytes(data_dir / "att") + _dir_bytes(data_dir / "queue")
    now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
    out = data_dir / "disk-health.json"
    est_growth_mb_day = 0
    if out.is_file():
        try:
            prev = json.loads(out.read_text(encoding="utf-8"))
            prev_ts = int(prev.get("ts", 0) or 0)
            prev_db = int(prev.get("db_bytes", 0) or 0)
            prev_sp = int(prev.get("spool_bytes", 0) or 0)
            dt_s = now_ts - prev_ts
            if dt_s >= 300:
                delta_b = max(0, (db_bytes + spool_bytes) - (prev_db + prev_sp))
                est_growth_mb_day = int((delta_b * 86400) // (dt_s * 1024 * 1024))
            else:
                est_growth_mb_day = int(prev.get("est_growth_mb_day", 0) or 0)
        except Exception:
            est_growth_mb_day = 0
    payload = {
        "free_pct": free_pct,
        "free_mb": free_mb,
        "db_bytes": db_bytes,
        "spool_bytes": spool_bytes,
        "est_growth_mb_day": est_growth_mb_day,
        "ts": now_ts,
    }
    tmp = data_dir / ".disk-health.json.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(payload, f)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    _chown_mail_user(tmp)
    os.replace(tmp, out)
    return payload


def cmd_disk_check(args: argparse.Namespace) -> int:
    data_dir = Path(os.environ.get("KM_DATA_DIR", "/var/lib/kernite-mail"))
    payload = _write_disk_health(data_dir)
    print(json.dumps({"ok": True, **payload}))
    return 0


def read_prev_health(data_dir: Path) -> dict[str, Any]:
    p = data_dir / "backup-health.json"
    if not p.is_file():
        return {"ok": False, "last_ok_ts": 0, "enc_bytes": 0, "snapshots": 0, "error": ""}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"ok": False, "last_ok_ts": 0, "enc_bytes": 0, "snapshots": 0, "error": ""}


def trigger_hot_backup(api_base: str, sni_host: str, key_file: str) -> str:
    kd = json.loads(Path(key_file).read_text(encoding="utf-8"))
    api_key = kd.get("api_key", "")
    if not api_key:
        raise RuntimeError("api_key missing in KM_BACKUP_KEY_FILE")
    parsed = urllib.parse.urlparse(api_base)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        class SNIConn(http.client.HTTPSConnection):
            def connect(self) -> None:
                sock = socket.create_connection((self.host, self.port), self.timeout)
                self.sock = ctx.wrap_socket(sock, server_hostname=sni_host or host)
        conn: http.client.HTTPConnection = SNIConn(host, port, timeout=30)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        conn.request("POST", "/admin/backup", body=b"{}", headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        })
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        if resp.status != 200:
            raise RuntimeError(f"POST /admin/backup returned HTTP {resp.status}: {body[:120]}")
        meta = json.loads(body)
        return str(meta["stage_dir"])
    finally:
        conn.close()


def trigger_offline_backup(data_dir: Path, bin_path: str, stage_dir: Path) -> str:
    stage_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(stage_dir, 0o700)
    if os.geteuid() == 0:
        _chown_mail_user(stage_dir)
        cmd = ["su", "-s", "/bin/sh", "kernite-mail", "-c", f"'{bin_path}' backup '{stage_dir}' --data-dir '{data_dir}'"]
    else:
        cmd = [bin_path, "backup", str(stage_dir), "--data-dir", str(data_dir)]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"offline backup failed: {p.stderr.strip()[:120]}")
    return str(stage_dir)


def build_tar_gz(data_stage: Path, etc_dir: Path) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        if not data_stage.is_dir():
            raise RuntimeError(f"backup stage dir missing: {data_stage}")
        for root, dirs, files in os.walk(data_stage):
            dirs.sort()
            files.sort()
            rel_root = Path(root).relative_to(data_stage)
            for dn in dirs:
                dp = Path(root) / dn
                if dp.is_symlink():
                    continue
                tf.add(dp, arcname=str(Path("data") / rel_root / dn), recursive=False)
            for fn in files:
                fp = Path(root) / fn
                if fp.is_symlink():
                    continue
                arcname = str(Path("data") / rel_root / fn)
                tf.add(fp, arcname=arcname, recursive=False)
        if etc_dir.is_dir():
            for root, dirs, files in os.walk(etc_dir):
                dirs.sort()
                files.sort()
                rel_root = Path(root).relative_to(etc_dir)
                for fn in files:
                    fp = Path(root) / fn
                    if fp.is_symlink():
                        continue
                    arcname = str(Path("etc") / "kernite-mail" / rel_root / fn)
                    tf.add(fp, arcname=arcname, recursive=False)
    return buf.getvalue()


def parse_iso8601(ts: str) -> dt.datetime | None:
    if not ts:
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return dt.datetime.fromisoformat(s)
    except ValueError:
        return None


def prune_snapshots(s3: S3Client, prefix: str, keep_full_days: int, keep_daily_days: int, keep_min: int) -> int:
    objs = [
        o for o in s3.list_objects(f"{prefix}/snapshots/")
        if o["key"].endswith(".tar.gz.enc")
    ]
    objs.sort(key=lambda o: o["key"], reverse=True)
    now = dt.datetime.now(dt.timezone.utc)
    full_cutoff = now - dt.timedelta(days=keep_full_days)
    daily_cutoff = now - dt.timedelta(days=keep_daily_days)
    kept_days: set[str] = set()
    pruned = 0
    for idx, obj in enumerate(objs):
        if idx < keep_min:
            continue
        lm = parse_iso8601(obj.get("last_modified", ""))
        if lm is None:
            continue
        if lm >= full_cutoff:
            continue
        day_key = lm.strftime("%Y-%m-%d")
        if lm >= daily_cutoff and day_key not in kept_days:
            kept_days.add(day_key)
            continue
        s3.delete_object(obj["key"])
        pruned += 1
    return pruned


def cmd_backup(args: argparse.Namespace) -> int:
    data_dir = Path(os.environ.get("KM_DATA_DIR", "/var/lib/kernite-mail"))
    etc_dir = Path(os.environ.get("KM_ETC_DIR", "/etc/kernite-mail"))
    api_base = os.environ.get("KM_API_BASE_URL", "https://127.0.0.1:8443")
    sni_host = os.environ.get("KM_TLS_SERVERNAME") or os.environ.get("KM_HOSTNAME") or "mail.example.com"
    key_file = os.environ.get("KM_BACKUP_KEY_FILE", "/etc/kernite-mail/keys/ops-full.json")
    bin_path = os.environ.get("KM_BACKUP_BIN", "/opt/kernite-mail/kernite-mail")
    local_dir_s = os.environ.get("KM_LOCAL_BACKUP_DIR", "").strip()
    sse = os.environ.get("KM_BACKUP_SSE", "1").strip() in ("1", "true", "yes")
    keep_full = int(os.environ.get("KM_BACKUP_RETENTION_DAYS", "7"))
    keep_daily = int(os.environ.get("KM_BACKUP_DAILY_RETENTION_DAYS", "30"))
    keep_min = int(os.environ.get("KM_BACKUP_KEEP_MIN", "16"))
    enc_key = os.environ.get("KM_BACKUP_ENC_KEY", "").strip()
    s3_secret = os.environ.get("KM_S3_SECRET_ACCESS_KEY", "").strip()
    prev = read_prev_health(data_dir)
    scrub = [enc_key, s3_secret]

    tmp_stage_ctx = None
    try:
        if not enc_key:
            raise RuntimeError("KM_BACKUP_ENC_KEY is required")
        s3, prefix = s3_from_env()
        if args.offline:
            tmp_stage_ctx = tempfile.TemporaryDirectory(prefix="km-offline-stage-")
            stage_path = Path(trigger_offline_backup(data_dir, bin_path, Path(tmp_stage_ctx.name)))
            mode = "offline"
        else:
            stage_path = Path(trigger_hot_backup(api_base, sni_host, key_file))
            mode = "hot"

        raw_tar = build_tar_gz(stage_path, etc_dir)
        raw_sha = _sha256_hex(raw_tar)
        enc_blob = encrypt_bytes(raw_tar, enc_key)
        blob_sha = _sha256_hex(enc_blob)
        blob_hmac = _hmac_sha256_hex(enc_key, enc_blob)

        now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
        stamp = dt.datetime.fromtimestamp(now_ts, tz=dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        snap_key = f"{prefix}/snapshots/{stamp}.tar.gz.enc"
        latest_key = f"{prefix}/latest.json"

        s3.put_object(snap_key, enc_blob, content_type="application/octet-stream", sse=sse)
        manifest = {
            "version": 1,
            "key": snap_key,
            "created_at": now_ts,
            "mode": mode,
            "raw_bytes": len(raw_tar),
            "raw_sha256": raw_sha,
            "enc_bytes": len(enc_blob),
            "blob_sha256": blob_sha,
            "blob_hmac_sha256": blob_hmac,
            "cipher": "aes-256-cbc-pbkdf2-sha256-200000",
        }
        s3.put_object(
            latest_key,
            json.dumps(manifest, indent=2).encode("utf-8"),
            content_type="application/json",
            sse=sse,
        )

        # Confirm persistence externally by reading latest.json back from S3.
        readback = s3.get_object(latest_key)
        if readback is None:
            raise RuntimeError("S3 read-back of latest.json returned 404")
        rb_json = json.loads(readback.decode("utf-8"))
        if rb_json.get("blob_sha256") != blob_sha:
            raise RuntimeError("S3 read-back blob_sha256 mismatch")

        pruned = 0
        if not args.no_prune:
            pruned = prune_snapshots(s3, prefix, keep_full, keep_daily, keep_min)
        snaps = len([o for o in s3.list_objects(f"{prefix}/snapshots/") if o["key"].endswith(".tar.gz.enc")])

        if local_dir_s:
            ld = Path(local_dir_s)
            ld.mkdir(parents=True, exist_ok=True)
            out_local = ld / f"kernite-mail-{stamp}.tar.gz.enc"
            fd = os.open(out_local, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(enc_blob)
            local_files = sorted(ld.glob("kernite-mail-*.tar.gz.enc"), reverse=True)
            for old in local_files[keep_min:]:
                old.unlink(missing_ok=True)

        health = {
            "ok": True,
            "last_ok_ts": now_ts,
            "enc_bytes": len(enc_blob),
            "snapshots": snaps,
            "error": "",
        }
        write_health_status(data_dir, health)
        _write_disk_health(data_dir)
        print(json.dumps({**manifest, "snapshots": snaps, "pruned": pruned, "ok": True}))
        return 0
    except Exception as exc:
        err_msg = sanitize_error(str(exc), scrub)
        health = {
            "ok": False,
            "last_ok_ts": int(prev.get("last_ok_ts", 0) or 0),
            "enc_bytes": int(prev.get("enc_bytes", 0) or 0),
            "snapshots": int(prev.get("snapshots", 0) or 0),
            "error": err_msg,
        }
        write_health_status(data_dir, health)
        print(json.dumps({"ok": False, "error": err_msg}), file=sys.stderr)
        return 1
    finally:
        if tmp_stage_ctx is not None:
            tmp_stage_ctx.cleanup()


def _download_and_verify(target_key: str) -> tuple[bytes, dict[str, Any]]:
    enc_key = os.environ.get("KM_BACKUP_ENC_KEY", "").strip()
    if not enc_key:
        raise RuntimeError("KM_BACKUP_ENC_KEY is required")
    s3, prefix = s3_from_env()
    manifest: dict[str, Any] = {}
    if target_key == "latest":
        mb = s3.get_object(f"{prefix}/latest.json")
        if mb is None:
            raise RuntimeError(f"No latest.json at {prefix}/latest.json")
        manifest = json.loads(mb.decode("utf-8"))
        target_key = manifest["key"]
    blob = s3.get_object(target_key)
    if blob is None:
        raise RuntimeError(f"Snapshot missing in S3: {target_key}")
    if not blob.startswith(b"Salted__"):
        raise RuntimeError("Snapshot is not OpenSSL Salted__ ciphertext")
    if manifest.get("blob_sha256") and _sha256_hex(blob) != manifest["blob_sha256"]:
        raise RuntimeError("Ciphertext SHA-256 mismatch")
    if manifest.get("blob_hmac_sha256"):
        got_mac = _hmac_sha256_hex(enc_key, blob)
        if not hmac.compare_digest(got_mac, manifest["blob_hmac_sha256"]):
            raise RuntimeError("Ciphertext HMAC-SHA256 verification failed")
    raw_tar = decrypt_bytes(blob, enc_key)
    if manifest.get("raw_sha256") and _sha256_hex(raw_tar) != manifest["raw_sha256"]:
        raise RuntimeError("Decrypted tar.gz SHA-256 mismatch")
    return raw_tar, {**manifest, "resolved_key": target_key, "enc_bytes": len(blob), "raw_bytes": len(raw_tar)}


def _safe_extract_tar_gz(raw_tar: bytes, out_dir: Path) -> int:
    out_root = out_dir.resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    count = 0
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:gz") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise RuntimeError(f"Refusing unsafe tar member type: {member.name}")
            if member.name.startswith("/") or ".." in Path(member.name).parts:
                raise RuntimeError(f"Refusing unsafe tar path: {member.name}")
            dest = (out_root / member.name).resolve()
            if not str(dest).startswith(str(out_root) + os.sep):
                raise RuntimeError(f"Tar path escapes destination: {member.name}")
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                dest.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, member.mode & 0o777)
                with os.fdopen(fd, "wb") as f:
                    shutil.copyfileobj(src, f)
                count += 1
    if (out_root / "data" / "mail.db").is_file():
        for sub in ("keys", "queue", "inbound", "att"):
            (out_root / "data" / sub).mkdir(parents=True, exist_ok=True)
    return count


def cmd_list(_args: argparse.Namespace) -> int:
    s3, prefix = s3_from_env()
    latest = None
    mb = s3.get_object(f"{prefix}/latest.json")
    if mb is not None:
        latest = json.loads(mb.decode("utf-8"))
    objs = sorted(
        [o for o in s3.list_objects(f"{prefix}/snapshots/") if o["key"].endswith(".tar.gz.enc")],
        key=lambda o: o["key"],
        reverse=True,
    )
    print(json.dumps({"latest": latest, "count": len(objs), "snapshots": objs}, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    raw_tar, info = _download_and_verify(args.key)
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:gz") as tf:
        names = [m.name for m in tf.getmembers() if m.isfile()]
    data_files = [n for n in names if n.startswith("data/")]
    etc_files = [n for n in names if n.startswith("etc/kernite-mail/")]
    print(json.dumps({
        "ok": True,
        "key": info["resolved_key"],
        "created_at": info.get("created_at"),
        "enc_bytes": info["enc_bytes"],
        "raw_bytes": info["raw_bytes"],
        "data_files": len(data_files),
        "etc_files": len(etc_files),
        "has_mail_db": "data/mail.db" in data_files,
    }))
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    raw_tar, info = _download_and_verify(args.key)
    extracted = _safe_extract_tar_gz(raw_tar, Path(args.out_dir))
    print(json.dumps({
        "ok": True,
        "key": info["resolved_key"],
        "created_at": info.get("created_at"),
        "out_dir": args.out_dir,
        "extracted_files": extracted,
    }))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="kmail encrypted hot S3 backup/restore")
    p.add_argument("--env-file", default="/etc/kernite-mail/backup-s3.env")
    sub = p.add_subparsers(dest="cmd", required=True)

    pb = sub.add_parser("backup")
    pb.add_argument("--offline", action="store_true")
    pb.add_argument("--no-prune", action="store_true")
    pb.set_defaults(func=cmd_backup)

    pl = sub.add_parser("list")
    pl.set_defaults(func=cmd_list)

    pv = sub.add_parser("verify-s3")
    pv.add_argument("--key", default="latest")
    pv.set_defaults(func=cmd_verify)

    pr = sub.add_parser("restore")
    pr.add_argument("--out-dir", required=True)
    pr.add_argument("--key", default="latest")
    pr.set_defaults(func=cmd_restore)

    pd = sub.add_parser("disk-check")
    pd.set_defaults(func=cmd_disk_check)

    args = p.parse_args()
    load_env_file(args.env_file)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
