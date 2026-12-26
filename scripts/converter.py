#!/usr/bin/env python3
"""
تبدیل کانفیگ کلش به ساب‌کریپشن v2rayng
"""

import os
import sys
import json
import base64
import time
import traceback
from datetime import datetime, timedelta
from urllib.parse import quote
from typing import Dict, Any, List, Optional

import yaml
import requests


# ═══════════════════════════════════════════════════════════════
#  تنظیمات — این‌ها رو ویرایش کن
# ═══════════════════════════════════════════════════════════════

# 🔴 این خط رو با آدرس واقعی ریپوی خودت عوض کن!
CLASH_SOURCE_URL = "https://raw.githubusercontent.com/USERNAME/REPO/main/output/clash_config.yaml"

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
LOG_DIR = os.path.join(OUTPUT_DIR, "logs")

V2RAYNG_SUB = os.path.join(OUTPUT_DIR, "v2rayng_sub.txt")
V2RAYNG_RAW = os.path.join(OUTPUT_DIR, "v2rayng_raw.txt")
V2RAYNG_ALL = os.path.join(OUTPUT_DIR, "v2rayng_all.txt")

LOG_RETENTION_DAYS = 7
HTTP_TIMEOUT = 30


# ═══════════════════════════════════════════════════════════════
#  Logger
# ═══════════════════════════════════════════════════════════════

class Logger:
    def __init__(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        self.deleted_logs = self._clean_old_logs()

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = os.path.join(LOG_DIR, f"convert_{ts}.log")
        self.latest_file = os.path.join(LOG_DIR, "latest.log")

        self.log_fd = open(self.log_file, "w", encoding="utf-8")
        self.latest_fd = open(self.latest_file, "w", encoding="utf-8")

    def _clean_old_logs(self) -> int:
        cutoff = datetime.now() - timedelta(days=LOG_RETENTION_DAYS)
        deleted = 0
        try:
            for fname in os.listdir(LOG_DIR):
                if not fname.endswith(".log"):
                    continue
                fpath = os.path.join(LOG_DIR, fname)
                try:
                    mtime = datetime.fromtimestamp(os.path.getmtime(fpath))
                    if mtime < cutoff:
                        os.remove(fpath)
                        deleted += 1
                except Exception:
                    continue
        except Exception:
            pass
        return deleted

    def log(self, msg: str, level: str = "INFO"):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] [{level}] {msg}"
        print(line)
        try:
            self.log_fd.write(line + "\n")
            self.log_fd.flush()
            self.latest_fd.write(line + "\n")
            self.latest_fd.flush()
        except Exception:
            pass

    def close(self):
        try:
            self.log_fd.close()
            self.latest_fd.close()
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════
#  تبدیل پروکسی کلش → URI v2rayng
# ═══════════════════════════════════════════════════════════════

def proxy_to_uri(proxy: Dict[str, Any]) -> Optional[str]:
    try:
        ptype = str(proxy.get("type", "")).lower()
        server = str(proxy.get("server", "")).strip()
        port = int(proxy.get("port", 0))
        name = str(proxy.get("name", f"{server}:{port}"))

        if not server or not port:
            return None

        if ptype == "vmess":
            ws_opts = proxy.get("ws-opts", {}) or {}
            headers = ws_opts.get("headers", {}) or {}
            data = {
                "v": "2",
                "ps": name,
                "add": server,
                "port": str(port),
                "id": proxy.get("uuid", ""),
                "aid": str(max(int(proxy.get("alterId", 4) or 4), 4)),
                "scy": proxy.get("cipher", "auto"),
                "net": proxy.get("network", "tcp") or "tcp",
                "type": "none",
                "host": headers.get("Host", "") or "",
                "path": ws_opts.get("path", "/") if proxy.get("network") == "ws" else "",
                "tls": "tls" if proxy.get("tls", False) else "",
                "sni": proxy.get("sni", "") or "",
            }
            j = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
            return "vmess://" + base64.b64encode(j.encode()).decode()

        elif ptype == "vless":
            uuid = proxy.get("uuid", "")
            if not uuid:
                return None
            params = ["encryption=none"]
            if proxy.get("tls", False):
                params.append("security=tls")
                sni = proxy.get("sni") or (proxy.get("ws-opts", {}) or {}).get("headers", {}).get("Host", "")
                if sni:
                    params.append(f"sni={sni}")
            else:
                params.append("security=none")
            network = proxy.get("network", "tcp") or "tcp"
            params.append(f"type={network}")
            if network == "ws":
                ws = proxy.get("ws-opts", {}) or {}
                params.append(f"path={quote(ws.get('path', '/') or '/')}")
                host = (ws.get("headers", {}) or {}).get("Host", "")
                if host:
                    params.append(f"host={host}")
            return f"vless://{uuid}@{server}:{port}?{'&'.join(params)}#{quote(name)}"

        elif ptype == "ss":
            cipher = proxy.get("cipher", "")
            password = proxy.get("password", "")
            if not cipher or not password:
                return None
            userinfo = base64.b64encode(f"{cipher}:{password}".encode()).decode().rstrip("=")
            return f"ss://{userinfo}@{server}:{port}#{quote(name)}"

        elif ptype == "trojan":
            password = proxy.get("password", "")
            if not password:
                return None
            params = []
            sni = proxy.get("sni", "")
            if sni:
                params.append(f"sni={sni}")
            network = proxy.get("network", "tcp") or "tcp"
            params.append(f"type={network}")
            q = ("?" + "&".join(params)) if params else ""
            return f"trojan://{quote(password, safe='')}@{server}:{port}{q}#{quote(name)}"

        elif ptype in ("http", "socks5"):
            return f"{ptype}://{server}:{port}#{quote(name)}"

        return None
    except Exception:
        return None


# ═══════════════════════════════════════════════════════════════
#  دریافت و پارس کانفیگ کلش
# ═══════════════════════════════════════════════════════════════

def fetch_clash_config(url: str, logger: Logger) -> Optional[Dict[str, Any]]:
    for attempt in range(3):
        try:
            logger.log(f"📥 دریافت کانفیگ از {url} (تلاش {attempt + 1}/3)...")
            r = requests.get(url, timeout=HTTP_TIMEOUT)
            if r.status_code != 200:
                logger.log(f"⚠️ وضعیت HTTP: {r.status_code}", "WARNING")
                time.sleep(3)
                continue
            config = yaml.safe_load(r.text)
            if not config or "proxies" not in config:
                logger.log("⚠️ ساختار کانفیگ نامعتبر است", "WARNING")
                time.sleep(3)
                continue
            logger.log(f"✅ کانفیگ دریافت شد ({len(config['proxies'])} پروکسی)")
            return config
        except requests.exceptions.Timeout:
            logger.log(f"⏱️ تایم‌اوت در تلاش {attempt + 1}/3", "WARNING")
            time.sleep(3)
        except requests.exceptions.ConnectionError as e:
            logger.log(f"🔌 خطای اتصال: {str(e)[:80]}", "WARNING")
            time.sleep(3)
        except yaml.YAMLError as e:
            logger.log(f"📄 خطای پارس YAML: {str(e)[:80]}", "ERROR")
            time.sleep(3)
        except Exception as e:
            logger.log(f"❌ خطای غیرمنتظره: {str(e)[:80]}", "ERROR")
            time.sleep(3)

    logger.log("❌ دریافت کانفیگ بعد از ۳ تلاش ناموفق بود", "ERROR")
    return None


# ═══════════════════════════════════════════════════════════════
#  پردازش و ذخیره خروجی
# ═══════════════════════════════════════════════════════════════

def convert_proxies(proxies: List[Dict[str, Any]], logger: Logger) -> List[str]:
    uris = []
    failed = 0
    for proxy in proxies:
        uri = proxy_to_uri(proxy)
        if uri:
            uris.append(uri)
        else:
            failed += 1
    logger.log(f"🔄 تبدیل: {len(uris)} موفق | {failed} ناموفق")
    return uris


def save_outputs(uris: List[str], logger: Logger):
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    try:
        with open(V2RAYNG_RAW, "w", encoding="utf-8") as f:
            f.write("\n".join(uris))
        logger.log(f"💾 {V2RAYNG_RAW} ({len(uris)} URI)")

        b64 = base64.b64encode("\n".join(uris).encode()).decode()
        with open(V2RAYNG_SUB, "w", encoding="utf-8") as f:
            f.write(b64)
        logger.log(f"💾 {V2RAYNG_SUB} (Base64، {len(b64)} کاراکتر)")

        repo = os.environ.get("GITHUB_REPOSITORY", "USERNAME/REPO")
        url = f"https://raw.githubusercontent.com/{repo}/main/output/v2rayng_sub.txt"
        with open(os.path.join(OUTPUT_DIR, "v2rayng_url.txt"), "w", encoding="utf-8") as f:
            f.write(url)
        logger.log(f"🔗 لینک سابسکرایب: {url}")
        return True
    except Exception as e:
        logger.log(f"❌ خطا در ذخیره خروجی: {e}", "ERROR")
        return False


# ═══════════════════════════════════════════════════════════════
#  اجرای اصلی
# ═══════════════════════════════════════════════════════════════

def run() -> int:
    logger = Logger()
    try:
        logger.log("=" * 70)
        logger.log("🚀 شروع تبدیل کلش به v2rayng")
        logger.log(f"📅 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        logger.log(f"🗑️ لاگ‌های قدیمی حذف شده: {logger.deleted_logs}")
        logger.log("=" * 70)

        config = fetch_clash_config(CLASH_SOURCE_URL, logger)
        if not config:
            logger.log("⚠️ ادامه نمی‌دیم. خروجی قبلی دست‌نخورده می‌مونه.", "WARNING")
            return 1

        uris = convert_proxies(config.get("proxies", []), logger)
        if not uris:
            logger.log("⚠️ هیچ URI معتبری تولید نشد", "WARNING")
            return 1

        if not save_outputs(uris, logger):
            return 1

        logger.log("=" * 70)
        logger.log("✅ تبدیل با موفقیت انجام شد")
        logger.log("=" * 70)
        return 0

    except Exception as e:
        logger.log(f"❌ خطای بحرانی: {e}", "ERROR")
        logger.log(traceback.format_exc(), "ERROR")
        return 1
    finally:
        logger.close()


if __name__ == "__main__":
    sys.exit(run())
