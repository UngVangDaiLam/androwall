"""Lop model thay duoc cho agent. Moi model la ham messages -> chuoi.

openai_compatible(): dung cho MOI may chu theo chuan /v1/chat/completions: Ollama, llama.cpp
server, LM Studio (cuc bo) hoac API dam may. Chi gui TEXT giao dien (khong gui APK, khong gui log
Frida). Khoa API doc tu bien moi truong, khong in ra.
"""
import ipaddress
import json
import os
import urllib.parse
import urllib.request

# http:// chi cho may cuc bo / mang noi bo / Tailscale (100.64.0.0/10), vd Ollama
# http://100.x.y.z:11434/v1. Moi dia chi khac phai la https://.
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")


def check_base_url(base_url):
    parts = urllib.parse.urlsplit(str(base_url))
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ValueError("base_url phai co dang http(s)://may[:cong]/duong-dan, khong kem tai khoan")
    if parts.scheme == "https":
        return
    host = parts.hostname
    if host == "localhost":
        return
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("http:// chi dung voi dia chi IP noi bo; ten may phai dung https://") from None
    if not (ip.is_loopback or ip.is_private or ip in TAILSCALE_NET) or ip.is_unspecified:
        raise ValueError("http:// chi dung voi may cuc bo/mang noi bo/Tailscale")


def openai_compatible(base_url, model, api_key_env=None, timeout=120, opener=urllib.request.urlopen):
    check_base_url(base_url)
    key = os.environ.get(api_key_env, "") if api_key_env else ""

    def call(messages):
        body = json.dumps({"model": model, "messages": messages, "temperature": 0.2,
                           "response_format": {"type": "json_object"}, "max_tokens": 200}).encode("utf-8")
        req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=body, method="POST",
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": "Bearer " + key} if key else {})})
        with opener(req, timeout=timeout) as r:
            data = json.loads(r.read(1_000_000).decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    return call
