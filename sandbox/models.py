"""Lop model thay duoc cho agent. Moi model la ham messages -> chuoi.

openai_compatible(): dung cho MOI may chu theo chuan /v1/chat/completions: Ollama, llama.cpp
server, LM Studio (cuc bo) hoac API dam may. Chi gui TEXT giao dien (khong gui APK, khong gui log
Frida). Khoa API doc tu bien moi truong, khong in ra.
"""
import json
import os
import urllib.request


def openai_compatible(base_url, model, api_key_env=None, timeout=60, opener=urllib.request.urlopen):
    if not base_url.startswith(("http://127.0.0.1", "http://localhost", "http://10.", "https://")):
        raise ValueError("base_url phai la https:// hoac may cuc bo/mang noi bo")
    key = os.environ.get(api_key_env, "") if api_key_env else ""

    def call(messages):
        body = json.dumps({"model": model, "messages": messages, "temperature": 0.2,
                           "max_tokens": 200}).encode("utf-8")
        req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=body, method="POST",
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": "Bearer " + key} if key else {})})
        with opener(req, timeout=timeout) as r:
            data = json.loads(r.read(1_000_000).decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    return call
