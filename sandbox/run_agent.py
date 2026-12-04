r"""Chay agent tren VM 101 (thu nghiem doc lap truoc khi gan vao run_sample.py).

  python -m sandbox.run_agent --serial 10.10.10.106:5555 --package com.x --scripted kich_ban.json
  python -m sandbox.run_agent --serial ... --package ... --llm http://127.0.0.1:11434/v1 --model qwen2.5:7b
In ra MOT dong JSON (vet cua agent). Hook Frida va ket luan khong nam o day.
"""
import argparse
import json
import sys

from sandbox.adb import AdbDriver
from sandbox.agent import Agent, ScriptedModel
from sandbox.models import openai_compatible


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--serial", required=True)
    ap.add_argument("--package", required=True)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--scripted", help="tep JSON: danh sach cau tra loi dung lan luot (kich ban co dinh)")
    src.add_argument("--llm", help="base URL kieu OpenAI /v1 (Ollama, llama.cpp, dam may)")
    ap.add_argument("--model", default="local")
    ap.add_argument("--api-key-env")
    ap.add_argument("--steps", type=int, default=40)
    ap.add_argument("--min-steps", type=int, default=15)
    ap.add_argument("--deadline", type=float, default=None, help="han thoi gian tong (giay)")
    a = ap.parse_args(argv)
    model = (ScriptedModel(json.load(open(a.scripted, encoding="utf-8"))) if a.scripted
             else openai_compatible(a.llm, a.model, a.api_key_env))
    import time
    out = Agent(AdbDriver(a.serial), a.package, model, a.steps, min(a.min_steps, a.steps), sleep=time.sleep,
                deadline_s=a.deadline).run()
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
