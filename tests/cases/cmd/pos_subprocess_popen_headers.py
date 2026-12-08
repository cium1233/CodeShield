# expect: 命令注入 确证
import subprocess

def view():
    raw = request.headers.get("X")
    subprocess.Popen(raw, shell=True)
