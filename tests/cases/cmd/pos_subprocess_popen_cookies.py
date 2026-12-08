# expect: 命令注入 确证
import subprocess

def view():
    raw = request.cookies.get("c")
    subprocess.Popen(raw, shell=True)
