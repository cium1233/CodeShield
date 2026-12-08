# expect: 命令注入 确证
import subprocess

def view():
    raw = request.json
    subprocess.Popen(raw, shell=True)
