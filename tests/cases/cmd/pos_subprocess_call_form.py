# expect: 命令注入 确证
import subprocess

def view():
    raw = request.form.get("f")
    subprocess.call(raw, shell=True)
