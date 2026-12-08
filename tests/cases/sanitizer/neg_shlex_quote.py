# expect: 不应确证（shlex.quote 转义）
import subprocess
import shlex

def view():
    u = request.args.get("u")
    subprocess.run("ls " + shlex.quote(u), shell=True)
