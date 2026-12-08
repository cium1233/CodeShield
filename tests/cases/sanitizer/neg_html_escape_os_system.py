# expect: 不应确证（净化后污点被杀死）
import os
import shlex, html, yaml, json

def view():
    raw = request.args.get('q')
    safe = html.escape(raw)
    os.system('echo ' + str(safe))
