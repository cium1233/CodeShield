# expect: 无确证（经 shlex.quote 净化后不再有 shell 注入风险）
import os
import shlex


def run():
    u = request.args.get("u")
    os.system(shlex.quote(u))
