# expect: 命令注入 确证
import asyncio

async def view():
    u = request.args.get("u")
    await asyncio.create_subprocess_shell("curl " + u)
