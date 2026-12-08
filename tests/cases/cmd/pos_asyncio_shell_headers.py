# expect: 命令注入 确证
import asyncio

def view():
    raw = request.headers.get("X")
    asyncio.create_subprocess_shell(raw)
