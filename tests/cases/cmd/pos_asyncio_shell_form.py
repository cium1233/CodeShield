# expect: 命令注入 确证
import asyncio

def view():
    raw = request.form.get("f")
    asyncio.create_subprocess_shell(raw)
