# expect: SSRF 确证
import httpx

def view():
    u = request.args.get("u")
    httpx.get(u)
