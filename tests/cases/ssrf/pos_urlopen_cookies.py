# expect: SSRF 确证
import urllib.request

def view():
    u = request.cookies.get("u")
    urllib.request.urlopen(u)
