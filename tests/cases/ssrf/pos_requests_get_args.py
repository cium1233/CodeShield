# expect: SSRF 确证
import requests

def view():
    url = request.args.get("url")
    requests.get(url)
