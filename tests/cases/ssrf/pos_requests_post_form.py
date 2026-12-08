# expect: SSRF 确证
import requests

def view():
    target = request.form.get("target")
    requests.post(target, data={"k": "v"})
