# expect: 安全配置 规则命中
import requests

def fetch():
    return requests.get("https://internal", verify=False)
