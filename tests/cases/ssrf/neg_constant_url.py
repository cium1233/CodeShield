# expect: 无确证（常量地址请求，只出候选不升级）
import requests

def view():
    requests.get("https://api.example.com/health")
