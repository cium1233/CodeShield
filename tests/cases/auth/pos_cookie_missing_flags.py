# expect: 认证会话缺陷 确证
from flask import Response

def login(token):
    resp = Response()
    resp.set_cookie("session", token)
    return resp
