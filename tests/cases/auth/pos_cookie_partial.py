# expect: 认证会话缺陷 确证（仅设 HttpOnly，缺 Secure/SameSite）
from flask import Response

def login(token):
    resp = Response()
    resp.set_cookie("session", token, httponly=True)
    return resp
