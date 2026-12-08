# expect: 无确证（Cookie 三项安全标志齐全）
from flask import Response

def login(token):
    resp = Response()
    resp.set_cookie("session", token, httponly=True, secure=True, samesite="Lax")
    return resp
