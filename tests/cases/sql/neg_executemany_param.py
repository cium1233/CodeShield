# expect: 无确证（参数化绑定值安全，语句串为干净常量）
import sqlite3

def view():
    body = request.json
    cur.executemany("INSERT INTO t (v) VALUES (?)", body)
