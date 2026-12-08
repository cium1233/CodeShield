# expect: 无确证（defusedxml 为防护项，不升级风险）
import defusedxml.ElementTree as ET

def view():
    body = request.data
    ET.fromstring(body)
