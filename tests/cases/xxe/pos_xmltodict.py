# expect: XXE 确证
import xmltodict

def view():
    payload = request.body
    xmltodict.parse(payload)
