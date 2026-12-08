# expect: XXE 确证
import xml.etree.ElementTree as ET

def view():
    body = request.form.get("xml")
    ET.fromstring(body)
