# expect: XXE 确证
from lxml import etree

def view():
    raw = request.data
    etree.fromstring(raw)
