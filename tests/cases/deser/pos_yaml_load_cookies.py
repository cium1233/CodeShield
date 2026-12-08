# expect: 反序列化 确证
import yaml

def view():
    raw = request.cookies.get("c")
    yaml.load(raw)
