# expect: 反序列化 确证
import yaml

def view():
    raw = request.headers.get("X")
    yaml.load(raw)
