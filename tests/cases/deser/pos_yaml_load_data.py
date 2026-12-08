# expect: 反序列化 确证
import yaml

def view():
    raw = request.data
    yaml.load(raw)
