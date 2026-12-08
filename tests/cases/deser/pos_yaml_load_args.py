# expect: 反序列化 确证
import yaml

def view():
    raw = request.args.get("q")
    yaml.load(raw)
