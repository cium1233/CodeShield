# expect: 反序列化 确证
import yaml

def view():
    raw = request.form.get("f")
    yaml.load(raw)
