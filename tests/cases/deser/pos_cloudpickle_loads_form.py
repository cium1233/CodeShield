# expect: 反序列化 确证
import cloudpickle

def view():
    raw = request.form.get("f")
    cloudpickle.loads(raw)
