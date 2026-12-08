# expect: 反序列化 确证
import cloudpickle

def view():
    raw = request.cookies.get("c")
    cloudpickle.loads(raw)
