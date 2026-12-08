# expect: 反序列化 确证
import cloudpickle

def view():
    raw = request.headers.get("X")
    cloudpickle.loads(raw)
