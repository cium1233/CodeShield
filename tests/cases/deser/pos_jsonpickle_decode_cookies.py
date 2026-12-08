# expect: 反序列化 确证
import jsonpickle

def view():
    raw = request.cookies.get("c")
    jsonpickle.decode(raw)
