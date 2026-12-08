# expect: 反序列化 确证
import marshal

def view():
    raw = request.headers.get("X")
    marshal.loads(raw)
