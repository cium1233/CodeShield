# expect: 反序列化 确证
import marshal

def view():
    raw = request.args.get("q")
    marshal.loads(raw)
