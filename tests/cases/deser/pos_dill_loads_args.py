# expect: 反序列化 确证
import dill

def view():
    raw = request.args.get("q")
    dill.loads(raw)
