# expect: 反序列化 确证
import cloudpickle

def view():
    raw = request.args.get("q")
    cloudpickle.loads(raw)
