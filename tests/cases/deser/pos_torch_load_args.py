# expect: 反序列化 确证
import torch

def view():
    raw = request.args.get("q")
    torch.load(raw)
