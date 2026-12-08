# expect: 反序列化 确证
import torch

def view():
    raw = request.headers.get("X")
    torch.load(raw)
