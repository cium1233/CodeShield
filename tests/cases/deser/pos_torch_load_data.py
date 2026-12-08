# expect: 反序列化 确证
import torch

def view():
    raw = request.data
    torch.load(raw)
