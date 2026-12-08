# expect: 反序列化 确证
import torch

def view():
    raw = request.files["m"].read()
    torch.load(raw)
