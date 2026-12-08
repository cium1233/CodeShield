# expect: 弱随机数 规则命中
import random

def gen():
    return random.sample("0123456789", 6)
