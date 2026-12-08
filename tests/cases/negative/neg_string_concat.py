# expect: 无确证 finding（字符串拼接不进入任何 sink）
def greet(name):
    return "hello " + name + "!"

def main():
    print(greet("world"))
