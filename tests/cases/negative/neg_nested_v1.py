# expect: 无确证 finding
def outer(x):
    def inner(y):
        return x + y
    return inner(2)

def main():
    print(outer(1))
