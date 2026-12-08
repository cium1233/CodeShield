# expect: 无确证 finding
def total(items):
    s = 0
    for i in items:
        if i > 0:
            s += i
    return s

def main():
    print(total([1, 2, 3]))
