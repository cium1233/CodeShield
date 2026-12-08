# expect: 无确证 finding
def process(items):
    total = 0
    for it in items:
        if it > 0:
            total += it
    return total

def main():
    print(process([1, 2, 3]))
