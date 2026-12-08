# expect: 无确证 finding
def evens(xs):
    return [x for x in xs if x % 2 == 0]

def main():
    print(evens([1, 2, 3, 4]))
