# expect: 命令注入 确证（类方法 self 链传递污点）
import os

class Handler:
    def run(self, cmd):
        os.system(cmd)

    def entry(self):
        u = request.args.get("u")
        self.run(u)

h = Handler()
h.entry()
