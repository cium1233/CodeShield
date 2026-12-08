# expect: XSS 确证
class Handler(RequestHandler):
    def get(self):
        name = self.get_argument("name")
        self.write("<p>Hi " + name + "</p>")
