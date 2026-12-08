# expect: XSS 确证
from django.http import HttpResponse

def view(request):
    q = request.GET.get("q")
    return HttpResponse("<div>" + q + "</div>")
