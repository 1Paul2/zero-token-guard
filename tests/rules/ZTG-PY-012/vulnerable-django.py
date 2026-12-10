from django.http import HttpResponse


def show(request):
    return HttpResponse("<b>" + request.GET["q"] + "</b>")
