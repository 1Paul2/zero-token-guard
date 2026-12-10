from django.utils.html import format_html


def show(request):
    return format_html("<b>{}</b>", request.GET["q"])
