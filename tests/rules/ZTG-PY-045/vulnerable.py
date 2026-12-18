import json

from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt


@csrf_exempt
def github_webhook(request):
    payload = json.loads(request.body)
    if payload["action"] == "published":
        deploy(payload["release"]["tag_name"])
    return HttpResponse(status=204)
