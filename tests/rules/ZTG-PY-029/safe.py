def login(request):
    response = redirect("/")
    response.set_cookie("session", make_session(request), httponly=True, secure=True)
    return response
