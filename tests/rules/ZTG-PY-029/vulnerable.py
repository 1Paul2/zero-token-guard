def login(request):
    response = redirect("/")
    response.set_cookie("session", make_session(request), httponly=False, secure=True)
    return response
