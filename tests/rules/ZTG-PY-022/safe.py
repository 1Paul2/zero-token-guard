def check_permission(user, document):
    try:
        verify(user, document)
    except PermissionError:
        return False
    return True
