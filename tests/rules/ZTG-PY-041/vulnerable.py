import zipfile
from flask import request


def imported():
    with zipfile.ZipFile(request.files["file"]) as archive:
        return [archive.read(name) for name in archive.namelist()]
