import zipfile
from flask import request


def imported():
    with zipfile.ZipFile(request.files["file"]) as archive:
        if sum(item.file_size for item in archive.infolist()) > 50_000_000:
            raise ValueError("too large")
        return [archive.read(name) for name in archive.namelist()]
