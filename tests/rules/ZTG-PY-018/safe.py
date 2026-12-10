import tarfile


def unpack(upload, folder):
    with tarfile.open(upload) as archive:
        archive.extractall(folder, filter="data")
