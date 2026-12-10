from safetensors.torch import load_file


def load(path):
    return load_file(path)
