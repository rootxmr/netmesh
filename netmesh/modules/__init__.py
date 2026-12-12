MODULES = {}

def module(name):
    def deco(fn):
        MODULES[name] = fn
        return fn
    return deco

def load_all():
    from . import info, recon, stress  # noqa: F401

load_all()
