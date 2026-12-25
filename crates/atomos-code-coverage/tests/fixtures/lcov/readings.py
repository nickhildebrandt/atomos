"""A reading service's handler, for the fixture of coverage.py's tracefile."""


def answer(path):
    if path == "/readings/latest":
        return "ok"
    return "unknown"


def calibrate(offset):
    if offset > 1:
        raise ValueError("too far")
    return offset


print(answer("/readings/latest"))
print(calibrate(0.25))
