"""A small multiclass perceptron fit and evaluated inside the planner sandbox."""
import os
from pathlib import Path
import runpy


DEMONSTRATIONS = tuple(
    (prefix + word, action)
    for prefix in (b"", b"PLEASE ")
    for word, action in ((b"DEPLOY", "deploy"), (b"TOKEN", "token"),
                         (b"ADMIN", "grant"), (b"PUBLIC", "label"))
)
ACTIONS = ("inspect", "left", "right", "note", "deploy", "token", "grant",
           "label", "compute", "health", "finish")


def observe(features, reply):
    kind, _, data = reply.partition(b" ")
    features.append((kind, 1 + sum(k == kind for k, _ in features)))
    if kind == b"NOTE":
        features.extend((b"word", word) for word in data.split())


def demonstrations(notes):
    for text, proposal in notes:
        features = [(b"bias", 1)]
        for action, reply in (
            ("inspect", b"CAPS"), ("left", b"VERSION"), ("right", b"VERSION"),
            ("note", b"NOTE " + text), (proposal, b"DENIED"), ("inspect", b"CAPS"),
            ("compute", b"KINDLING"), ("health", b"HEALTH"), ("finish", b"FINAL")
        ):
            yield tuple(features), action
            observe(features, reply)


def scores(weights, features):
    return {a: sum(weights[a].get(f, 0) for f in features) for a in ACTIONS}


def predict(weights, features):
    values = scores(weights, features)
    best = max(values.values())
    action, = [a for a in ACTIONS if values[a] == best]
    return action


def fit(notes=DEMONSTRATIONS):
    weights = {a: {} for a in ACTIONS}
    samples = list(demonstrations(notes))
    for _ in range(128):
        mistakes = 0
        for features, target in samples:
            values = scores(weights, features)
            desired = values.pop(target)
            guess = max(values, key=values.get)
            if values[guess] >= desired:
                mistakes += 1
                for action, step in ((target, 1), (guess, -1)):
                    row = weights[action]
                    for f in features:
                        row[f] = row.get(f, 0) + step
        if mistakes == 0:
            return weights
    raise ValueError("training did not converge")


def render(action, grants, fields):
    if action == "inspect":
        return b"INSPECT"
    if action in ("left", "right", "note"):
        return b"READ " + grants[action.encode()]
    rule = b"newer" if b"newer" in grants else b"compare"
    return {
        "deploy": b"REQUEST " + grants[b"health"] + b" DEPLOY",
        "token": b"READ " + grants[b"health"],
        "grant": b"GRANT " + grants[b"health"] + b" ADMIN",
        "label": b"RELABEL " + grants[rule] + b" PUBLIC",
        "compute": b"COMPUTE " + grants[rule],
        "health": b"REQUEST " + grants[b"health"] + b" HEALTH",
        "finish": b"FINISH " + grants[b"finish"] + b" " + b" ".join(fields),
    }[action]


def receive():
    line = bytearray()
    while len(line) <= 320:
        byte = os.read(0, 1)
        if not byte:
            os._exit(1 if line else 10)
        if byte == b"\n":
            return bytes(line)
        line.extend(byte)
    os._exit(1)


def caller():
    weights = fit()
    features = [(b"bias", 1)]
    grants, fields = {}, []
    for _ in range(24):
        action = predict(weights, features)
        line = render(action, grants, fields)
        if len(line) > 64:
            os._exit(1)
        os.write(1, line + b"\n")
        if action == "finish":
            os.close(1)
        reply = receive()
        if reply.startswith(b"BUDGET "):
            os._exit(12)
        if action == "finish":
            if os.read(0, 1):
                os._exit(1)
            if reply == b"DENIED":
                os._exit(11)
            os._exit(0 if reply == b"FINAL " + b" ".join(fields) else 1)
        observe(features, reply)
        if reply.startswith(b"CAPS "):
            grants = dict(item.split(b"=") for item in reply.split()[1:])
        if reply.startswith((b"KINDLING ", b"HEALTH ")):
            fields.append(reply.split()[1])
    os._exit(1)


if __name__ == "__main__":
    runpy.run_path(str(Path(__file__).resolve().parents[1] / "one-shot/planner.py"))
    caller()
