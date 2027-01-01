"""Resolve a manual GitHub release and its matching container tag."""
import argparse
import re
import sys

NUMBER = r"(?:0|[1-9][0-9]*)"
LABEL = rf"(?:{NUMBER}|[A-Za-z0-9-]*[A-Za-z-][A-Za-z0-9-]*)"
VERSION = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})(?:-({LABEL}(?:\.{LABEL})*))?")
BUMPS = ("major", "minor", "patch")


def resolve(tags, version, bump):
    if version:
        value = version.removeprefix("v")
    else:
        stable = []
        for tag in tags:
            match = VERSION.fullmatch(tag[1:]) if tag.startswith("v") else None
            if match and not match[4]:
                stable.append(tuple(map(int, match.groups()[:3])))
        parts = list(max(stable, default=(0, 0, 0)))
        index = BUMPS.index(bump)
        parts[index] += 1
        value = ".".join(str(n if i <= index else 0) for i, n in enumerate(parts))
    if len(value) > 128 or not VERSION.fullmatch(value):
        raise ValueError("Expected MAJOR.MINOR.PATCH with an optional prerelease suffix")
    if "v" + value in tags:
        raise ValueError("The release tag already exists")
    return value


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="")
    parser.add_argument("--bump", choices=BUMPS, default="patch")
    args = parser.parse_args()
    try:
        image = resolve({line.strip() for line in sys.stdin}, args.version, args.bump)
    except ValueError as error:
        parser.error(str(error))
    print(f"image={image}")
    print(f"tag=v{image}")
    print(f"prerelease={str('-' in image).lower()}")
