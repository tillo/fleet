"""Remove the artifacthub.io/images annotation from a vendored Chart.yaml.

image-platforms resolves every image a bundle advertises; upstream's annotation
names images this estate never deploys (backfill-redis and friends).
"""

import pathlib
import sys

p = pathlib.Path(sys.argv[1])
out, skip = [], False
for line in p.read_text().splitlines(True):
    if "artifacthub.io/images:" in line:
        skip = True
        continue
    if skip and line.startswith("    "):
        continue
    skip = False
    out.append(line)
p.write_text("".join(out))
