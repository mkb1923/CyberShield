import ipaddress, sys
from pathlib import Path

for key, file in zip(("BAD_IPS", "TRUSTED_IPS"), sys.argv[1:], strict=True):
    print(
        key
        + "="
        + ",".join(
            sorted(
                {
                    str(ipaddress.ip_address(x.strip()))
                    for x in Path(file).read_text(encoding="utf-8-sig").splitlines()
                    if x.strip() and not x.strip().startswith("#")
                }
            )
        )
    )
