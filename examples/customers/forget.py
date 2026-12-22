# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Step 4: erase a customer by destroying their key.

No file is rewritten. Every copy of the customer's name, email and phone, in
this file and in any snapshot or backup of it, becomes unreadable. Their
amount, country and dates stay, so retained records survive. Prints the
erasure certificate.

    python forget.py 4711 --reason "erasure request 2026-001"
"""

import argparse
import json

import keyshred


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("customer", type=int)
    parser.add_argument("--reason", default="erasure request 2026-001")
    args = parser.parse_args()

    dpo = keyshred.Client.local(".keyshred", actor="dpo")
    certificate = dpo.forget(args.customer, reason=args.reason)
    print(json.dumps(certificate, indent=2))


if __name__ == "__main__":
    main()
