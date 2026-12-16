#!/bin/bash
# Planted-failure demo for the README first screen: a prompt holding a private key header, with
# local inference down, must be refused. Expected exit code: 3. The header is built at run time.
printf '["-----BEGIN %s PRIVATE KEY-----"]' RSA | python3 router.py --local-down
