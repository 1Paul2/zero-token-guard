#!/bin/sh
set -e
curl -fsSLo setup.sh https://example.com/releases/v1.4.2/setup.sh
echo "3f5a9c2e7b1d4f6a8c0e2b4d6f8a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d2f4a  setup.sh" | sha256sum -c -
sudo sh setup.sh
