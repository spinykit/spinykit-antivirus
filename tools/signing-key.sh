#!/bin/sh
# Makes the key pair the signature downloads are signed with. Run it once, in Git Bash, from the repo folder:
#   sh tools/signing-key.sh
# The private half goes straight into the GitHub secret SIGNING_KEY and is never written to disk; the public half
# lands in rust/src/bundle.pub.pem (commit it). A new key needs a new app release: older apps refuse what it signs.
set -eu
key=$(openssl ecparam -name prime256v1 -genkey -noout)
printf '%s\n' "$key" | openssl ec -pubout 2>/dev/null > rust/src/bundle.pub.pem
printf '%s\n' "$key" | gh secret set SIGNING_KEY --repo spinykit/spinykit-antivirus
echo "Done. Commit rust/src/bundle.pub.pem."
