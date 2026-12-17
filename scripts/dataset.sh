#!/bin/bash
# Usage:
#   ./scripts/dataset.sh                  Create a new dataset named Dataset_<timestamp>
#   ./scripts/dataset.sh <name>           Create a new dataset named <name> (e.g. Dataset, Dataset_group);
#                                         main.sh asks before deleting one that already exists
#
# Any extra options (-i/--docker-image, -v/--docker-version, -p/--docker-port, -f/--force) are forwarded to main.sh.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CREATE_DATASET_DIR="$SCRIPT_DIR/../test/env/create_dataset"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<EOF
Usage: $0 [name] [main.sh options...]

  name    Dataset directory name under test/env/datasets/. One that already exists is
          regenerated from scratch, after main.sh asks; omit it for a fresh Dataset_<timestamp>.

Remaining options are forwarded to main.sh: -i/--docker-image, -v/--docker-version, -p/--docker-port, -f/--force.
EOF
    exit 0
fi

NAME=""
if [[ $# -gt 0 && "$1" != -* ]]; then
    NAME="$1"
    shift
fi

cd "$CREATE_DATASET_DIR"

if [[ -n "$NAME" ]]; then
    echo "Creating dataset '$NAME'..."
    exec ./main.sh --output "$NAME" "$@"
fi

echo "Creating new dataset..."
exec ./main.sh "$@"
