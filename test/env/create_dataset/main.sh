#!/bin/bash
SCRIPT_PATH=$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )
source "${SCRIPT_PATH}/default_values.sh"
cd $SCRIPT_PATH

outputPath=Dataset_$(date '+%Y-%m-%d_%H-%M')
force=0

while test $# -gt 0; do
  case "$1" in
    -h|--help)
      echo "creator of privmx-bridge snapshots for tests-api-provider "
      echo " "
      echo "options:"
      echo "-h, --help                show brief help"
      echo "-i, --docker-image            overwrite DOCKER_BRIDGE_IMAGE current value \"${DOCKER_BRIDGE_IMAGE}\""
      echo "-v ,--docker-version          overwrite DOCKER_BRIDGE_VERSION current value \"${DOCKER_BRIDGE_VERSION}\""
      echo "-p, --docker-port             overwrite DOCKER_BRIDGE_PORT current value \"${DOCKER_BRIDGE_PORT}\""
      echo "-o, --output                  overwrite default value \"Dataset_<date '+%Y-%m-%d_%H-%M'>\""
      echo "-f, --force                   delete an existing dataset and leftover ServerData files without asking"
      exit 0
      ;;
    -f|--force)
      force=1
      shift
      ;;
    -i|--docker-image)
      shift
      if test $# -gt 0; then
        DOCKER_BRIDGE_IMAGE=$1
      else
        echo "no DOCKER_BRIDGE_IMAGE specified"
        exit 1
      fi
      shift
      ;;
    -v|--docker-version)
      shift
      if test $# -gt 0; then
        DOCKER_BRIDGE_VERSION=$1
      else
        echo "no DOCKER_BRIDGE_VERSION specified"
        exit 1
      fi
      shift
      ;;
    -p|--docker-port)
      shift
      if test $# -gt 0; then
        DOCKER_BRIDGE_PORT=$1
      else
        echo "no DOCKER_BRIDGE_PORT specified"
        exit 1
      fi
      shift
      ;;
    -o|--output)
      shift
      if test $# -gt 0; then
        outputPath=$1
      else
        echo "no output specified"
        exit 1
      fi
      shift
      ;;
    *)
      break
      ;;
  esac
done

if [ -z "${outputPath}" ]; then
    echo "Empty --output name; refusing to touch the datasets directory." >&2
    exit 1
fi
envDir=$(cd "${SCRIPT_PATH}/.." && pwd)
if [ -z "${envDir}" ]; then
    echo "Cannot resolve ${SCRIPT_PATH}/.., refusing to delete anything." >&2
    exit 1
fi
datasetDir="${envDir}/datasets/${outputPath}"

# The dataset directory is only merged into, so a file this run no longer makes would survive in it; and
# ServerData.{ini,json} are moved out at the very end, so finding them here means an earlier run died.
doomed=""
for stale in "${SCRIPT_PATH}/ServerData.ini" "${SCRIPT_PATH}/ServerData.json" "${datasetDir}"; do
    if [ -e "${stale}" ]; then
        doomed="${doomed}  ${stale}
"
    fi
done
if [ -n "${doomed}" ]; then
    echo "Generating '${outputPath}' means deleting what is already there:"
    printf '%s' "${doomed}"
    if [ "${force}" = "1" ]; then
        echo "--force given, deleting."
    elif [ ! -t 0 ]; then
        echo "Not an interactive shell: delete them by hand or pass --force. Aborting." >&2
        exit 1
    else
        read -r -p "Delete and continue? [y/N] " answer
        case "${answer}" in
            [yY]|[yY][eE][sS]) ;;
            *) echo "Aborted, nothing was changed."; exit 1 ;;
        esac
    fi
    rm -rf "${SCRIPT_PATH}/ServerData.ini" "${SCRIPT_PATH}/ServerData.json" "${datasetDir}"
fi

set -e

"${SCRIPT_PATH}/setup_docker.sh"
set +e
echo Creating dataset
sleep 5s
{
    "${SCRIPT_PATH}/create-dataset.sh" "${SCRIPT_PATH}/volumes/bridge/storage" empty_server_and_mongo-mongodb-1 "${outputPath}"
} || {
    echo Failed to create Snapshot
}
"${SCRIPT_PATH}/stop_docker.sh"