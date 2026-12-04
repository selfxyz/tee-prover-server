#!/bin/bash

# Define proof type and size as pairs
PROOFS_SIZES=(
    "register:small"
    "register:medium"
    "register:large"
    "disclose:small"
    "dsc:small"
    "dsc:medium"
    "dsc:large"
)

DOCKER_ORG=$1
TAG=$2

# --fresh re-pulls the base images and skips the runner's layer cache, so the
# apt and NodeSource layers are rebuilt from current packages.
FRESH_FLAGS=""
if [[ "${3:-}" == "--fresh" ]]; then
    FRESH_FLAGS="--pull --no-cache "
fi

BUILD_COMMANDS=()
for ITEM in "${PROOFS_SIZES[@]}"; do
    PROOF="${ITEM%%:*}"  
    SIZE="${ITEM##*:}"   

    IMAGE_NAME="${DOCKER_ORG}/tee-server-${PROOF}"
    [[ "$SIZE" != "small" ]] && IMAGE_NAME+="-${SIZE}"

    BUILD_COMMANDS+=("docker build ${FRESH_FLAGS}--build-arg PROOFTYPE=$PROOF --build-arg SIZE_FILTER=$SIZE -f Dockerfile.tee -t ${IMAGE_NAME}:${TAG} .")
done

printf "%s\n" "${BUILD_COMMANDS[@]}" | xargs -I {} -P 2 bash -c "{}"