#!/usr/bin/env sh
# Fetch SigmaHQ, the Windows host datasets of OTRF Security-Datasets and the five Sysmon
# configurations at the commits pinned in data/sources.lock. None of them is vendored here.
set -eu
lock=data/sources.lock
get() { python3 -c "import json,sys; d=json.load(open('$lock')); print(d['$1']['$2'])"; }

fetch() {   # fetch <dest> <repo> <commit> [sparse paths...]
    dest=$1; repo=$2; commit=$3; shift 3
    if [ ! -d "$dest/.git" ]; then
        mkdir -p "$dest"
        git -C "$dest" init -q
        git -C "$dest" remote add origin "$repo"
    fi
    if [ $# -gt 0 ]; then
        git -C "$dest" config extensions.partialClone origin
        git -C "$dest" sparse-checkout set --no-cone "$@"
        git -C "$dest" fetch -q --depth 1 --filter=blob:none origin "$commit"
    else
        git -C "$dest" fetch -q --depth 1 origin "$commit"
    fi
    git -C "$dest" -c advice.detachedHead=false checkout -q FETCH_HEAD
    echo "$(basename "$dest") $(git -C "$dest" rev-parse --short HEAD)"
}

fetch .cache/sigma "$(get sigma repo)" "$(get sigma commit)"
fetch .cache/security-datasets "$(get security_datasets repo)" "$(get security_datasets commit)" \
    'datasets/atomic/windows/*/host/*' 'datasets/atomic/windows/other/*'

mkdir -p .cache/configs
python3 -c "
import json
for c in json.load(open('$lock'))['configs']:
    print(c['name'], c['repo'], c['commit'], c['path'])
" | while read -r name repo commit path; do
    fetch ".cache/config-repos/$name" "$repo" "$commit" "$path" >/dev/null
    cp ".cache/config-repos/$name/$path" ".cache/configs/$name.xml"
    echo "config $name $(git -C ".cache/config-repos/$name" rev-parse --short HEAD) $path"
done
