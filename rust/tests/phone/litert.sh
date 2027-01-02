#!/bin/bash
# Gets Google's LiteRT-LM (Apache License 2.0), the library that reads a model's file, out of the Python package on PyPI.
# Only the one file of it that is needed, and only if it's letter for letter the one that was tried.
#   litert.sh arm64-v8a|x86_64|linux FOLDER
# A newer version needs its hashes here, RUNTIME in a7_sync.rs, and a look at whether ai1_advisor.rs still fits it.
set -euo pipefail
version=0.21.0
case $1 in
  arm64-v8a)
    wheel=48/47/5f90250ae7f7f696a28ca7c1874e91f8738a79cba6d9998b77d6b95b36ce/litert_lm_api-$version-py3-none-android_23_arm64_v8a.whl
    sum=513ff0b4d18e54258889715e57e1587357faa373cfaee23db86315680b03d98f ;;
  x86_64)
    wheel=8c/ee/1af612e512fc437f04247e410b61024260d2466a00f1d46788f5de65b784/litert_lm_api-$version-py3-none-android_23_x86_64.whl
    sum=4bfc9468b393fbf16af11e9f836ad1e5cb690a8af13956dd5feef8797061ab55 ;;
  linux)
    wheel=b8/47/c273b02d2f0bd97fc90707d18ed99918ade660f8d5d5a7a7142a25c6c223/litert_lm_api-$version-py3-none-manylinux_2_27_x86_64.whl
    sum=abd1741a9236016f6d43d0ee64a5bc9e40752181021a314eaac48e2879656709 ;;
  *) echo "FAIL    no library for $1"; exit 1 ;;
esac
mkdir -p "$2"
file=$(mktemp)
trap 'rm -f "$file"' EXIT
curl -fsSL --retry 3 -o "$file" "https://files.pythonhosted.org/packages/$wheel"
echo "$sum  $file" | sha256sum -c --quiet
unzip -p "$file" litert_lm/liblitert-lm.so > "$2/liblitert-lm.so"
echo "ok    LiteRT-LM $version for $1: $(stat -c %s "$2/liblitert-lm.so") bytes, $(sha256sum "$2/liblitert-lm.so" | cut -d' ' -f1)"
