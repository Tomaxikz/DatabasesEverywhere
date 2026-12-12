#!/usr/bin/env bash
set -euo pipefail

# Exercise the real EXIT trap without root, a loop device, or access to host quota files.
script="$(dirname -- "${BASH_SOURCE[0]}")/project-quota-smoke.sh"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
sed -n '/^run_case() (/,$ { s|/etc/|etc/|g; p; }' "$script" > "$fixture/case.sh"
cd "$fixture"
mkdir bin etc tmp
for tool in cp rm mkdir mktemp; do
  ln -s "$(command -v "$tool")" "bin/$tool"
done
ln -s /bin/false bin/xfs_quota
for file in projects projid .dbe-project-quota.lock; do
  echo "original $file" > "etc/$file"
done
cp -a etc expected

sudo() {
  case "$1" in
    cp)
      if [[ "${*: -2:1}" == "etc/$FAIL_AT" ]]; then
        echo "failed backup of $FAIL_AT" >&2
        return 1
      fi
      ;;
    touch)
      for file in projects projid .dbe-project-quota.lock; do
        echo changed > "etc/$file"
      done
      echo "failed after setup" >&2
      return 1
      ;;
    rm) ;;
    *) return 1 ;;
  esac
  "$@"
}
export -f sudo

expect_failure() {
  if PATH="$PWD/bin" TMPDIR="$PWD/tmp" filesystem=xfs FAIL_AT="$1" \
      "$BASH" -euo pipefail case.sh >output 2>&1; then
    echo "expected XFS smoke setup to fail at $1" >&2
    exit 1
  fi
  grep -Fq "$2" output || { cat output >&2; exit 1; }
  diff -r --no-dereference expected etc
  [[ -z "$(ls -A tmp)" ]]
}

expect_failure mkfs.xfs "requires mkfs.xfs"
ln -s /bin/false bin/mkfs.xfs
for file in projects projid .dbe-project-quota.lock; do
  expect_failure "$file" "failed backup of $file"
done
expect_failure touch "failed after setup"
rm etc/projid expected/projid
expect_failure touch "failed after setup"
ln -s missing etc/projid
ln -s missing expected/projid
expect_failure symlink "requires a regular file"
