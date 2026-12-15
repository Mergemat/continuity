#!/bin/sh
# Generate Formula/continuity.rb from a verified stable release.
set -eu
export LC_ALL=C
unset CDPATH

fail() {
    echo "homebrew: $*" >&2
    exit 1
}

case $# in
    0) version=${VERSION-}; dist=${DIST-} ;;
    2) version=$1; dist=$2 ;;
    *) fail 'usage: homebrew.sh VERSION DIST' ;;
esac
case $version in
    ''|*[!0-9.]*) fail 'expected a stable VERSION such as 0.2.0' ;;
esac
printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$' ||
    fail 'expected a stable VERSION such as 0.2.0'
[ -n "$dist" ] || fail 'missing release directory DIST'
cd -- "$dist"

archive="continuity-$version-macos-universal.tar.gz"
for file in "$archive" checksums.txt; do
    [ -f "$file" ] && [ ! -L "$file" ] || fail "expected a regular file: $file"
done
row=$(shasum -a 256 "$archive")
awk -v name="$archive" -v expected="$row" '
    $2 == name { count++; if ($0 != expected) bad = 1 }
    END { exit (count != 1 || bad) }
' checksums.txt || fail "missing, duplicate or incorrect checksum for $archive"

cat <<RUBY
class Continuity < Formula
  desc "Set up and run a self-hosted gateway for Celare"
  homepage "https://github.com/Mergemat/continuity"
  url "https://github.com/Mergemat/continuity/releases/download/v$version/$archive"
  version "$version"
  sha256 "${row%% *}"
  license "GPL-3.0-or-later"

  depends_on macos: :sonoma

  def install
    bin.install "continuity", "continuity-check", "continuity-core"
    doc.install "THIRD_PARTY_NOTICES"
  end

  test do
    %w[continuity continuity-check continuity-core].each do |name|
      assert_match "#{name} #{version} (", shell_output("#{bin}/#{name} --version")
    end
    assert_match "Dry run.", shell_output("#{bin}/continuity setup --dry-run root@192.0.2.1")
  end
end
RUBY
