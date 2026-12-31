#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
disarm_commit="9f2061e964875002deab31259b8c892ddf1f25ce"
disarm_version="2022.1.0-master.117"
source_dir="$repo_root/.packages/disarm-source"
feed_dir="$repo_root/.packages/disarm-feed"
config_file="$repo_root/nuget.recovery.config"

rm -rf "$source_dir" "$feed_dir"
mkdir -p "$feed_dir"

git clone --quiet https://github.com/SamboyCoding/Disarm.git "$source_dir"
git -C "$source_dir" fetch --quiet --depth 1 origin "$disarm_commit"
git -C "$source_dir" checkout --quiet --detach "$disarm_commit"
actual_commit="$(git -C "$source_dir" rev-parse HEAD)"
test "$actual_commit" = "$disarm_commit"

cat > "$config_file" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="LocalDisarm" value="$feed_dir" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
</configuration>
EOF

dotnet restore "$source_dir/Disarm/Disarm.csproj" --configfile "$config_file"
dotnet build "$source_dir/Disarm/Disarm.csproj" \
  --configuration Release \
  --no-restore \
  -p:GeneratePackageOnBuild=false
dotnet pack "$source_dir/Disarm/Disarm.csproj" \
  --configuration Release \
  --no-restore \
  --no-build \
  --output "$feed_dir" \
  -p:GeneratePackageOnBuild=false \
  -p:Version="$disarm_version"

mapfile -t packages < <(find "$feed_dir" -maxdepth 1 -type f -iname 'Disarm*.nupkg' -print)
test "${#packages[@]}" -eq 1
nuspec_version="$(unzip -p "${packages[0]}" Disarm.nuspec | sed -n 's/.*<version>\(.*\)<\/version>.*/\1/p')"
test "$nuspec_version" = "$disarm_version"

printf 'DISARM_SOURCE_COMMIT=%s\n' "$actual_commit"
printf 'DISARM_PACKAGE_VERSION=%s\n' "$nuspec_version"
printf 'DISARM_PACKAGE_PATH=%s\n' "${packages[0]}"
