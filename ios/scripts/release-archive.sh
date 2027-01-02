#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

required() {
  if [[ -z "${!1:-}" ]]; then
    echo "missing required environment variable: $1" >&2
    exit 2
  fi
}

command -v xcodegen >/dev/null || { echo "xcodegen is required" >&2; exit 2; }
command -v xcodebuild >/dev/null || { echo "xcodebuild is required" >&2; exit 2; }

required TESSERA_IOS_TEAM_ID
required TESSERA_IOS_ASSOCIATED_DOMAIN
required TESSERA_IOS_AUTH_BASE_URL
required TESSERA_IOS_TLS_PINS

DESTINATION="${TESSERA_IOS_DESTINATION:-export}"
BUNDLE_ID="${TESSERA_IOS_BUNDLE_ID:-com.tessera.app}"
SUPPORT_EMAIL="${TESSERA_IOS_SUPPORT_EMAIL:-}"
ARCHIVE="build/TesseraApp.xcarchive"
EXPORT_DIR="build/export"

xcodegen generate

auth_args=()
if [[ -n "${ASC_API_KEY_PATH:-}" || -n "${ASC_API_KEY_ID:-}" || -n "${ASC_API_KEY_ISSUER_ID:-}" ]]; then
  required ASC_API_KEY_PATH
  required ASC_API_KEY_ID
  required ASC_API_KEY_ISSUER_ID
  auth_args=(
    -authenticationKeyPath "$ASC_API_KEY_PATH"
    -authenticationKeyID "$ASC_API_KEY_ID"
    -authenticationKeyIssuerID "$ASC_API_KEY_ISSUER_ID"
  )
fi

rm -rf "$ARCHIVE" "$EXPORT_DIR"
xcodebuild \
  -project TesseraApp.xcodeproj \
  -scheme TesseraApp \
  -configuration Release \
  -destination 'generic/platform=iOS' \
  -archivePath "$ARCHIVE" \
  -allowProvisioningUpdates \
  "${auth_args[@]}" \
  DEVELOPMENT_TEAM="$TESSERA_IOS_TEAM_ID" \
  PRODUCT_BUNDLE_IDENTIFIER="$BUNDLE_ID" \
  TESSERA_IOS_ASSOCIATED_DOMAIN="$TESSERA_IOS_ASSOCIATED_DOMAIN" \
  TESSERA_IOS_AUTH_BASE_URL="$TESSERA_IOS_AUTH_BASE_URL" \
  TESSERA_IOS_TLS_PINS="$TESSERA_IOS_TLS_PINS" \
  TESSERA_IOS_SUPPORT_EMAIL="$SUPPORT_EMAIL" \
  TESSERA_IOS_APS_ENVIRONMENT=production \
  TESSERA_IOS_APP_ATTEST_ENVIRONMENT=production \
  CODE_SIGN_STYLE=Automatic \
  archive

mkdir -p build
cat > build/ExportOptions.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key><string>app-store-connect</string>
  <key>destination</key><string>$DESTINATION</string>
  <key>teamID</key><string>$TESSERA_IOS_TEAM_ID</string>
  <key>signingStyle</key><string>automatic</string>
  <key>uploadSymbols</key><true/>
</dict>
</plist>
EOF

xcodebuild \
  -exportArchive \
  -archivePath "$ARCHIVE" \
  -exportOptionsPlist build/ExportOptions.plist \
  -exportPath "$EXPORT_DIR" \
  -allowProvisioningUpdates \
  "${auth_args[@]}"

if [[ "$DESTINATION" == "upload" ]]; then
  echo "archive uploaded to App Store Connect; verify TestFlight processing status"
else
  echo "archive exported to $EXPORT_DIR; upload the IPA from a controlled Mac"
fi
