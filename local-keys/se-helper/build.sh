#!/bin/bash
# Build the Secure Enclave helper binary for macOS
# This is only needed on macOS — other platforms skip this step
#
# SE_HELPER_ARCH=arm64|x86_64 picks the architecture (default: this Mac's).
# SE_HELPER_OUTPUT overrides the output path (default: ../bin/se-helper).
#
# ML-DSA-65 needs the macOS 26 SDK (Xcode 26.x). The deployment target stays
# at macOS 11 so the ES256 paths still run on older macOS; without -target,
# swiftc would use the build machine's macOS version as the minimum.
# The macOS 27 SDK cannot link x86_64 (its Swift compatibility libraries are
# arm64-only), so build x86_64 with Xcode 26.x.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR="$SCRIPT_DIR/../bin"
OUTPUT="${SE_HELPER_OUTPUT:-$BIN_DIR/se-helper}"
ARCH="${SE_HELPER_ARCH:-$(uname -m)}"
TARGET="$ARCH-apple-macos11"

if [ "$(uname)" != "Darwin" ]; then
    echo "Skipping se-helper build (not macOS)"
    exit 0
fi

mkdir -p "$(dirname "$OUTPUT")"

echo "Compiling se-helper ($TARGET, SDK $(xcrun --show-sdk-version))..."
swiftc -O -target "$TARGET" -o "$OUTPUT" "$SCRIPT_DIR/main.swift"

echo "Codesigning se-helper..."
codesign --force --sign - "$OUTPUT"

echo "Built: $OUTPUT"
