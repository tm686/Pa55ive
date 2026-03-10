#!/usr/bin/env bash
# Pa55ive - Burp Extension Build Script
# Compiles the Java extension and packages it as Pa55ive.jar
# Requires: Java 17+, internet access (first run only, to download Montoya API)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIBS_DIR="$SCRIPT_DIR/libs"
SRC_DIR="$SCRIPT_DIR/src/main/java"
BUILD_DIR="$SCRIPT_DIR/build"
JAR_OUT="$SCRIPT_DIR/Pa55ive.jar"

MONTOYA_VERSION="2026.2"
MONTOYA_JAR="$LIBS_DIR/montoya-api-${MONTOYA_VERSION}.jar"
MONTOYA_URL="https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/${MONTOYA_VERSION}/montoya-api-${MONTOYA_VERSION}.jar"

# ---- Colour helpers --------------------------------------------------------
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[Pa55ive]${NC} $*"; }
warn()  { echo -e "${YELLOW}[Pa55ive]${NC} $*"; }
error() { echo -e "${RED}[Pa55ive]${NC} $*" >&2; exit 1; }

# ---- Prerequisites ---------------------------------------------------------
command -v java  >/dev/null 2>&1 || error "Java not found. Install JDK 17+:  sudo apt-get install openjdk-17-jdk"
command -v javac >/dev/null 2>&1 || error "javac not found. Install JDK 17+: sudo apt-get install openjdk-17-jdk"

JAVA_VER=$(java -version 2>&1 | awk -F '"' '/version/ {print $2}' | cut -d'.' -f1)
if [[ "$JAVA_VER" -lt 17 ]]; then
    error "Java 17+ required (found Java $JAVA_VER). Montoya API 2026.2 requires Java 17.
  Ubuntu/Debian:  sudo apt-get install openjdk-17-jdk
  Then retry:     bash build.sh"
fi

# ---- Download Montoya API JAR (first run) ----------------------------------
mkdir -p "$LIBS_DIR"
if [[ ! -f "$MONTOYA_JAR" ]]; then
    info "Downloading Montoya API $MONTOYA_VERSION..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$MONTOYA_JAR" "$MONTOYA_URL" \
            || error "Failed to download Montoya API. Check your internet connection."
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$MONTOYA_JAR" "$MONTOYA_URL" \
            || error "Failed to download Montoya API. Check your internet connection."
    else
        error "Neither curl nor wget found. Download manually:\n  $MONTOYA_URL\n  → $MONTOYA_JAR"
    fi
    info "Montoya API downloaded."
else
    info "Montoya API already present: $MONTOYA_JAR"
fi

# ---- Compile ---------------------------------------------------------------
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

info "Compiling Java sources..."
find "$SRC_DIR" -name "*.java" > /tmp/pa55ive_sources.txt

javac \
    -source 17 -target 17 \
    -cp "$MONTOYA_JAR" \
    -d "$BUILD_DIR" \
    @/tmp/pa55ive_sources.txt \
    || error "Compilation failed."

info "Compilation successful."

# ---- Package ---------------------------------------------------------------
info "Packaging Pa55ive.jar..."
jar cfm "$JAR_OUT" "$SCRIPT_DIR/manifest.mf" -C "$BUILD_DIR" .

info "Build complete: $JAR_OUT"
echo ""
echo "  Load Pa55ive.jar in Burp Suite:"
echo "  Extender → Add → Java → Select Pa55ive.jar"
echo ""
echo "  Make sure the backend is running first:"
echo "  cd /home/kali/Pa55ive && bash start.sh"
