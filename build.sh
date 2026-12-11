#!/bin/sh
# Build the extension jar. Requires JDK 17+ and burpsuite.jar (Montoya API).
# Point BURP_JAR at your own Burp installation:
#   BURP_JAR=/path/to/burpsuite.jar sh build.sh
set -e

ROOT="$(cd "$(dirname "$0")" && pwd)"
BURP_JAR="${BURP_JAR:-E:/Tools/Web/BurpSuitePro/burpsuite.jar}"

if [ ! -f "$BURP_JAR" ]; then
   echo "burpsuite.jar not found: $BURP_JAR" >&2
   echo "Set BURP_JAR to your Burp installation jar, e.g. BURP_JAR=/path/to/burpsuite.jar sh build.sh" >&2
   exit 1
fi

rm -rf "$ROOT/build/classes"
mkdir -p "$ROOT/build/classes"

javac -encoding UTF-8 -cp "$BURP_JAR" \
   -sourcepath "$ROOT/src" -implicit:none \
   -d "$ROOT/build/classes" "$ROOT"/src/burp/*.java

cp -r "$ROOT/src/META-INF" "$ROOT/build/classes/"
jar cf "$ROOT/build/xss-reflect-monitor.jar" -C "$ROOT/build/classes" .

echo "Built: $ROOT/build/xss-reflect-monitor.jar"
