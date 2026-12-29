#!/usr/bin/env bash
# The images of an archive in the viewer on a real Android: a tap on one of them, then swipes to the
# others (Telegram #1265). Each page is one color, so a screenshot says which one is shown. Needs
# p7zip-full (or 7zip), zip and rar.
#   bash tools/archive-images-e2e.sh <output folder>
set -u
PKG=com.y.om; MAIN=$PKG/me.zhanghai.android.files.filelist.FileListActivity
OUT=${1:-archive-images-e2e}; W=$(mktemp -d); D=/sdcard/om_comics; mkdir -p "$OUT"; FAILED=0
log() { echo "$*" | tee -a "$OUT/images.txt"; }
pass() { log "PASS  $*"; }; fail() { log "FAIL  $*"; echo "::error::$*"; FAILED=1; }
ui() { timeout 40 adb shell uiautomator dump /data/local/tmp/images.xml >/dev/null 2>&1; adb shell cat /data/local/tmp/images.xml 2>/dev/null; }
texts() { ui | grep -o ' text="[^"]*"' | cut -d'"' -f2 | grep . | tr '\n' '|'; }
tap_text() { # tap_text <text>: waits for it
    local p
    for _ in 1 2 3 4 5 6; do
        p=$(ui | python3 -c '
import re, sys
for n in re.findall(r"<node [^>]*>", sys.stdin.read()):
    if " text=\"%s\"" % sys.argv[1] in n:
        a, b, c, d = map(int, re.search(r"bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]\"", n).groups()); print((a + c) // 2, (b + d) // 2); break
' "$1")
        [ -n "$p" ] && { adb shell input tap $p; return 0; }
        sleep 2
    done
    return 1
}

python3 - "$W/pages" "$W/colors" <<'P'
import os, struct, sys, zlib
out = sys.argv[1]; os.makedirs(out)
colors = [(200, 30, 30), (30, 160, 30), (40, 40, 210), (200, 180, 20), (170, 30, 170), (20, 170, 180)]
def chunk(tag, data): return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
def png(w, h, color):
    rows = (b"\0" + bytes(color) * w) * h
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(rows, 1)) + chunk(b"IEND", b"")
for i, color in enumerate(colors, 1):
    # The even ones are bigger than two screens: shown with tiles.
    w, h = (3000, 4000) if i % 2 == 0 else (900, 1400)
    open(f"{out}/page{i}.png", "wb").write(png(w, h, color))
open(f"{out}/notes.txt", "w").write("not an image\n")
open(sys.argv[2], "w").write("\n".join("%d %d %d" % c for c in colors) + "\n")
P
(
    cd "$W/pages" && mkdir "$W/in" \
        && 7z a -bd -ms=on "$W/in/solid.7z" ./* && rar a -idq -s "$W/in/solid.rar" ./* \
        && zip -q "$W/in/plain.zip" ./* && tar czf "$W/in/comic.tar.gz" ./* \
        && zip -q -P omtest "$W/in/secret.zip" ./*
) >"$OUT/make.txt" 2>&1 || fail "the test archives could not be made (see make.txt)"

# The page whose color is in the middle of the screen, or the color.
shown() {
    adb exec-out screencap > "$W/screen.raw" 2>/dev/null
    python3 - "$W/screen.raw" "$W/colors" <<'P'
import struct, sys
raw = open(sys.argv[1], "rb").read()
if len(raw) < 16: print("no screen"); sys.exit()
w, h = struct.unpack("<II", raw[:8]); at = len(raw) - w * h * 4 + (h // 2 * w + w // 2) * 4
got = tuple(raw[at:at + 3])
for i, line in enumerate(open(sys.argv[2]), 1):
    if all(abs(a - int(b)) <= 12 for a, b in zip(got, line.split())): print(i); break
else: print("color", *got)
P
}
wait_page() { # wait_page <n>: until it is on the screen
    local got
    for _ in $(seq 1 20); do got=$(shown); [ "$got" = "$1" ] && return 0; sleep 1; done
    echo "$got"; return 1
}
swipe() { adb shell input swipe "$1" "$H" "$2" "$H" 120; }
size=$(adb shell wm size | tr -d '\r' | grep -o "[0-9]*x[0-9]*" | tail -1); X=${size%x*}; H=$((${size#*x} * 2 / 3))
next() { swipe $((X * 9 / 10)) $((X / 10)); }
previous() { swipe $((X / 10)) $((X * 9 / 10)); }

adb install -r -t "$(find apk-to-test -name '*.apk' | head -1)" >"$OUT/install.txt" 2>&1 || fail "the app is not installed"
for permission in READ_EXTERNAL_STORAGE WRITE_EXTERNAL_STORAGE; do adb shell pm grant $PKG android.permission.$permission; done
adb shell settings put global hide_error_dialogs 1
adb shell am start -W -n $MAIN >/dev/null 2>&1; sleep 6
adb logcat -c
adb shell rm -rf $D; adb push "$W/in" $D >/dev/null
open_page() { # open_page <archive> <image>
    adb shell am force-stop $PKG; sleep 1
    adb shell am start -W -n $MAIN -a android.intent.action.VIEW --es $PKG.extra.PATH_URI "file:///storage/emulated/0/om_comics" >/dev/null 2>&1; sleep 5
    tap_text "$1" && sleep 3 && tap_text "$2" || fail "$1: $2 is not listed: $(texts)"
}
copies() { adb shell "run-as $PKG find cache/archive_pages -type f 2>/dev/null" | tr -d '\r' | grep -c .; }

for archive in plain.zip solid.7z solid.rar comic.tar.gz; do
    open_page $archive page3.png
    problem=""
    wait_page 3 >/dev/null || problem="page 3 is not shown ($(shown))"
    adb exec-out screencap -p > "$OUT/${archive}_3.png"
    title=$(texts); case "$title" in *page3.png*3/6*) ;; *) problem="$problem title: $title" ;; esac
    for page in 4 5 6; do next; wait_page $page >/dev/null || problem="$problem next is not $page ($(shown))"; done
    title=$(texts); case "$title" in *page6.png*6/6*) ;; *) problem="$problem title: $title" ;; esac
    for page in 5 4 3 2 1; do previous; wait_page $page >/dev/null || problem="$problem previous is not $page ($(shown))"; done
    # Without waiting for the pages in between.
    next; next; next; next; next
    wait_page 6 >/dev/null || problem="$problem after five fast swipes: $(shown)"
    during=$(copies)
    adb shell input keyevent BACK
    for _ in $(seq 1 15); do after=$(copies); [ "$after" = 0 ] && break; sleep 1; done
    [ "$during" -ge 1 ] && [ "$after" = 0 ] || problem="$problem copies: $during open, $after closed"
    if [ -z "$problem" ]; then
        pass "$archive: swiping through its 6 images both ways, fast too ($during copies, none left after)"
    else
        fail "$archive:$problem"; adb exec-out screencap -p > "$OUT/${archive}_failed.png"
    fi
done

open_page secret.zip page1.png; sleep 3
asked=$(texts); adb exec-out screencap -p > "$OUT/secret_asked.png"
adb shell input text wrong; sleep 1; adb shell input keyevent ENTER; sleep 4
again=$(texts)
adb shell input text omtest; sleep 1; adb shell input keyevent ENTER
problem=""
case "$asked" in *secret.zip*protected*) ;; *) problem="not asked: $asked" ;; esac
case "$again" in *secret.zip*protected*) ;; *) problem="$problem not asked again: $again" ;; esac
wait_page 1 >/dev/null || problem="$problem page 1: $(shown)"
next; wait_page 2 >/dev/null || problem="$problem page 2: $(shown)"
adb exec-out screencap -p > "$OUT/secret_open.png"
[ -z "$problem" ] && pass "secret.zip: asks for the password, again after a wrong one, then shows its images" || fail "secret.zip: $problem"

adb logcat -d > "$OUT/logcat.txt"
grep -A 15 "FATAL EXCEPTION" "$OUT/logcat.txt" | head -40 | tee -a "$OUT/images.txt" | grep -q "$PKG" && fail "the app crashed"
adb shell rm -rf $D; adb shell am force-stop $PKG; rm -rf "$W"
[ $FAILED = 0 ]
