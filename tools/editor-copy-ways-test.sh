#!/usr/bin/env bash
# The ways to select text in the editor with the finger, and the files that are drawn otherwise (one
# huge line, a long text): each time, what was copied is pasted into another file, which is saved.
FOLDER=/storage/emulated/0/om_copy_ways
. "$(dirname "$0")/editor-copy-lib.sh"

# copied <what> <least characters> <most>: Copy is tapped, and the file it is pasted into grows by that.
copied() {
    local size
    if ! tap_menu Copy; then
        fail "$1: the menu has no Copy"
        return
    fi
    # The message for a text that does not fit in the clipboard, if any.
    adb logcat -d -s Toast NotificationService System.err | grep -iE "too large|TransactionTooLarge" | tail -2
    adb shell "echo > $FOLDER/target.txt"
    open_editor $FOLDER/target.txt
    if ! long_press $x $((top + 30)) || ! tap_menu Paste; then
        # An empty line has nothing to select: a tap on the cursor shows the menu too.
        adb shell input tap $x $((top + 30)); sleep 0.6
        adb shell input tap $x $((top + 30)); sleep 1
        tap_menu Paste || echo "      no Paste in the menu"
    fi
    tap_view action_save
    sleep 1
    size=$(adb shell stat -c %s $FOLDER/target.txt | tr -d '\r')
    if [ "$size" -ge "$2" ] && [ "$size" -le "$3" ]; then
        echo "PASS: $1 ($size characters)"
    else
        fail "$1: $size characters pasted, between $2 and $3 expected"
    fi
}

adb shell "mkdir -p $FOLDER; i=0; while [ \$i -lt 60 ]; do echo wordwordwordword wordwordwordword; i=\$((i+1)); done > $FOLDER/words.txt"
python3 -c "print(('wordwordwordword ' * 17 + '\n') * 1040, end='')" > /tmp/long.txt
python3 -c "print('{\"key\":\"wordwordwordword\"},' * 5600, end='')" > /tmp/line.json
adb push /tmp/long.txt /tmp/line.json $FOLDER/ >/dev/null
open_editor $FOLDER/words.txt
read -r left top right bottom <<< "$(bounds codeEditor)"
x=$((left + 190))

before=$(menus)
adb shell "input tap $x $((top + 30)); input tap $x $((top + 30))"
menu_after "$before" && copied "a word by double tap" 16 18 || fail "a double tap shows no menu"

open_editor $FOLDER/words.txt
before=$(menus)
adb shell input draganddrop $x $((top + 30)) $((x + 100)) $((top + 400)) 800
sleep 1
menu_after "$before" && copied "several lines, holding and dragging" 40 2000 || fail "holding and dragging shows no menu"

open_editor $FOLDER/line.json
long_press $x $((top + 30)) && copied "a word of a line of 140 000 characters" 3 40 || fail "no menu in a huge line"

open_editor $FOLDER/long.txt
long_press $x $((top + 30)) && tap_menu "Select all" && copied "a whole text of 300 000 characters" 280000 310000 ||
    fail "no menu for a whole long text"

adb shell am start -W -S -n com.y.om/me.zhanghai.android.files.settings.SettingsActivity --es DEMO_PERF_MODE on >/dev/null
sleep 2
open_editor $FOLDER/words.txt
long_press $x $((top + 30)) && copied "a word in Ultra Performance mode" 16 18 || fail "no menu in Ultra Performance mode"

adb shell am force-stop com.y.om
adb shell rm -rf $FOLDER
rm -f "$UI" /tmp/long.txt /tmp/line.json
exit $FAILED
