#!/usr/bin/env bash
# Text selected with the finger in the text editor can be copied (Telegram #1198), also in read-only
# mode. Unlike the other tests, the screen is in touch mode, as on a phone: there Android 9 and later
# gives no view the focus when a window opens.
ACTIVITY=com.y.om/me.zhanghai.android.files.viewer.text.TextEditorActivity
FILE=/storage/emulated/0/om_copy_test.txt
UI=$(mktemp)
FAILED=0

fail() {
    echo "FAIL: $1"
    FAILED=1
    adb logcat -d -s OMEditMenu OMEditor | tail -3 | sed 's/^/      /'
}

# In the flags of a view (V.E...... .F......) the F is the focus.
focus() {
    echo "      focus $1: $(adb shell dumpsys activity top | tr -d '\r' |
        grep -oE "[VIG][.F][.E][^ ]* .[.F][^ ]* [^ ]* #[0-9a-f]+ app:id/(codeEditor|searchEdit)" | tr '\n' ' ')"
}

bounds() {  # <view id>: "left top right bottom"
    adb shell rm -f /data/local/tmp/ui.xml
    adb shell uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1
    adb shell cat /data/local/tmp/ui.xml > "$UI" 2>/dev/null
    grep -o "resource-id=\"[^\"]*:id/$1\"[^>]*" "$UI" | head -1 |
        sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p'
}

tap_view() {
    local left top right bottom
    read -r left top right bottom <<< "$(bounds "$1")"
    [ -n "$bottom" ] || return 1
    adb shell input tap $(((left + right) / 2)) $(((top + bottom) / 2))
    sleep 1
}

# The floating menu is a popup window, which is not in the dump: the debug build logs its buttons.
menus() { adb logcat -d -s OMEditMenu | grep -c "shown"; }

long_press() {  # <x> <y>: whether the floating menu came up
    local before
    before=$(menus)
    adb shell input swipe "$1" "$2" "$1" "$2" 1000
    for _ in 1 2 3 4 5 6; do
        sleep 1
        [ "$(menus)" -gt "$before" ] && return 0
    done
    return 1
}

tap_menu() {  # <button>
    local at
    at=$(adb logcat -d -s OMEditMenu | grep "shown" | tail -1 | sed 's/.*shown //' | tr ';' '\n' |
        sed -n "s/^$1@\([0-9]*\),\([0-9]*\),.*/\1 \2/p")
    [ -n "$at" ] || return 1
    adb shell input tap $at
    sleep 1
}

open_editor() {
    adb shell am force-stop com.y.om
    adb shell am start -W -n "$ACTIVITY" --es com.y.om.extra.PATH_URI "file://$FILE" >/dev/null
    sleep 4
}

echo ">>> Copying text in the editor with the finger..."
adb shell "echo copiedcopiedcopied > $FILE; i=0; while [ \$i -lt 60 ]; do echo targettargettarget >> $FILE; i=\$((i+1)); done"
# One touch, on any screen, and the system is in touch mode.
adb shell input tap 540 1200
sleep 1

open_editor
read -r left top right bottom <<< "$(bounds codeEditor)"
if [ -z "$bottom" ]; then
    fail "the editor is not on the screen"
    exit 1
fi
x=$((left + 190))
focus "in a file just opened"
if long_press $x $((top + 30)); then
    echo "PASS: a long press in a file just opened shows the menu with Copy"
else
    fail "a long press in a file just opened shows no menu: there is no way to copy"
fi

open_editor
tap_view action_toggle_edit || fail "no read-only button"
if long_press $x $((top + 30)) && tap_menu Copy; then
    tap_view action_toggle_edit
    # Pasted over a word of another line, and saved.
    if long_press $x $((top + 500)) && tap_menu Paste; then
        tap_view action_save
        sleep 1
    fi
    if [ "$(adb shell cat $FILE | grep -c copiedcopiedcopied)" = 2 ]; then
        echo "PASS: what is copied in read-only mode can be pasted"
    else
        fail "the text copied in read-only mode did not reach the clipboard"
    fi
else
    fail "a long press in read-only mode shows no menu: there is no way to copy"
fi

# The search field takes the focus: what was searched for can be copied, with the panel open or closed.
for mode in "edit" "read-only"; do
    open_editor
    [ "$mode" = "edit" ] || tap_view action_toggle_edit
    tap_view action_search || fail "no search button"
    sleep 2
    focus "searching, $mode mode"
    if long_press $x $((top + 30)); then
        echo "PASS: a long press shows the menu with the search open ($mode mode)"
    else
        fail "a long press shows no menu with the search open ($mode mode)"
    fi
    open_editor
    [ "$mode" = "edit" ] || tap_view action_toggle_edit
    tap_view action_search
    tap_view searchCloseBtn || fail "the search has no close button"
    focus "after the search, $mode mode"
    if long_press $x $((top + 30)); then
        echo "PASS: a long press shows the menu after a search ($mode mode)"
    else
        fail "a long press shows no menu after a search ($mode mode)"
    fi
done

adb shell am force-stop com.y.om
adb shell rm -f $FILE $FILE.bak
rm -f "$UI"
exit $FAILED
