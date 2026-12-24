# Reproducible offline pytest-claims CLI demo (recorded with vhs 2.0.0 and ffmpeg 9.1.0).
# Regenerate from docs/assets/: mise x vhs@2.0.0 ffmpeg@9.1.0 -- vhs demo.tape
Require pytest
Require ffmpeg

Output demo.gif

Set Shell bash
Set FontFamily "GoogleSansCode Nerd Font Mono"
Set FontSize 18
Set LineHeight 1.25
Set Padding 28
Set BorderRadius 12
Set Margin 14
Set MarginFill "#F1F3F4"
Set Width 1140
Set Height 580
Set TypingSpeed 32ms
Set Framerate 15
Set CursorBlink false

Source theme.tape

# Seed a synthetic claim test in a disposable workspace.
Hide
Type@0ms `DEMO="$(mktemp -d)" && mkdir -p "$DEMO/tests/claims" && cd "$DEMO"`
Enter
Type@0ms `printf '%s\n' '"""Auth' '' 'Access control rules for workspace roles.' '"""' '' 'from pytest_claims import claim, masked, record, step' '' '' '@claim(id="AUTH-01", tags=("auth", "security"))' 'def test_admin_assigns_role() -> None:' '    """Admin can assign roles to other users."""' '    with step("Grant editor role"):' '        record("Assigned", role="editor", token=masked("synth-token-1234"))' > tests/claims/test_auth.py && clear && printf '__REA''DY__\n'`
Enter
Wait+Screen@10s /__READY__/
Type@0ms "clear"
Enter
Sleep 300ms
Show

# Act 1: Preview living spec without writing files.
Sleep 350ms
Type "pytest --rootdir=. --claims-preview -q --no-header -p no:randomly -p no:timeout"
Enter
Wait+Screen@15s /Grant editor role/
Sleep 2.6s

# Act 2: Generate committed specs, then verify zero drift.
Hide
Type@0ms "clear"
Enter
Sleep 350ms
Show

Sleep 350ms
Type "pytest --rootdir=. --claims -q --no-header -p no:randomly -p no:timeout"
Enter
Wait+Screen@20s /wrote|generated|passed/
Sleep 1.6s

Type "pytest --rootdir=. --claims-check -q --no-header -p no:randomly -p no:timeout"
Enter
Wait+Screen@20s /up to date|ok|passed/
Sleep 2.4s
