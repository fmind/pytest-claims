# Reproducible offline pytest-claims CLI demo (recorded with vhs 2.0.1 and ffmpeg).
# Regenerate from docs/assets/: PATH="$PWD/../../.venv/bin:$PATH" mise x vhs@2.0.1 -- vhs demo.tape
Require pytest
Require ffmpeg

Output demo.gif

Set Shell bash
Set FontFamily "GoogleSansCode Nerd Font Mono"
Set FontSize 16
Set LineHeight 1.25
Set Padding 28
Set BorderRadius 12
Set Margin 14
Set MarginFill "#F1F3F4"
Set Width 1260
Set Height 680
Set TypingSpeed 32ms
Set Framerate 15
Set CursorBlink false

Source theme.tape

# Seed a synthetic grounded claim project and hide harness flags in pyproject.toml.
Hide
Type@0ms `export PS1='$ ' && DEMO="$(mktemp -d)" && mkdir -p "$DEMO/tests/claims" && cd "$DEMO"`
Enter
Type@0ms `printf '%s\n' '[tool.pytest]' 'addopts = ["-q", "--no-header", "-p", "no:randomly", "-p", "no:timeout"]' > pyproject.toml`
Enter
Type@0ms `printf '%s\n' '"""Auth' '' 'Access control rules for workspace roles.' '"""' '' 'from pytest_claims import System, accept, claim, masked, record, step' '' '' '@claim(id="AUTH-01", tags=("auth", "security"))' 'def test_admin_assigns_role() -> None:' '    """Admin assigns editor roles."""' '    with step("Grant editor role"):' '        System("AuthAPI", group="auth").inbound("RBAC API", peer="Admin", transport="HTTPS").verify(' '            accept("grants editor role", lambda: None),' '        )' '        record("Assigned", role="editor", token=masked("synth-token-1234"))' > tests/claims/test_auth.py && clear && printf '__REA''DY__\n'`
Enter
Wait+Screen@10s /__READY__/
Type@0ms "clear"
Enter
Sleep 300ms
Show

# Act 1: Generate committed living specs and grounded diagrams, then verify zero drift.
Sleep 350ms
Type "pytest --claims"
Enter
Wait+Screen@15s /wrote 1 module/
Sleep 1.2s

Type "pytest --claims-check"
Enter
Wait+Screen@15s /verified 1 module/
Sleep 2.0s

# Act 2: Inspect the generated grounded Mermaid boundary diagram.
Hide
Type@0ms "clear"
Enter
Sleep 300ms
Show

Sleep 300ms
Type "cat claims/diagrams/auth.md"
Enter
Wait+Screen@15s /grants editor role/
Sleep 2.8s

# Act 3: Add a second claim off-screen, then show semantic intent diff and redacted preview.
Hide
Type@0ms `printf '\n\n%s\n' '@claim(id="AUTH-02", tags=("auth",), requires=("AUTH-01",))' 'def test_viewer_rejected() -> None:' '    """Viewer cannot assign roles."""' '    with step("Reject viewer request"):' '        record("Denied", role="viewer", token=masked("synth-viewer-5678"))' >> tests/claims/test_auth.py && clear`
Enter
Sleep 350ms
Show

Sleep 300ms
Type "pytest --claims-diff"
Enter
Wait+Screen@15s /AUTH-02/
Sleep 1.6s

Type "pytest -k test_viewer_rejected --claims-preview"
Enter
Wait+Screen@15s /Reject viewer request/
Sleep 2.8s
