"""Linear-time KMP secret scrubbing for full, truncated, and ellipsized fragments."""

from __future__ import annotations

from collections.abc import Iterable

from pytest_claims._sanitize.text import (
    MAX_STRING_LEN,
    TRUNCATION_MARKER,
    PathScrubber,
    strip_unsafe_unicode,
    truncate_text,
)

REDACTED_PLACEHOLDER = "***"
MIN_TRANSIENT_SECRET_LEN = 4
MIN_TRUNCATED_SECRET_PREFIX_LEN = 16
MIN_ELLIPSIS_PREFIX_LEN = 8
MIN_ELLIPSIS_SUFFIX_LEN = 6

_BARE_PATH_PLACEHOLDERS: frozenset[str] = frozenset({".", "~", "~/", "<tmp>", "<tmp>/"})

__all__ = [
    "MIN_ELLIPSIS_PREFIX_LEN",
    "MIN_ELLIPSIS_SUFFIX_LEN",
    "MIN_TRANSIENT_SECRET_LEN",
    "MIN_TRUNCATED_SECRET_PREFIX_LEN",
    "REDACTED_PLACEHOLDER",
    "augment_secrets_with_scrubber",
    "sanitize_single_line",
    "scrub_secrets",
]


def _build_lps(pattern: str) -> list[int]:
    lps = [0] * len(pattern)
    length = 0
    idx = 1
    while idx < len(pattern):
        if pattern[idx] == pattern[length]:
            length += 1
            lps[idx] = length
            idx += 1
        elif length:
            length = lps[length - 1]
        else:
            idx += 1
    return lps


def _ellipsis_len_at(body: str, idx: int) -> int:
    if body.startswith("...", idx):
        return 3
    return 1 if body.startswith("\u2026", idx) else 0


def _ellipsis_match_end(
    body: str,
    idx: int,
    matched: int,
    suffix_lens: list[int],
    dot_run_end: int,
) -> tuple[int | None, int]:
    ellipsis_len = _ellipsis_len_at(body, idx)
    n = len(body)
    after = idx + ellipsis_len
    min_tail = 1 if matched >= MIN_TRUNCATED_SECRET_PREFIX_LEN else MIN_ELLIPSIS_SUFFIX_LEN
    tail_len = suffix_lens[after] if after < n else 0
    if tail_len >= min_tail:
        return after + tail_len, dot_run_end
    if ellipsis_len == 3:
        after_dots = max(after, dot_run_end)
        while after_dots < n and body[after_dots] == ".":
            after_dots += 1
        dot_run_end = max(dot_run_end, after_dots)
        if after < after_dots < n:
            dot_tail = suffix_lens[after_dots]
            if dot_tail >= min_tail:
                return after_dots + dot_tail, dot_run_end
    return (after if matched >= MIN_TRUNCATED_SECRET_PREFIX_LEN else None), dot_run_end


def _scrub_truncated_secret(body: str, secret: str) -> str:
    if secret[:MIN_ELLIPSIS_PREFIX_LEN] not in body:
        return body
    lps = _build_lps(secret)
    suffix_lens: list[int] | None = None
    sec_len = len(secret)
    out: list[str] = []
    emit_from = 0
    matched = 0
    dot_run_end = 0
    idx = 0
    while idx < len(body):
        if matched >= MIN_ELLIPSIS_PREFIX_LEN and _ellipsis_len_at(body, idx):
            suffix_lens = suffix_lens or _suffix_match_lengths(body, secret)
            end, dot_run_end = _ellipsis_match_end(body, idx, matched, suffix_lens, dot_run_end)
            if end is not None:
                out.append(body[emit_from : idx - matched])
                out.append(REDACTED_PLACEHOLDER)
                idx = end
                emit_from = end
                matched = 0
                continue
        ch = body[idx]
        while matched > 0 and secret[matched] != ch:
            matched = lps[matched - 1]
        if secret[matched] == ch:
            matched += 1
        if matched == sec_len:
            out.append(body[emit_from : idx + 1 - matched])
            out.append(REDACTED_PLACEHOLDER)
            emit_from = idx + 1
            matched = 0
        idx += 1
    if matched >= MIN_TRUNCATED_SECRET_PREFIX_LEN:
        out.append(body[emit_from : len(body) - matched])
        out.append(REDACTED_PLACEHOLDER)
        return "".join(out)
    if emit_from == 0:
        return body
    out.append(body[emit_from:])
    return "".join(out)


def _suffix_match_lengths(body: str, secret: str) -> list[int]:
    """Return `lens` where `lens[i]` is the longest suffix of `secret` starting at `body[i]` in linear time."""
    rev_secret = secret[::-1]
    lps = _build_lps(rev_secret)
    pat_len = len(rev_secret)
    n = len(body)
    lens = [0] * n
    matched = 0
    for r_idx, ch in enumerate(body[::-1]):
        while matched > 0 and rev_secret[matched] != ch:
            matched = lps[matched - 1]
        if rev_secret[matched] == ch:
            matched += 1
        lens[n - 1 - r_idx] = matched
        if matched == pat_len:
            matched = lps[matched - 1]
    return lens


def _find_next_ellipsis(body: str, start: int) -> tuple[int, int]:
    ascii_pos = body.find("...", start)
    uni_pos = body.find("\u2026", start)
    if ascii_pos == -1:
        return uni_pos, 1
    if uni_pos == -1 or ascii_pos < uni_pos:
        return ascii_pos, 3
    return uni_pos, 1


def _scrub_ellipsis_suffix(body: str, secret: str) -> str:
    min_suffix = MIN_ELLIPSIS_PREFIX_LEN
    if len(secret) < min_suffix or secret[-min_suffix:] not in body:
        return body
    n = len(body)
    suffix_lens = _suffix_match_lengths(body, secret)
    out: list[str] = []
    emit_from = 0
    search = 0
    while search < n:
        pos, ell_len = _find_next_ellipsis(body, search)
        if pos == -1:
            break
        after = pos + ell_len
        matched = suffix_lens[after] if after < n else 0
        if matched < min_suffix:
            search = pos + 1
            continue
        replace_start = after
        for k in range(min(MIN_ELLIPSIS_PREFIX_LEN - 1, pos - emit_from), MIN_TRANSIENT_SECRET_LEN - 1, -1):
            if secret.startswith(body[pos - k : pos]):
                replace_start = pos - k
                break
        out.append(body[emit_from:replace_start])
        out.append(REDACTED_PLACEHOLDER)
        emit_from = after + matched
        search = emit_from
    if emit_from == 0:
        return body
    out.append(body[emit_from:])
    return "".join(out)


def scrub_secrets(text: str, secret_values: set[str]) -> str:
    """Replace any recorded non-trivial secret strings (including truncated or ellipsized fragments)."""
    if not text or not secret_values:
        return text
    for secret in sorted(secret_values, key=lambda s: (-len(s), s)):
        if len(secret) < MIN_TRANSIENT_SECRET_LEN:
            continue
        if secret in text:
            text = text.replace(secret, REDACTED_PLACEHOLDER)
        if len(secret) >= MIN_ELLIPSIS_PREFIX_LEN:
            has_marker = text.endswith(TRUNCATION_MARKER)
            body = text.removesuffix(TRUNCATION_MARKER) if has_marker else text
            scrubbed_body = _scrub_ellipsis_suffix(_scrub_truncated_secret(body, secret), secret)
            if scrubbed_body != body:
                text = f"{scrubbed_body}{TRUNCATION_MARKER if has_marker else ''}"
    return text


def augment_secrets_with_scrubber(secret_values: Iterable[str], scrubber: PathScrubber) -> set[str]:
    """Extend recorded secret strings with path-scrubbed variants once before batch scrubbing."""
    augmented = set(secret_values)
    for secret in tuple(augmented):
        scrubbed_secret = scrubber.scrub(secret)
        if (
            scrubbed_secret != secret
            and len(scrubbed_secret) >= MIN_TRANSIENT_SECRET_LEN
            and scrubbed_secret not in _BARE_PATH_PLACEHOLDERS
        ):
            augmented.add(scrubbed_secret)
    return augmented


def sanitize_single_line(
    text: str,
    scrubber: PathScrubber,
    *,
    max_len: int = MAX_STRING_LEN,
    secret_values: set[str] | None = None,
    pre_augmented: bool = False,
) -> str:
    """Strip unsafe Unicode first, then scrub paths and secrets, then bound length."""
    value = scrubber.scrub(strip_unsafe_unicode(text, multiline=False))
    if secret_values:
        augmented = secret_values if pre_augmented else augment_secrets_with_scrubber(secret_values, scrubber)
        value = scrub_secrets(value, augmented)
    return truncate_text(value, max_len)
