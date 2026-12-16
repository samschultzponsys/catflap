"""QR codes for "Add a phone": the WireGuard app scans the config straight off the screen.

Uses the small pure-Python ``segno`` package when it's installed (it is in the
Flatpak and Windows builds); without it CatFlap offers to save the .conf file
instead, which the WireGuard app can also import.
"""

from __future__ import annotations


def available() -> bool:
    try:
        import segno  # noqa: F401
    except ImportError:
        return False
    return True


def png(text: str, scale: int = 6) -> bytes:
    """The QR code as PNG bytes (error correction M, as the WireGuard apps expect)."""
    import io

    import segno
    buf = io.BytesIO()
    segno.make(text, error="m", micro=False).save(buf, kind="png", scale=scale, border=4)
    return buf.getvalue()


def terminal(text: str) -> str:
    """The QR code drawn with block characters, for `catflap device-add`."""
    import io

    import segno
    buf = io.StringIO()
    segno.make(text, error="m", micro=False).terminal(out=buf, compact=True)
    return buf.getvalue()
