"""DNS lookup helpers. Network failures are returned as findings, not hidden."""

from __future__ import annotations

import dns.exception
import dns.resolver


def resolve_txt(name: str, resolver: dns.resolver.Resolver | None = None) -> list[str]:
    resolver = resolver or dns.resolver.Resolver()
    answers = resolver.resolve(name, "TXT", lifetime=4.0)
    values: list[str] = []
    for answer in answers:
        # A TXT RR can contain multiple character strings; concatenate them per RFC behavior.
        values.append(b"".join(answer.strings).decode("utf-8", errors="replace"))
    return sorted(values)


def resolve_mx(name: str, resolver: dns.resolver.Resolver | None = None) -> list[str]:
    resolver = resolver or dns.resolver.Resolver()
    answers = resolver.resolve(name, "MX", lifetime=4.0)
    return sorted(f"{answer.preference} {str(answer.exchange).rstrip('.')}" for answer in answers)


def _lookup_error(exc: Exception) -> str:
    """Return a stable, actionable DNS failure category."""
    if isinstance(exc, dns.resolver.NXDOMAIN):
        return "nxdomain"
    if isinstance(exc, dns.resolver.NoAnswer):
        return "no_answer"
    if isinstance(exc, dns.resolver.NoNameservers):
        return "no_nameservers"
    if isinstance(exc, dns.resolver.LifetimeTimeout):
        return "lifetime_timeout"
    if isinstance(exc, dns.exception.Timeout):
        return "timeout"
    return f"lookup_error:{type(exc).__name__}"


def safe_txt(name: str) -> tuple[list[str], str | None]:
    try:
        return resolve_txt(name), None
    except Exception as exc:  # defensive boundary around external DNS responses
        return [], _lookup_error(exc)


def safe_mx(name: str) -> tuple[list[str], str | None]:
    try:
        return resolve_mx(name), None
    except Exception as exc:  # defensive boundary around external DNS responses
        return [], _lookup_error(exc)
