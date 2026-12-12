"""Command-line entry point: python -m gambit example.com

Flow: confirm authorization, run Gather once on the apex, discover
the (capped) host list, then run the per-host modules (takeover
included) against every live host through
:func:`gambit.pipeline.run_pipeline`, and finally print the ranked
Triage report as text, Markdown, or JSON.
"""

import argparse
import os
import sys
import tempfile
from pathlib import Path

from gambit.http import set_tls_verification
from gambit.models import Finding, Severity
from gambit.modules import (
    baseline_headers,
    cookies,
    cors,
    exposed_files,
    fingerprint,
    gather,
    http_methods,
    ports,
    takeover,
    tls,
)
from gambit.net import clear_resolution_cache
from gambit.pipeline import (
    DEFAULT_MAX_HOSTS,
    discover_hosts,
    host_reachable,
    normalize_host,
    run_for_host,
    run_pipeline,
)
from gambit.triage import to_json, to_markdown, to_text

INSECURE_NOTE = (
    "NOTE: TLS certificate verification was disabled (--insecure). "
    "HTTPS requests accepted untrusted certificates and were not retried "
    "over plain HTTP."
)

# Run once on the apex target, in this order.
APEX_MODULES = [gather]

# Run against every discovered host, in this order. Takeover lives here,
# not with the apex modules: a dangling CNAME is a subdomain problem,
# and the apex is the host least likely to have a service CNAME.
PER_HOST_MODULES = [
    takeover,
    fingerprint,
    baseline_headers,
    cookies,
    tls,
    cors,
    http_methods,
    exposed_files,
    ports,
]

# Web-fetch modules: gated by the liveness pre-flight, because each one
# can burn a full request timeout on a dead host.
WEB_MODULES = [fingerprint, baseline_headers, cookies, tls, cors, http_methods, exposed_files]

# Non-web modules: must run even when no web port answers -- a dangling
# CNAME and an open database port are findings precisely on such hosts.
INFRA_MODULES = [takeover, ports]

# Backwards-compatible alias: the modules run per host.
MODULES = PER_HOST_MODULES

_FORMATTERS = {
    "text": to_text,
    "md": to_markdown,
    "json": to_json,
}


def _positive_int(value: str) -> int:
    """argparse type for --max-hosts: an integer of at least 1."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def verification_disabled_finding(host: str) -> Finding:
    """INFO finding recorded when the operator passed ``--insecure``."""
    return Finding(
        severity=Severity.INFO,
        host=host,
        title="TLS certificate verification disabled",
        evidence=(
            "--insecure: HTTPS fetches and the TLS handshake did not verify "
            "certificates. A certificate failure was not retried over plain HTTP."
        ),
        why=(
            "Self-signed and untrusted certificates are common on pentest "
            "targets. With verification off, those sites can still be checked, "
            "but a network attacker could present a different certificate."
        ),
        next_step="Re-run without --insecure when the target uses a certificate you trust.",
    )


def format_report(findings, report_format: str, *, insecure: bool = False) -> str:
    """Render ``findings`` as ``text``, ``md``, or ``json`` (ranked).

    ``insecure=True`` puts a one-line note at the top of text and Markdown
    reports. JSON keeps a pure list; the matching INFO finding carries
    the same fact there.
    """
    try:
        formatter = _FORMATTERS[report_format]
    except KeyError:
        raise ValueError(f"unknown report format: {report_format!r}") from None
    body = formatter(findings)
    if not insecure or report_format == "json":
        return body
    if report_format == "md":
        return f"> {INSECURE_NOTE}\n\n{body}"
    return f"{INSECURE_NOTE}\n\n{body}"


def collect_findings(
    target: str, max_hosts: int = DEFAULT_MAX_HOSTS, *, insecure: bool = False
) -> list:
    """Run the full pipeline for ``target`` and return all findings.

    Gather runs once on the apex; host discovery uses Gather's crt.sh
    subdomain discovery (served from Gather's per-process cache, so
    crt.sh is queried once); the per-host modules -- takeover included --
    then run against the discovered (deduped, capped) hosts that pass a
    cheap liveness pre-flight. Per-module failures are isolated by the
    pipeline helpers, so one failing check never aborts the scan.

    ``insecure=True`` disables TLS certificate verification for the scan
    (HTTPS is still used) and records that choice as an INFO finding.
    DNS answers cached by an earlier scan are dropped first.
    """
    set_tls_verification(not insecure)
    clear_resolution_cache()
    findings = []
    if insecure:
        findings.append(verification_disabled_finding(target))
    findings.extend(run_for_host(target, APEX_MODULES))

    hosts = discover_hosts(
        target, discover=gather.discover_subdomains, max_hosts=max_hosts
    )
    findings.extend(
        run_pipeline(target, INFRA_MODULES, hosts=hosts, max_hosts=max_hosts)
    )
    findings.extend(
        run_pipeline(
            target,
            WEB_MODULES,
            hosts=hosts,
            max_hosts=max_hosts,
            preflight=host_reachable,
        )
    )
    return findings


# Short alias for callers that think of this as running the scan.
run_scan = collect_findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gambit",
        description="Recon-and-triage for the first hour of a web pentest.",
    )
    parser.add_argument("target", help="hostname to check, e.g. example.com")
    parser.add_argument(
        "--format",
        choices=("text", "md", "json"),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the report as JSON (deprecated alias for --format json)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )
    parser.add_argument(
        "--max-hosts",
        type=_positive_int,
        default=DEFAULT_MAX_HOSTS,
        metavar="N",
        help=(
            "maximum number of hosts to scan, including the target "
            f"(default: {DEFAULT_MAX_HOSTS})"
        ),
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="confirm you own the target or have written permission to test it",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help=(
            "disable TLS certificate verification for HTTPS requests and the "
            "TLS handshake (self-signed certificates and hostname mismatches "
            "are accepted). Off by default. Does not fall back to plain HTTP. "
            "The report notes that verification was disabled."
        ),
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    host = normalize_host(args.target)
    if not host:
        print("A hostname, IP address, or URL is required.", file=sys.stderr)
        return 1

    if not args.yes:
        try:
            answer = input(
                f"Do you own {host} or have written permission to test it? [y/N] "
            )
        except (EOFError, KeyboardInterrupt):
            print("\nAborting: authorization not confirmed.", file=sys.stderr)
            return 1
        if answer.strip().lower() not in ("y", "yes"):
            print("Aborting: authorization not confirmed.", file=sys.stderr)
            return 1

    if args.insecure:
        print(INSECURE_NOTE, file=sys.stderr)

    try:
        findings = collect_findings(
            args.target, max_hosts=args.max_hosts, insecure=args.insecure
        )
    except KeyboardInterrupt:
        print("\nScan interrupted.", file=sys.stderr)
        return 1

    report_format = "json" if args.json else args.format
    report = format_report(findings, report_format, insecure=args.insecure)

    if args.output:
        try:
            write_report(args.output, report)
        except OSError as exc:
            print(f"Could not write report to {args.output}: {exc}", file=sys.stderr)
            return 1
    else:
        print(report)
    return 0


def write_report(path: str, report: str) -> None:
    """Write *report* to *path* atomically, refusing a directory target."""
    dest = Path(path)
    if dest.exists() and dest.is_dir():
        raise OSError(f"Is a directory: {path}")
    parent = dest.parent
    if not parent.exists() or not parent.is_dir():
        raise OSError(f"No such directory: {parent}")
    fd, tmp = tempfile.mkstemp(prefix=".gambit-", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(report)
            if not report.endswith("\n"):
                fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


if __name__ == "__main__":
    sys.exit(main())
