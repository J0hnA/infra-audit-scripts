#!/usr/bin/env python3
"""
Audit lecture seule de la sécurité DNS e-mail (MX, SPF, DMARC, DKIM, CAA)
et de l'expiration des certificats TLS en Python 3 pure stdlib (zéro dépendance pip).

Utilise 'dig' si disponible, sinon bascule automatiquement sur 'nslookup'.
"""

import argparse
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional


DEFAULT_DKIM_SELECTORS = ["selector1", "selector2", "default", "google", "mail", "dkim", "k1"]


def query_dns_records(name: str, record_type: str, dns_server: str = "1.1.1.1") -> List[str]:
    """Interroge un enregistrement DNS via dig ou nslookup sans dépendance externe."""
    if shutil.which("dig"):
        cmd = ["dig", f"@{dns_server}", "+short", record_type, name]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if record_type.upper() == "TXT":
            cleaned = []
            for ln in lines:
                parts = re.findall(r'"([^"]*)"', ln)
                cleaned.append("".join(parts) if parts else ln.strip('"'))
            return cleaned
        return lines

    if shutil.which("nslookup"):
        cmd = ["nslookup", f"-type={record_type}", name, dns_server]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        output = proc.stdout
        results: List[str] = []
        if record_type.upper() == "TXT":
            for m in re.finditer(r'text\s*=\s*(.+)', output, re.IGNORECASE):
                parts = re.findall(r'"([^"]*)"', m.group(1))
                results.append("".join(parts) if parts else m.group(1).strip().strip('"'))
        elif record_type.upper() == "MX":
            for m in re.finditer(r'mail exchanger\s*=\s*(.+)', output, re.IGNORECASE):
                results.append(m.group(1).strip())
        elif record_type.upper() == "CNAME":
            for m in re.finditer(r'canonical name\s*=\s*(.+)', output, re.IGNORECASE):
                results.append(m.group(1).strip())
        else:
            for ln in output.splitlines():
                if "=" in ln and "Server:" not in ln:
                    results.append(ln.split("=", 1)[1].strip())
        return results

    raise RuntimeError("Ni 'dig' ni 'nslookup' n'est disponible sur ce système.")


def inspect_spf(txt_records: List[str]) -> Dict[str, object]:
    """Analyse la présence, l'unicité et le nombre de lookups directs de l'enregistrement SPF."""
    spfs = [t for t in txt_records if re.match(r"^v=spf1(\s|$)", t, re.IGNORECASE)]
    if not spfs:
        return {"status": "CRITICAL", "records": [], "lookups_direct": 0, "notes": "Aucun SPF trouvé."}
    if len(spfs) > 1:
        return {"status": "CRITICAL", "records": spfs, "lookups_direct": 0, "notes": "Plusieurs SPF détectés (RFC invalide)."}

    spf = spfs[0]
    lookups = len(re.findall(r"(?:^|\s)[+\-~?]?(?:include:|a(?::|/|\s|$)|mx(?::|/|\s|$)|ptr(?::|\s|$)|exists:|redirect=)", spf, re.IGNORECASE))
    notes = []
    status = "OK"
    if lookups > 10:
        status = "CRITICAL"
        notes.append(f"Trop de lookups DNS directs ({lookups} > 10).")
    elif lookups >= 8:
        status = "WARN"
        notes.append(f"Lookups directs proches de la limite ({lookups}/10).")

    if "+all" in spf:
        status = "CRITICAL"
        notes.append("Mécanisme +all dangereux détecté.")
    elif "~all" in spf:
        if status == "OK":
            status = "INFO"
        notes.append("~all (SoftFail) actif ; envisager -all.")
    elif "-all" in spf:
        notes.append("-all (HardFail) actif.")

    return {"status": status, "records": spfs, "lookups_direct": lookups, "notes": " ".join(notes)}


def inspect_dmarc(txt_records: List[str]) -> Dict[str, object]:
    """Analyse l'enregistrement _dmarc et sa politique."""
    dmarcs = [t for t in txt_records if t.lower().startswith("v=dmarc1")]
    if not dmarcs:
        return {"status": "CRITICAL", "records": [], "policy": None, "notes": "Aucun enregistrement DMARC."}
    rec = dmarcs[0]
    pol_match = re.search(r"\bp=(none|quarantine|reject)\b", rec, re.IGNORECASE)
    policy = pol_match.group(1).lower() if pol_match else "unknown"
    status = "OK" if policy in ("quarantine", "reject") else "WARN"
    note = "Politique en observation uniquement (p=none)." if policy == "none" else f"Politique active : p={policy}."
    return {"status": status, "records": dmarcs, "policy": policy, "notes": note}


def inspect_tls(host: str, port: int = 443) -> Dict[str, object]:
    """Vérifie le certificat TLS présenté sur host:port."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after_str = cert.get("notAfter", "")
        exp = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (exp - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        status = "CRITICAL" if days_left < 15 else ("WARN" if days_left < 30 else "OK")
        return {
            "host": host,
            "status": status,
            "expires_utc": exp.strftime("%Y-%m-%d"),
            "days_left": days_left,
            "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
        }
    except Exception as exc:
        return {"host": host, "status": "ERROR", "error": str(exc)}


def run_audit(domain: str, selectors: List[str], tls_hosts: List[str], dns_server: str) -> Dict[str, object]:
    mx_records = query_dns_records(domain, "MX", dns_server)
    txt_records = query_dns_records(domain, "TXT", dns_server)
    dmarc_records = query_dns_records(f"_dmarc.{domain}", "TXT", dns_server)
    caa_records = query_dns_records(domain, "CAA", dns_server)

    dkim_found: Dict[str, List[str]] = {}
    for sel in selectors:
        fqdn = f"{sel}._domainkey.{domain}"
        cname = query_dns_records(fqdn, "CNAME", dns_server)
        txt = query_dns_records(fqdn, "TXT", dns_server)
        vals = cname + txt
        if vals:
            dkim_found[sel] = vals

    tls_results = [inspect_tls(h) for h in tls_hosts]

    return {
        "domain": domain,
        "dns_server": dns_server,
        "checked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "mx": mx_records,
        "spf": inspect_spf(txt_records),
        "dmarc": inspect_dmarc(dmarc_records),
        "dkim_found": dkim_found,
        "caa": caa_records,
        "tls": tls_results,
    }


def to_markdown(report: Dict[str, object]) -> str:
    lines = [
        f"# Audit DNS E-mail & TLS : {report['domain']}",
        "",
        f"- Date UTC : {report['checked_at_utc']}",
        f"- Serveur DNS interrogé : {report['dns_server']}",
        "",
        "## MX",
    ]
    mx = report["mx"]
    lines.extend([f"- {m}" for m in mx] if mx else ["- Aucun MX trouvé."])

    spf = report["spf"]
    lines.extend([
        "",
        "## SPF",
        f"- Statut : {spf['status']} | Lookups directs : {spf['lookups_direct']}/10",
        f"- Notes : {spf['notes']}",
    ])
    for r in spf["records"]:
        lines.append(f"- Valeur : `{r}`")

    dmarc = report["dmarc"]
    lines.extend([
        "",
        "## DMARC",
        f"- Statut : {dmarc['status']} | Politique : {dmarc['policy']}",
        f"- Notes : {dmarc['notes']}",
    ])
    for r in dmarc["records"]:
        lines.append(f"- Valeur : `{r}`")

    lines.extend(["", "## DKIM (sélecteurs testés)"])
    dkim = report["dkim_found"]
    if dkim:
        for sel, vals in dkim.items():
            lines.append(f"- `{sel}` : {', '.join(vals)}")
    else:
        lines.append("- Aucun sélecteur standard détecté.")

    lines.extend(["", "## CAA"])
    caa = report["caa"]
    lines.extend([f"- {c}" for c in caa] if caa else ["- Aucun enregistrement CAA."])

    if report["tls"]:
        lines.extend(["", "## Certificats TLS"])
        for t in report["tls"]:
            if "error" in t:
                lines.append(f"- {t['host']} : ERREUR ({t['error']})")
            else:
                lines.append(f"- {t['host']} : {t['status']} | Expire le {t['expires_utc']} ({t['days_left']} j) | {t['issuer']}")

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit lecture seule DNS e-mail et TLS (Python stdlib).")
    parser.add_argument("domain", help="Nom de domaine à auditer (ex. exemple.fr)")
    parser.add_argument("--dns", default="1.1.1.1", help="Serveur DNS à interroger (défaut: 1.1.1.1)")
    parser.add_argument("--selector", action="append", dest="selectors", help="Sélecteur DKIM supplémentaire")
    parser.add_argument("--tls-host", action="append", dest="tls_hosts", default=[], help="Hôte HTTPS à vérifier sur port 443")
    parser.add_argument("--json", dest="json_out", help="Chemin fichier export JSON")
    parser.add_argument("--markdown", dest="md_out", help="Chemin fichier export Markdown")
    args = parser.parse_args()

    selectors = list(DEFAULT_DKIM_SELECTORS)
    if args.selectors:
        for s in args.selectors:
            if s not in selectors:
                selectors.append(s)

    report = run_audit(args.domain, selectors, args.tls_hosts, args.dns)
    md = to_markdown(report)
    print(md)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(md)

    return 0


if __name__ == "__main__":
    sys.exit(main())
