#!/usr/bin/env python3
"""
nullbait — analisador de e-mails de phishing (Blue Team / SOC)
Autor: Caio Santos (github.com/lvkio7)

Lê um e-mail salvo (.eml), procura sinais de phishing e dá uma nota de risco.
Usa só a biblioteca padrão do Python: nada para instalar.

Uso:
    python3 nullbait.py samples/phishing_banco.eml
    python3 nullbait.py samples/*.eml
    python3 nullbait.py email.eml --json
"""

import argparse
import ipaddress
import json
import os
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

VERSION = "1.0.0"


def _compat_windows():
    """Ativa cores ANSI e UTF-8 no Prompt de Comando do Windows."""
    if os.name != "nt":
        return
    try:
        import ctypes
        k = ctypes.windll.kernel32
        k.SetConsoleMode(k.GetStdHandle(-11), 7)
    except Exception:
        pass
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass


_compat_windows()

# ─────────────────────────── cores do terminal ───────────────────────────
def _fg(hex_):
    r, g, b = (int(hex_[i:i + 2], 16) for i in (1, 3, 5))
    return f"\033[38;2;{r};{g};{b}m"


def _tag(hex_):
    r, g, b = (int(hex_[i:i + 2], 16) for i in (1, 3, 5))
    return f"\033[38;2;18;16;28;48;2;{r};{g};{b}m"


# paleta única (cores vivas com o mesmo brilho)
P_ACCENT = "#b26bff"   # violeta — identidade do nullbait
P_RED = "#ff4f7b"      # risco alto
P_YELLOW = "#ffbe3d"   # risco médio
P_GREEN = "#2ee59d"    # ok / risco baixo
P_TEXT = "#e8e6f5"     # texto principal
P_MUTED = "#6e6a8c"    # bordas, rótulos, detalhes

PINK = _fg(P_ACCENT)   # cor de destaque
RED = _fg(P_RED)
YELLOW = _fg(P_YELLOW)
GREEN = _fg(P_GREEN)
WHITE = _fg(P_TEXT)
GRAY = _fg(P_MUTED)
BOLD = "\033[1m"
RESET = "\033[0m"
BG_RED = _tag(P_RED)
BG_YELLOW = _tag(P_YELLOW)
BG_GREEN = _tag(P_GREEN)
BG_PINK = _tag(P_ACCENT)

WIDTH = 88


def header():
    title = (f" {PINK}{BOLD}◆ nullbait{RESET}  {GRAY}·{RESET}  {GRAY}phishing email analyzer{RESET}"
             f"  {GRAY}·{RESET}  {PINK}by lvkio{RESET}")
    ver = f"{GRAY}v{VERSION} {RESET}"
    gap = WIDTH - 2 - len(" ◆ nullbait  ·  phishing email analyzer  ·  by lvkio") - len(f"v{VERSION} ")
    return (
        f"{GRAY}╭{'─' * (WIDTH - 2)}╮{RESET}\n"
        f"{GRAY}│{RESET}{title}{' ' * gap}{ver}{GRAY}│{RESET}\n"
        f"{GRAY}╰{'─' * (WIDTH - 2)}╯{RESET}"
    )


# ─────────────────────────── listas de referência ───────────────────────────
URGENCY_WORDS = [
    # português
    "urgente", "imediatamente", "bloqueada", "bloqueado", "suspensa", "suspenso",
    "verifique sua conta", "confirme seus dados", "atualize seus dados",
    "sua conta será", "últimas horas", "prazo", "clique aqui", "senha expira",
    "acesso não autorizado", "pagamento pendente", "você ganhou", "prêmio",
    # inglês
    "urgent", "immediately", "suspended", "verify your account", "confirm your",
    "update your", "click here", "password expires", "unusual activity",
    "you have won", "final notice", "act now",
]

DANGEROUS_EXT = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".hta", ".ps1", ".msi", ".jar", ".lnk", ".iso", ".img",
    ".html", ".htm", ".docm", ".xlsm", ".pptm", ".one",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly",
    "rebrand.ly", "shorturl.at", "tiny.cc", "encurtador.com.br",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".zip", ".mov", ".tk", ".ml", ".ga", ".cf",
    ".gq", ".icu", ".buzz", ".rest", ".support", ".live",
}

# marcas muito imitadas em golpes no Brasil e no mundo
BRANDS = [
    "paypal", "microsoft", "office365", "outlook", "apple", "icloud", "google",
    "netflix", "amazon", "itau", "bradesco", "santander", "caixa", "nubank",
    "bancodobrasil", "mercadolivre", "correios", "receita", "gov",
]

# trocas que golpistas fazem para imitar letras (paypa1, micr0soft...)
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


# ─────────────────────────── leitura do e-mail ───────────────────────────
class LinkParser(HTMLParser):
    """Pega todos os <a href="...">texto</a> de um corpo HTML."""

    def __init__(self):
        super().__init__()
        self.links = []          # lista de (href, texto visível)
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), "".join(self._text).strip()))
            self._href = None


def load_email(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_bodies(msg):
    """Devolve (texto_puro, html) do e-mail."""
    text, html = "", ""
    for part in msg.walk():
        if part.is_multipart() or part.get_filename():
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            continue
        if ctype == "text/plain":
            text += content
        elif ctype == "text/html":
            html += content
    return text, html


def get_attachments(msg):
    return [part.get_filename() for part in msg.walk() if part.get_filename()]


def domain_of(address):
    addr = parseaddr(address or "")[1].lower()
    return addr.split("@")[-1] if "@" in addr else ""


def base_domain(domain):
    """'mail.itau.com.br' -> 'itau.com.br' (aproximado, sem lista pública)."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "net", "org", "gov", "edu", "co"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ─────────────────────────── as verificações ───────────────────────────
# Cada achado é (pontos, gravidade, mensagem). Gravidade: alto / medio / info.

def check_auth(msg):
    findings = []
    results = " ".join(msg.get_all("Authentication-Results", [])).lower()
    if not results:
        return [(10, "medio", "Sem cabeçalho Authentication-Results (não dá para checar SPF/DKIM/DMARC)")]
    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{proto}=(\w+)", results)
        status = m.group(1) if m else "ausente"
        if status in ("fail", "softfail", "permerror"):
            findings.append((20, "alto", f"{proto.upper()} falhou ({status}) — remetente pode ser falso"))
        elif status in ("none", "neutral", "ausente", "temperror"):
            findings.append((8, "medio", f"{proto.upper()} sem resultado ({status})"))
        else:
            findings.append((0, "info", f"{proto.upper()} = {status}"))
    return findings


def check_sender(msg):
    findings = []
    from_name, from_addr = parseaddr(msg.get("From", ""))
    from_dom = domain_of(msg.get("From"))
    reply_dom = domain_of(msg.get("Reply-To"))
    return_dom = domain_of(msg.get("Return-Path"))

    if reply_dom and base_domain(reply_dom) != base_domain(from_dom):
        findings.append((15, "alto", f"Reply-To vai para outro domínio: {reply_dom} (From é {from_dom})"))

    if return_dom and base_domain(return_dom) != base_domain(from_dom):
        findings.append((10, "medio", f"Return-Path diferente do From: {return_dom}"))

    # nome de exibição com marca, mas domínio não é da marca
    name_clean = re.sub(r"[^a-z]", "", from_name.lower())
    for brand in BRANDS:
        if brand in name_clean and brand not in from_dom.replace("-", "").replace(".", ""):
            findings.append((15, "alto", f'Nome "{from_name}" imita a marca {brand}, mas o domínio é {from_dom}'))
            break

    # nome de exibição contendo um e-mail diferente do real
    m = re.search(r"[\w.+-]+@[\w.-]+", from_name)
    if m and m.group(0).lower() != from_addr.lower():
        findings.append((15, "alto", f"Nome de exibição mostra um e-mail falso: {m.group(0)}"))

    # domínio parecido com marca (typosquatting)
    look = lookalike(from_dom)
    if look:
        findings.append((20, "alto", f"Domínio do remetente parece imitar '{look}': {from_dom}"))

    return findings


def lookalike(domain):
    """Retorna a marca imitada se o domínio for uma imitação, senão None."""
    label = base_domain(domain).split(".")[0]
    translated = label.translate(LEET)
    for brand in BRANDS:
        if label == brand:
            return None  # domínio é da própria marca
        if translated == brand or (brand in translated and label != translated):
            return brand
        if brand in label and label != brand and len(brand) >= 4:
            return brand  # ex.: itau-seguranca, paypal-verify
    return None


def check_urls(text, html):
    findings = []
    urls = set(re.findall(r"https?://[^\s\"'<>)]+", text + " " + html))

    parser = LinkParser()
    parser.feed(html)
    for href, visible in parser.links:
        urls.add(href)
        shown = re.search(r"(?:https?://)?([\w-]+(?:\.[\w-]+)+)", visible)
        real = urlparse(href).hostname or ""
        if shown and real and base_domain(shown.group(1)) != base_domain(real):
            findings.append((20, "alto", f'Link mostra "{shown.group(1)}" mas leva para {real}'))

    for url in sorted(urls):
        host = (urlparse(url).hostname or "").lower()
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            findings.append((15, "alto", f"Link aponta direto para um IP: {url}"))
        except ValueError:
            pass
        if host in SHORTENERS:
            findings.append((10, "medio", f"Link encurtado esconde o destino: {url}"))
        if host.startswith("xn--") or ".xn--" in host:
            findings.append((15, "alto", f"Domínio com punycode (letras disfarçadas): {host}"))
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            findings.append((8, "medio", f"Domínio com TLD muito usado em golpes: {host}"))
        if "@" in urlparse(url).netloc:
            findings.append((15, "alto", f"URL com @ (truque para enganar o destino): {url}"))
        brand = lookalike(host)
        if brand:
            findings.append((15, "alto", f"Domínio do link imita '{brand}': {host}"))

    if urls and not findings:
        findings.append((0, "info", f"{len(urls)} link(s) encontrado(s), nada suspeito"))
    return findings, sorted(urls)


def check_urgency(subject, text, html):
    content = f"{subject} {text} {re.sub(r'<[^>]+>', ' ', html)}".lower()
    hits = sorted({w for w in URGENCY_WORDS if w in content})
    if not hits:
        return []
    points = min(5 * len(hits), 20)
    sev = "alto" if len(hits) >= 3 else "medio"
    return [(points, sev, f"Linguagem de pressão/urgência: {', '.join(hits[:6])}")]


def check_attachments(names):
    findings = []
    for name in names:
        low = name.lower()
        ext = "." + low.rsplit(".", 1)[-1] if "." in low else ""
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.\w+$", low):
            findings.append((25, "alto", f"Anexo com extensão dupla (disfarce): {name}"))
        elif ext in DANGEROUS_EXT:
            findings.append((25, "alto", f"Anexo perigoso ({ext}): {name}"))
        else:
            findings.append((0, "info", f"Anexo: {name}"))
    return findings


# ─────────────────────────── análise e relatório ───────────────────────────
def analyze(path):
    msg = load_email(path)
    text, html = get_bodies(msg)
    attachments = get_attachments(msg)
    subject = str(msg.get("Subject", ""))

    url_findings, urls = check_urls(text, html)
    sections = {
        "Autenticação": check_auth(msg),
        "Remetente": check_sender(msg),
        "Links": url_findings,
        "Conteúdo": check_urgency(subject, text, html),
        "Anexos": check_attachments(attachments),
    }

    score = min(sum(p for items in sections.values() for p, _, _ in items), 100)
    if score >= 60:
        level = "ALTO"
    elif score >= 30:
        level = "MÉDIO"
    else:
        level = "BAIXO"

    return {
        "file": path,
        "from": str(msg.get("From", "")),
        "subject": subject,
        "date": str(msg.get("Date", "")),
        "score": score,
        "risk": level,
        "urls": urls,
        "attachments": attachments,
        "findings": {
            sec: [{"points": p, "severity": s, "message": m} for p, s, m in items]
            for sec, items in sections.items()
        },
    }


def print_report(r):
    import textwrap

    tag = {
        "alto": f"{BG_RED} FAIL {RESET}",
        "medio": f"{BG_YELLOW} WARN {RESET}",
        "info": f"{BG_GREEN}  OK  {RESET}",
    }
    risk_bg = {"ALTO": BG_RED, "MÉDIO": BG_YELLOW, "BAIXO": BG_GREEN}[r["risk"]]
    risk_fg = {"ALTO": RED, "MÉDIO": YELLOW, "BAIXO": GREEN}[r["risk"]]

    # ── veredito primeiro, como num ticket de SOC
    segs = r["score"] // 10
    gauge = f"{risk_fg}{'▰' * segs}{GRAY}{'▱' * (10 - segs)}{RESET}"
    print()
    print(f"  {BOLD}VEREDITO{RESET}   {risk_bg}{BOLD} RISCO {r['risk']} {RESET}   {gauge}  {BOLD}{r['score']}{RESET}{GRAY}/100{RESET}")
    print()
    for label, value in (("FROM", r["from"]), ("SUBJECT", r["subject"]), ("FILE", r["file"])):
        print(f"  {GRAY}{label:<8}{RESET} {WHITE}{value}{RESET}")

    # ── achados em árvore
    msg_width = WIDTH - 20
    for section, items in r["findings"].items():
        if not items:
            continue
        title = f"{section.upper()} "
        print(f"\n  {PINK}{BOLD}{title}{RESET}{GRAY}{'─' * (WIDTH - 4 - len(title))}{RESET}")
        for i, f in enumerate(items):
            last = i == len(items) - 1
            branch = "└─" if last else "├─"
            cont = "  " if last else "│ "
            lines = textwrap.wrap(f["message"], msg_width, break_on_hyphens=False) or [""]
            pts = f"+{f['points']}" if f["points"] else ""
            first = lines[0]
            pad = msg_width - len(first)
            print(f"  {GRAY}{branch}{RESET} {tag[f['severity']]} {first}{' ' * pad} {GRAY}{pts:>4}{RESET}")
            for extra in lines[1:]:
                print(f"  {GRAY}{cont}{RESET}        {extra}")

    # ── recomendação final em caixa
    if r["risk"] == "ALTO":
        advice = "Não clique em links nem abra anexos. Reporte ao time de segurança."
    elif r["risk"] == "MÉDIO":
        advice = "Confirme com o remetente por outro canal antes de agir."
    else:
        advice = "Nenhum sinal forte de phishing encontrado."
    inner = max(WIDTH - 4, len(advice) + 10)
    print()
    print(f"  {GRAY}┌{'─' * inner}┐{RESET}")
    print(f"  {GRAY}│{RESET} {risk_fg}{BOLD}AÇÃO{RESET} {GRAY}›{RESET} {WHITE}{advice}{RESET}{' ' * (inner - 8 - len(advice))}{GRAY}│{RESET}")
    print(f"  {GRAY}└{'─' * inner}┘{RESET}")
    print()


def main():
    ap = argparse.ArgumentParser(description="nullbait — analisador de e-mails de phishing (.eml)")
    ap.add_argument("files", nargs="+", help="um ou mais arquivos .eml")
    ap.add_argument("--json", action="store_true", help="saída em JSON (para usar em outros scripts/SIEM)")
    args = ap.parse_args()

    results = []
    for path in args.files:
        try:
            results.append(analyze(path))
        except FileNotFoundError:
            print(f"{RED}[x] arquivo não encontrado: {path}{RESET}", file=sys.stderr)
        except Exception as e:
            print(f"{RED}[x] erro lendo {path}: {e}{RESET}", file=sys.stderr)

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return

    print(header())
    for r in results:
        print_report(r)

    # código de saída útil para automação: 2 = algum e-mail de risco alto
    sys.exit(2 if any(r["risk"] == "ALTO" for r in results) else 0)


if __name__ == "__main__":
    main()
