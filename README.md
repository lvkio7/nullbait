# nullbait 🎣

> Phishing email analyzer for the terminal — Blue Team / SOC tool

`nullbait` reads a saved email (`.eml`), looks for the classic signs of phishing and gives it a **risk score from 0 to 100**. Pure Python standard library: no dependencies, nothing to install.

![nullbait preview](docs/preview.png)

## What it checks

| Area | Checks |
|---|---|
| **Authentication** | SPF, DKIM and DMARC results from `Authentication-Results` |
| **Sender** | Reply-To / Return-Path pointing to another domain, display-name spoofing, lookalike domains (`itau-seguranca.com`, `paypa1.com`) |
| **Links** | Visible text ≠ real destination, raw IP URLs, URL shorteners, punycode (`xn--`), abused TLDs, `@` tricks |
| **Content** | Urgency / pressure language (PT-BR and EN) |
| **Attachments** | Dangerous extensions (`.exe`, `.js`, `.iso`, `.docm`…) and double extensions (`invoice.pdf.exe`) |

## Install

### Option 1: install as a command (recommended)

```bash
pipx install git+https://github.com/lvkio7/nullbait.git
nullbait suspicious_email.eml
```

After installing, `nullbait` works from **any folder**.

> **No pipx?** Install it once:
> - Linux / Mac: `python3 -m pip install --user pipx` then `python3 -m pipx ensurepath`
> - Windows: `py -m pip install --user pipx` then `py -m pipx ensurepath`
>
> Reopen the terminal afterwards.

Update: `pipx upgrade nullbait` · Remove: `pipx uninstall nullbait`

### Option 2: clone and run

```bash
git clone https://github.com/lvkio7/nullbait.git
cd nullbait
python3 nullbait.py samples/phishing_banco.eml   # Windows: py nullbait.py samples\phishing_banco.eml
```

## Usage

```bash
# analyze one email
nullbait email.eml

# analyze several at once
nullbait samples/*.eml

# JSON output (for scripts / SIEM)
nullbait email.eml --json
```

**Exit code:** `2` if any email is HIGH risk, `0` otherwise — useful for automation.

> 💡 To get a `.eml`: in Gmail open the email → ⋮ → *Download message*. In Outlook: *File → Save As*.

## Risk levels

| Score | Level | Recommendation |
|---|---|---|
| 0–29 | 🟢 LOW | No strong phishing signs |
| 30–59 | 🟡 MEDIUM | Confirm with the sender through another channel |
| 60–100 | 🔴 HIGH | Don't click, don't open attachments, report it |

![medium and low examples](docs/preview2.png)

## Sample emails

The `samples/` folder has three fake emails for testing: a bank phishing (high), a suspicious promo (medium) and a legitimate GitHub notification (low). The phishing sample uses documentation/test IPs and fake domains.

---

## 🇧🇷 Em português

`nullbait` é uma ferramenta de terminal que analisa e-mails salvos (`.eml`) e procura sinais de phishing: falha de SPF/DKIM/DMARC, remetente disfarçado, links que mostram um site e levam para outro, links encurtados, domínios que imitam marcas (bancos, Correios, Receita), linguagem de urgência e anexos perigosos. No final, dá uma nota de risco de 0 a 100.

Projeto de estudo de **Blue Team / SOC**, feito durante o curso de Cyber Security na FIAP.

```bash
pipx install git+https://github.com/lvkio7/nullbait.git
nullbait email.eml
```

## ⚠️ Disclaimer

Educational project. `nullbait` uses heuristics and does not replace a real email security gateway — it can produce false positives and false negatives.

## License

MIT

---

Feito por **Caio Santos** · [GitHub @lvkio7](https://github.com/lvkio7) · veja também o [lockout](https://github.com/lvkio7/lockout), detector de brute force em logs SSH, e o [requ1em](https://github.com/lvkio7/requiem), meu framework de recon.
