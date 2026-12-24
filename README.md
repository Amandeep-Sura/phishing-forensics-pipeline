# phishing-forensics-pipeline
# 🎣 Phishing Forensics & OSINT Pipeline

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=flat-square&logo=python&logoColor=white)
![Bulk Extractor](https://img.shields.io/badge/Bulk_Extractor-2.1.1-2C3E50?style=flat-square)
![Dataset](https://img.shields.io/badge/Dataset-7%2C069_Emails-red?style=flat-square)
![OSINT](https://img.shields.io/badge/OSINT-VirusTotal_%7C_ThreatFox_%7C_MXToolbox-orange?style=flat-square)

An automated digital forensics & threat-intelligence investigation across **7,069 real-world phishing `.eml` files** (290 MB from [`phishing_pot`](https://github.com/rf-peixoto/phishing_pot)), combining **Bulk Extractor** artifact carving, a custom **8-function Python analysis layer**, and live **OSINT reputation pivots**.

> *Collaborative 2-person digital forensics project.*

## ⚡ Key Findings at a Glance

| Metric | Finding | So What? |
| :--- | :--- | :--- |
| **SPF / DKIM / DMARC** | `54%` missing DKIM · `44%` missing DMARC · `14%` SPF fail | Over half the corpus lacked cryptographic auth |
| **Reply-To Hijacking** | **1,091 emails (`15.4%`)** | Mismatched `From` vs `Reply-To` diverting victim replies |
| **Brand Impersonation** | **76.0%** keyword hit rate (Microsoft: `7,268`) | Heavy social engineering targeting tech & tax brands |
| **URL Obfuscation** | `6,773` shorteners (`t.co`: `5,747`) | Hiding phishing destinations behind trusted redirects |
| **Cloud / LOTS Abuse** | `2,434` cloud links (`storage.googleapis.com`: `1,179`) | Clean AV vendor scores masking community abuse (`-79` VT score) |
| **Active IOCs** | `juliodedansk.icu` (`-55` VT) · `facebook.com` ThreatFox C2 | Heuristic & community intel caught what signature AV missed |

## 🧰 Pipeline Architecture

1. **Chain of Custody:** `sha256sum` hashing across all 7,069 `.eml` files at intake.
2. **Artifact Carving:** Recursive **Bulk Extractor 2.1.1** scan (`290 MB` in `121.3s` → `70,767` email features).
3. **Python Analysis (`analyse_phishing.py`):**
   - Top domains & URLs extraction
   - Header authentication (`SPF`, `DKIM`, `DMARC`) & `Reply-To` mismatch detection
   - 5-category phishing keyword scoring (Urgency, Financial, Credentials, Authority, Action)
   - Campaign timeline aggregation (`2019–2026`)
   - Sender infrastructure clustering & free-provider abuse
   - Suspicious URL / TLD / shortener / cloud-hosting detection
   - Attachment profiling (flagging random alphanumeric PDF drops)
   - Vishing phone-number cycling detection (`...101190` / `...701190` suffixes)
4. **OSINT Verification:** Pivoted top 10 domains & URLs through **MXToolbox, URLVoid, VirusTotal (94 vendors), PhishTank, and ThreatFox**.

## 🚀 How to Run

```bash
# 1. Run Bulk Extractor on your .eml corpus
bulk_extractor -o ./bulk-output/ -R ./evidence/email/

# 2. Execute the Python analysis script
python3 analyse_phishing.py
