#!/usr/bin/env python3
"""
=============================================================
Phishing Email Investigation - Python Analysis Script

Dataset : rf-peixoto/phishing_pot (GitHub)
Tool    : Bulk Extractor 2.1.1 + Python 3
=============================================================
"""

import os
import re
import glob
from email import message_from_file
from collections import Counter
from datetime import datetime

# ─────────────────────────────────────────────
# CONFIGURE YOUR PATHS HERE
# ─────────────────────────────────────────────
EMAIL_DIR    = os.path.expanduser(
    "~/project-ngh-15-asu-05/evidence/phishing_pot-main/email/")
BULK_DIR     = os.path.expanduser(
    "~/project-ngh-15-asu-05/bulk-output/")
OUTPUT_DIR   = os.path.expanduser(
    "~/project-ngh-15-asu-05/notes/")

# ─────────────────────────────────────────────
# FUNCTION 1 — Top Domains and URLs
# ──────────────────────────────────────────── 

def extract_top_domains_urls(top_n=20):
    print("\n" + "="*60)
    print("FUNCTION 1 — TOP DOMAINS AND URLs")
    print("="*60)

    # ── Domains ──────────────────────────────
    domain_file = os.path.join(BULK_DIR, "domain_histogram.txt")
    domains = []
    with open(domain_file, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                count = int(parts[0].replace("n=", ""))
                domain = parts[1].strip()
                domains.append((count, domain))

    domains.sort(reverse=True)
    print(f"\n  Top {top_n} Domains Across All Emails:")
    print(f"  {'Count':<10} {'Domain'}")
    print(f"  {'-'*40}")
    for count, domain in domains[:top_n]:
        print(f"  {count:<10} {domain}")

    # ── URLs ─────────────────────────────────
    url_file = os.path.join(BULK_DIR, "url_histogram.txt")
    urls = []
    with open(url_file, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                count = int(parts[0].replace("n=", ""))
                url = parts[1].strip()
                urls.append((count, url))

    urls.sort(reverse=True)
    print(f"\n  Top {top_n} URLs Across All Emails:")
    print(f"  {'Count':<10} {'URL'}")
    print(f"  {'-'*60}")
    for count, url in urls[:top_n]:
        print(f"  {count:<10} {url}")

    # ── Save output ───────────────────────────
    out_path = os.path.join(OUTPUT_DIR, "function1_domains_urls.txt")
    with open(out_path, "w") as out:
        out.write("TOP DOMAINS\n")
        out.write(f"{'Count':<10} {'Domain'}\n")
        out.write("-"*40 + "\n")
        for count, domain in domains[:top_n]:
            out.write(f"{count:<10} {domain}\n")
        out.write("\nTOP URLs\n")
        out.write(f"{'Count':<10} {'URL'}\n")
        out.write("-"*60 + "\n")
        for count, url in urls[:top_n]:
            out.write(f"{count:<10} {url}\n")
    print(f"\n  Output saved to: {out_path}")
# ─────────────────────────────────────────────
# FUNCTION 2 — Header Analysis
# ─────────────────────────────────────────────
def analyze_headers(sample_size=100):
    print("\n" + "="*60)
    print("FUNCTION 2 — HEADER ANALYSIS")
    print("="*60)

    eml_files = sorted(glob.glob(os.path.join(EMAIL_DIR, "*.eml")))
    total = len(eml_files)

    # Counters
    reply_to_mismatches  = 0
    spf_pass   = 0; spf_fail   = 0; spf_none   = 0
    dkim_pass  = 0; dkim_fail  = 0; dkim_none  = 0
    dmarc_pass = 0; dmarc_fail = 0; dmarc_none = 0
    mismatch_examples = []

    for eml_path in eml_files:
        try:
            with open(eml_path, "r", errors="ignore") as f:
                msg = message_from_file(f)
        except Exception:
            continue

        from_addr    = msg.get("From", "")
        reply_to     = msg.get("Reply-To", "")
        auth_results = msg.get("Authentication-Results", "").lower()

        # ── From vs Reply-To mismatch ─────────
        if reply_to:
            from_domain    = re.search(r"@([\w\.\-]+)", from_addr)
            reply_domain   = re.search(r"@([\w\.\-]+)", reply_to)
            if from_domain and reply_domain:
                if from_domain.group(1).lower() != reply_domain.group(1).lower():
                    reply_to_mismatches += 1
                    if len(mismatch_examples) < 5:
                        mismatch_examples.append({
                            "file"    : os.path.basename(eml_path),
                            "from"    : from_addr.strip(),
                            "reply_to": reply_to.strip()
                        })

        # ── SPF ───────────────────────────────
        if   "spf=pass"    in auth_results: spf_pass  += 1
        elif "spf=fail"    in auth_results: spf_fail  += 1
        elif "spf=softfail"in auth_results: spf_fail  += 1
        elif "spf=none"    in auth_results: spf_none  += 1

        # ── DKIM ──────────────────────────────
        if   "dkim=pass"   in auth_results: dkim_pass += 1
        elif "dkim=fail"   in auth_results: dkim_fail += 1
        elif "dkim=none"   in auth_results: dkim_none += 1

        # ── DMARC ─────────────────────────────
        if   "dmarc=pass"  in auth_results: dmarc_pass += 1
        elif "dmarc=fail"  in auth_results: dmarc_fail += 1
        elif "dmarc=none"  in auth_results: dmarc_none += 1

    # ── Print Results ─────────────────────────
    print(f"\n  Total emails analysed : {total}")
    print(f"\n  From vs Reply-To Mismatches : {reply_to_mismatches}")
    pct = (reply_to_mismatches / total * 100) if total else 0
    print(f"  Mismatch Rate           : {pct:.1f}%")

    print(f"\n  SPF  Results  — Pass: {spf_pass}  Fail: {spf_fail}  None: {spf_none}")
    print(f"  DKIM Results  — Pass: {dkim_pass}  Fail: {dkim_fail}  None: {dkim_none}")
    print(f"  DMARC Results — Pass: {dmarc_pass}  Fail: {dmarc_fail}  None: {dmarc_none}")

    print(f"\n  Sample Mismatch Examples (up to 5):")
    print(f"  {'-'*55}")
    for ex in mismatch_examples:
        print(f"  File     : {ex['file']}")
        print(f"  From     : {ex['from']}")
        print(f"  Reply-To : {ex['reply_to']}")
        print()

    # ── Save output ───────────────────────────
    out_path = os.path.join(OUTPUT_DIR, "function2_header_analysis.txt")
    with open(out_path, "w") as out:
        out.write(f"Total emails analysed: {total}\n")
        out.write(f"From vs Reply-To Mismatches: {reply_to_mismatches} ({pct:.1f}%)\n\n")
        out.write(f"SPF  — Pass: {spf_pass}  Fail: {spf_fail}  None: {spf_none}\n")
        out.write(f"DKIM — Pass: {dkim_pass}  Fail: {dkim_fail}  None: {dkim_none}\n")
        out.write(f"DMARC— Pass: {dmarc_pass}  Fail: {dmarc_fail}  None: {dmarc_none}\n\n")
        out.write("Sample Mismatch Examples:\n")
        for ex in mismatch_examples:
            out.write(f"  File     : {ex['file']}\n")
            out.write(f"  From     : {ex['from']}\n")
            out.write(f"  Reply-To : {ex['reply_to']}\n\n")
    print(f"  Output saved to: {out_path}")

# ─────────────────────────────────────────────
# FUNCTION 3 — Phishing Keyword Counter
# ─────────────────────────────────────────────
def count_phishing_keywords():
    print("\n" + "="*60)
    print("FUNCTION 3 — PHISHING KEYWORD COUNTER")
    print("="*60)

    # Keywords grouped by category
    keywords = {
        "Urgency"     : ["urgent", "immediately", "account suspended",
                         "verify now", "act now", "limited time",
                         "expire", "warning", "alert"],
        "Financial"   : ["bank", "payment", "invoice", "refund",
                         "transfer", "credit card", "wire transfer",
                         "bitcoin", "wallet", "prize", "winner"],
        "Credentials" : ["password", "username", "login", "sign in",
                         "verify your account", "confirm your email",
                         "update your information", "credentials"],
        "Authority"   : ["microsoft", "paypal", "amazon", "apple",
                         "google", "dhl", "fedex", "irs", "government",
                         "security team", "support team"],
        "Action"      : ["click here", "click below", "follow the link",
                         "open attachment", "download", "unsubscribe"]
    }

    eml_files = sorted(glob.glob(os.path.join(EMAIL_DIR, "*.eml")))
    total = len(eml_files)

    # Count hits per category and per keyword
    category_counts = {cat: 0 for cat in keywords}
    keyword_counts  = Counter()
    emails_with_hits = 0

    for eml_path in eml_files:
        try:
            with open(eml_path, "r", errors="ignore") as f:
                msg = message_from_file(f)
        except Exception:
            continue

        # Extract body text
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype in ("text/plain", "text/html"):
                    try:
                        body += part.get_payload(decode=True).decode(
                            errors="ignore").lower()
                    except Exception:
                        pass
        else:
            try:
                body = msg.get_payload(decode=True).decode(
                    errors="ignore").lower()
            except Exception:
                body = str(msg.get_payload()).lower()

        # Also search subject
        subject = msg.get("Subject", "").lower()
        text = body + " " + subject

        email_hit = False
        for category, words in keywords.items():
            for word in words:
                count = text.count(word.lower())
                if count > 0:
                    category_counts[category] += count
                    keyword_counts[word.lower()] += count
                    email_hit = True

        if email_hit:
            emails_with_hits += 1

    # ── Print Results ─────────────────────────
    print(f"\n  Total emails scanned  : {total}")
    print(f"  Emails with keywords  : {emails_with_hits}")
    pct = (emails_with_hits / total * 100) if total else 0
    print(f"  Hit rate              : {pct:.1f}%")

    print(f"\n  Keyword Hits by Category:")
    print(f"  {'-'*40}")
    for cat, count in sorted(category_counts.items(),
                              key=lambda x: x[1], reverse=True):
        print(f"  {cat:<15} : {count}")

    print(f"\n  Top 15 Individual Keywords:")
    print(f"  {'-'*40}")
    for word, count in keyword_counts.most_common(15):
        print(f"  {word:<30} : {count}")

    # ── Save output ───────────────────────────
    out_path = os.path.join(OUTPUT_DIR, "function3_keywords.txt")
    with open(out_path, "w") as out:
        out.write(f"Total emails scanned : {total}\n")
        out.write(f"Emails with keywords : {emails_with_hits} ({pct:.1f}%)\n\n")
        out.write("Keyword Hits by Category:\n")
        for cat, count in sorted(category_counts.items(),
                                  key=lambda x: x[1], reverse=True):
            out.write(f"  {cat:<15} : {count}\n")
        out.write("\nTop 15 Individual Keywords:\n")
        for word, count in keyword_counts.most_common(15):
            out.write(f"  {word:<30} : {count}\n")
    print(f"\n  Output saved to: {out_path}")

# ─────────────────────────────────────────────
# FUNCTION 4 — Timeline Builder
# ─────────────────────────────────────────────
def build_timeline():
    print("\n" + "="*60)
    print("FUNCTION 4 — EMAIL TIMELINE")
    print("="*60)

    eml_files = sorted(glob.glob(os.path.join(EMAIL_DIR, "*.eml")))
    dates = []

    for eml_path in eml_files:
        try:
            with open(eml_path, "r", errors="ignore") as f:
                msg = message_from_file(f)
        except Exception:
            continue

        date_str = msg.get("Date", "")
        if not date_str:
            continue

        # Clean up date string
        date_str = re.sub(r"\s*\(.*?\)", "", date_str).strip()
        for fmt in [
            "%a, %d %b %Y %H:%M:%S %z",
            "%a, %d %b %Y %H:%M:%S %Z",
            "%d %b %Y %H:%M:%S %z",
            "%a, %d %b %Y %H:%M:%S",
        ]:
            try:
                dt = datetime.strptime(date_str, fmt)
               # Normalize all to timezone-naive
                if dt.tzinfo is not None:
                   dt = dt.replace(tzinfo=None)
                dates.append(dt)
                break
            except ValueError:
                continue

    if not dates:
        print("  No parseable dates found.")
        return

    dates.sort()

    # Group by month
    monthly = Counter()
    for dt in dates:
        key = dt.strftime("%Y-%m")
        monthly[key] += 1

    print(f"\n  Total emails with parseable dates : {len(dates)}")
    print(f"  Earliest email : {dates[0].strftime('%Y-%m-%d')}")
    print(f"  Latest email   : {dates[-1].strftime('%Y-%m-%d')}")
    print(f"  Date range     : {(dates[-1] - dates[0]).days} days")

    print(f"\n  Email Volume by Month:")
    print(f"  {'-'*35}")
    for month in sorted(monthly.keys()):
        bar = "█" * (monthly[month] // 20)
        print(f"  {month}  {monthly[month]:>5}  {bar}")

    # ── Save output ───────────────────────────
    out_path = os.path.join(OUTPUT_DIR, "function4_timeline.txt")
    with open(out_path, "w") as out:
        out.write(f"Total emails with dates : {len(dates)}\n")
        out.write(f"Earliest : {dates[0].strftime('%Y-%m-%d')}\n")
        out.write(f"Latest   : {dates[-1].strftime('%Y-%m-%d')}\n")
        out.write(f"Range    : {(dates[-1] - dates[0]).days} days\n\n")
        out.write("Email Volume by Month:\n")
        for month in sorted(monthly.keys()):
            out.write(f"  {month}  {monthly[month]}\n")
    print(f"\n  Output saved to: {out_path}")

# ─────────────────────────────────────────────
# FUNCTION 5 — Sender Campaign Clustering
# ─────────────────────────────────────────────
def cluster_sender_campaigns(top_n=15):
    print("\n" + "="*60)
    print("FUNCTION 5 — SENDER CAMPAIGN CLUSTERING")
    print("="*60)

    hist_file = os.path.join(BULK_DIR, "email_histogram.txt")
    domain_counts = Counter()

    with open(hist_file, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                count  = int(parts[0].replace("n=", ""))
                email  = parts[1].strip()
                match  = re.search(r"@([\w\.\-]+)", email)
                if match:
                    domain = match.group(1).lower()
                    domain_counts[domain] += count

    print(f"\n  Top {top_n} Sender Domains (Campaign Clusters):")
    print(f"  {'Count':<10} {'Sender Domain'}")
    print(f"  {'-'*45}")
    for domain, count in domain_counts.most_common(top_n):
        print(f"  {count:<10} {domain}")

    # Flag known suspicious domains
    suspicious = ["gmail.com", "hotmail.com", "yahoo.com", "protonmail"]
    print(f"\n  Free email providers used as sender infrastructure:")
    print(f"  {'-'*45}")
    for domain, count in domain_counts.most_common(50):
        for sus in suspicious:
            if sus in domain:
                print(f"  {count:<10} {domain}  ← free provider")
                break

    # ── Save output ───────────────────────────
    out_path = os.path.join(OUTPUT_DIR, "function5_campaigns.txt")
    with open(out_path, "w") as out:
        out.write(f"Top {top_n} Sender Campaign Domains:\n")
        out.write(f"{'Count':<10} {'Domain'}\n")
        out.write("-"*45 + "\n")
        for domain, count in domain_counts.most_common(top_n):
            out.write(f"{count:<10} {domain}\n")
    print(f"\n  Output saved to: {out_path}")

# ─────────────────────────────────────────────
# FUNCTION 6 — URL Shortener and Suspicious TLD
# ─────────────────────────────────────────────
def detect_suspicious_urls():
    print("\n" + "="*60)
    print("FUNCTION 6 — SUSPICIOUS URL DETECTOR")
    print("="*60)

    shorteners = [
        "t.co", "bit.ly", "is.gd", "tinyurl.com", "goo.gl",
        "ow.ly", "buff.ly", "short.io", "rebrand.ly", "cutt.ly"
    ]
    suspicious_tlds = [
        ".icu", ".xyz", ".top", ".club", ".online",
        ".site", ".live", ".buzz", ".work", ".gq"
    ]
    cloud_abuse = [
        "storage.googleapis.com", "cloudfront.net",
        "amazonaws.com", "blob.core.windows.net"
    ]

    url_file = os.path.join(BULK_DIR, "url.txt")

    shortener_hits = Counter()
    tld_hits       = Counter()
    cloud_hits     = Counter()
    total_urls     = 0

    with open(url_file, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            total_urls += 1
            parts = line.split("\t")
            url = parts[1].strip() if len(parts) >= 2 else parts[0]
            url_lower = url.lower()

            for s in shorteners:
                if s in url_lower:
                    shortener_hits[s] += 1

            for tld in suspicious_tlds:
                if tld in url_lower:
                    tld_hits[tld] += 1

            for cloud in cloud_abuse:
                if cloud in url_lower:
                    cloud_hits[cloud] += 1

    print(f"\n  Total URLs analysed : {total_urls}")

    print(f"\n  URL Shorteners Detected:")
    print(f"  {'-'*40}")
    if shortener_hits:
        for s, c in shortener_hits.most_common():
            print(f"  {s:<30} : {c}")
    else:
        print("  None found.")

    print(f"\n  Suspicious TLDs Detected:")
    print(f"  {'-'*40}")
    if tld_hits:
        for tld, c in tld_hits.most_common():
            print(f"  {tld:<30} : {c}")
    else:
        print("  None found.")

    print(f"\n  Cloud Infrastructure Abuse Detected:")
    print(f"  {'-'*40}")
    if cloud_hits:
        for cloud, c in cloud_hits.most_common():
            print(f"  {cloud:<40} : {c}")
    else:
        print("  None found.")

    # ── Save output ───────────────────────────
    out_path = os.path.join(OUTPUT_DIR, "function6_suspicious_urls.txt")
    with open(out_path, "w") as out:
        out.write(f"Total URLs analysed: {total_urls}\n\n")
        out.write("URL Shorteners:\n")
        for s, c in shortener_hits.most_common():
            out.write(f"  {s:<30} : {c}\n")
        out.write("\nSuspicious TLDs:\n")
        for tld, c in tld_hits.most_common():
            out.write(f"  {tld:<30} : {c}\n")
        out.write("\nCloud Abuse:\n")
        for cloud, c in cloud_hits.most_common():
            out.write(f"  {cloud:<40} : {c}\n")
    print(f"\n  Output saved to: {out_path}")

# ─────────────────────────────────────────────
# FUNCTION 7 — Attachment Detector
# ─────────────────────────────────────────────
def detect_attachments():
    print("\n" + "="*60)
    print("FUNCTION 7 — ATTACHMENT DETECTOR")
    print("="*60)

    eml_files = sorted(glob.glob(os.path.join(EMAIL_DIR, "*.eml")))

    suspicious_exts = [
        ".exe", ".js", ".vbs", ".bat", ".ps1",
        ".zip", ".rar", ".7z", ".iso",
        ".doc", ".docx", ".xls", ".xlsx",
        ".pdf", ".html", ".htm"
    ]

    total_with_attachments = 0
    ext_counts   = Counter()
    random_names = []
    total        = len(eml_files)

    for eml_path in eml_files:
        try:
            with open(eml_path, "r", errors="ignore") as f:
                msg = message_from_file(f)
        except Exception:
            continue

        has_attachment = False
        for part in msg.walk():
            filename = part.get_filename()
            if not filename:
                continue

            has_attachment = True
            _, ext = os.path.splitext(filename.lower())
            if ext in suspicious_exts:
                ext_counts[ext] += 1

            # Flag random-looking filenames
            # (long strings of random chars before extension)
            base = os.path.splitext(filename)[0]
            if len(base) >= 10 and re.match(r'^[A-Za-z0-9]+$', base):
                if len(random_names) < 5:
                    random_names.append({
                        "file"    : os.path.basename(eml_path),
                        "filename": filename
                    })

        if has_attachment:
            total_with_attachments += 1

    pct = (total_with_attachments / total * 100) if total else 0
    print(f"\n  Total emails analysed     : {total}")
    print(f"  Emails with attachments   : {total_with_attachments} ({pct:.1f}%)")

    print(f"\n  Attachment Types Found:")
    print(f"  {'-'*35}")
    if ext_counts:
        for ext, count in ext_counts.most_common():
            print(f"  {ext:<15} : {count}")
    else:
        print("  None found.")

    print(f"\n  Sample Random-Named Attachments (up to 5):")
    print(f"  {'-'*50}")
    if random_names:
        for item in random_names:
            print(f"  Email    : {item['file']}")
            print(f"  Filename : {item['filename']}")
            print()
    else:
        print("  None found.")

    # ── Save output ───────────────────────────
    out_path = os.path.join(OUTPUT_DIR, "function7_attachments.txt")
    with open(out_path, "w") as out:
        out.write(f"Total emails         : {total}\n")
        out.write(f"With attachments     : {total_with_attachments} ({pct:.1f}%)\n\n")
        out.write("Attachment Types:\n")
        for ext, count in ext_counts.most_common():
            out.write(f"  {ext:<15} : {count}\n")
        out.write("\nRandom-Named Attachments:\n")
        for item in random_names:
            out.write(f"  {item['file']} — {item['filename']}\n")
    print(f"\n  Output saved to: {out_path}")

# ─────────────────────────────────────────────
# FUNCTION 8 — Phone Number Analyzer
# ─────────────────────────────────────────────
def analyze_phone_numbers():
    print("\n" + "="*60)
    print("FUNCTION 8 — PHONE NUMBER ANALYZER")
    print("="*60)

    tel_file = os.path.join(BULK_DIR, "telephone_histogram.txt")
    numbers  = []

    with open(tel_file, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                count  = int(parts[0].replace("n=", ""))
                number = parts[1].strip()
                numbers.append((count, number))

    numbers.sort(reverse=True)
    total_numbers = len(numbers)

    # Detect cycling pattern — same suffix across multiple numbers
    suffix_counts = Counter()
    for _, number in numbers:
        if len(number) >= 6:
            suffix = number[-6:]
            suffix_counts[suffix] += 1

    cycling_suffixes = {s: c for s, c in suffix_counts.items() if c >= 3}

    print(f"\n  Total unique phone numbers found : {total_numbers}")

    print(f"\n  Top 15 Most Frequent Numbers:")
    print(f"  {'Count':<10} {'Number'}")
    print(f"  {'-'*35}")
    for count, number in numbers[:15]:
        print(f"  {count:<10} {number}")

    print(f"\n  Number Cycling Patterns Detected:")
    print(f"  {'-'*40}")
    if cycling_suffixes:
        for suffix, count in sorted(cycling_suffixes.items(),
                                     key=lambda x: x[1], reverse=True):
            print(f"  Suffix ...{suffix}  appears in {count} different numbers")
    else:
        print("  No cycling patterns detected.")

    # Classify by likely country code
    us_numbers = [(c, n) for c, n in numbers if n.startswith("1")]
    de_numbers = [(c, n) for c, n in numbers if n.startswith("49")]
    in_numbers = [(c, n) for c, n in numbers if n.startswith("91")]

    print(f"\n  Numbers by Likely Country Code:")
    print(f"  {'-'*35}")
    print(f"  US  (+1)  : {len(us_numbers)} unique numbers")
    print(f"  DE  (+49) : {len(de_numbers)} unique numbers")
    print(f"  IN  (+91) : {len(in_numbers)} unique numbers")

    # ── Save output ───────────────────────────
    out_path = os.path.join(OUTPUT_DIR, "function8_phone_numbers.txt")
    with open(out_path, "w") as out:
        out.write(f"Total unique numbers: {total_numbers}\n\n")
        out.write("Top 15 Numbers:\n")
        for count, number in numbers[:15]:
            out.write(f"  {count:<10} {number}\n")
        out.write("\nCycling Patterns:\n")
        for suffix, count in sorted(cycling_suffixes.items(),
                                     key=lambda x: x[1], reverse=True):
            out.write(f"  ...{suffix} in {count} numbers\n")
        out.write("\nBy Country Code:\n")
        out.write(f"  US (+1)  : {len(us_numbers)}\n")
        out.write(f"  DE (+49) : {len(de_numbers)}\n")
        out.write(f"  IN (+91) : {len(in_numbers)}\n")
    print(f"\n  Output saved to: {out_path}")

# ─────────────────────────────────────────────
# MAIN — Run All Functions
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "="*60)
    print("  INFO 4120 - Phishing Email Analysis Script")
    print("  Authors: Navraj Singh (ngh-15) | Amandeep Sura (asu-05)")
    print("="*60)

    extract_top_domains_urls()
    analyze_headers()
    count_phishing_keywords()
    build_timeline()
    cluster_sender_campaigns()
    detect_suspicious_urls()
    detect_attachments()
    analyze_phone_numbers()

    print("\n" + "="*60)
    print("  Analysis Complete")
    print("="*60)
