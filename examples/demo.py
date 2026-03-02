"""
OmniSec Full Demo
=================
Demonstrates all five modules: AI, MFT, GCS, Security, Internet.
Run: python examples/demo.py
"""

import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

BANNER = """
╔══════════════════════════════════════════════════════╗
║              OmniSec — Full Demo                     ║
║   AI · MFT · GCS · CyberSecurity · Internet          ║
╚══════════════════════════════════════════════════════╝
"""

def section(title):
    print(f"\n{'='*55}")
    print(f"  {title}")
    print('='*55)

def pr(label, value):
    print(f"  {label:<30} {value}")


def demo_security():
    section("🔒 SECURITY TOOLKIT")
    from omnisec.security import SecurityToolkit
    sec = SecurityToolkit()

    h = sec.hash("hello world", "sha256")
    pr("SHA-256('hello world'):", h[:32] + "...")

    hmac_sig = sec.hmac_sign("important-data", "secret-key")
    valid = sec.hmac_verify("important-data", "secret-key", hmac_sig)
    pr("HMAC-SHA256 valid:", str(valid))

    ph, salt = sec.pbkdf2_hash("mypassword")
    verified = sec.pbkdf2_verify("mypassword", ph, salt)
    pr("PBKDF2 hash+verify:", str(verified))

    pwd = sec.generate_password(20, use_symbols=True)
    pr("Generated password:", pwd)

    strength = sec.check_password_strength(pwd)
    pr("Password strength:", f"{strength['strength']} ({strength['score']}/100)")

    otp = sec.generate_otp(6)
    pr("OTP (6 digits):", otp)

    try:
        enc = sec.aes_encrypt_string("Top Secret Message")
        plain = sec.aes_decrypt_string(enc)
        pr("AES-256-GCM roundtrip:", plain)
    except RuntimeError:
        pr("AES-256-GCM:", "(install: pip install cryptography)")

    log_text = "Failed password for root from 203.0.113.42 port 41524 ssh2 - 47 attempts"
    iocs = sec.extract_iocs(log_text)
    pr("IoC IPv4:", ", ".join(iocs["ipv4"]))

    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }
    analysis = sec.analyze_headers(headers)
    pr("Header score:", f"{analysis['score']}/100  Grade: {analysis['grade']}")
    pr("Missing headers:", ", ".join(analysis["missing"][:2]) + "...")

    pr("is_private(10.0.0.1):", str(sec.is_private_ip("10.0.0.1")))
    pr("is_valid(8.8.8.8):", str(sec.is_valid_ip("8.8.8.8")))

    b64 = sec.b64_encode("omnisec is great")
    pr("Base64 encode:", b64)


def demo_mft():
    section("📦 MANAGED FILE TRANSFER")
    import tempfile
    import os
    from omnisec.mft import MFTClient

    with tempfile.TemporaryDirectory() as tmpdir:
        src = os.path.join(tmpdir, "demo.txt")
        with open(src, "w") as f:
            f.write("OmniSec MFT Demo — secure file transfer with AES-256-GCM and SHA-256 audit trail.")

        dst = os.path.join(tmpdir, "backup", "demo_copy.txt")
        client = MFTClient(encrypt_transfers=False)
        record = client.local_copy(src, dst)

        pr("File:", record.filename)
        pr("SHA-256:", record.sha256[:32] + "...")
        pr("Size:", f"{record.size_bytes} bytes")
        pr("Duration:", f"{record.duration_sec}s")
        pr("Status:", record.status)

        try:
            import os as _os
            key = _os.urandom(32)
            enc_client = MFTClient(encrypt_transfers=True, encryption_key=key)
            enc_path = enc_client.encrypt_file(src)
            dec_path = os.path.join(tmpdir, "decrypted.txt")
            enc_client.decrypt_file(enc_path, dec_path)
            with open(src) as f1, open(dec_path) as f2:
                match = f1.read() == f2.read()
            pr("AES encrypt+decrypt match:", str(match))
            _os.unlink(enc_path)
        except RuntimeError:
            pr("AES file encryption:", "(install: pip install cryptography)")

        csv_path = os.path.join(tmpdir, "audit.csv")
        client.export_audit_csv(csv_path)
        pr("Audit CSV exported:", os.path.exists(csv_path))


def demo_internet():
    section("🌐 INTERNET TOOLKIT")
    from omnisec.internet import InternetToolkit

    try:
        net = InternetToolkit(timeout=8)

        result = net.port_scan("127.0.0.1", ports=[22, 80, 443, 8080, 9999], timeout=0.3)
        pr("Ports scanned:", str(result["total_scanned"]))
        pr("Open ports:", str(len(result["open_ports"])))

        records = net.dns_resolve("localhost", "A")
        pr("DNS localhost:", ", ".join(records[:2]))

        hostname = net.reverse_dns("127.0.0.1")
        pr("Reverse DNS 127.0.0.1:", str(hostname))

        html = '<a href="https://google.com">G</a> <a href="/path">P</a>'
        links = net.extract_links(html, "https://example.com")
        pr("Extracted links:", str(len(links)))

        service = net._get_service_name(443)
        pr("Port 443 service:", service)

        try:
            cert = net.ssl_info("google.com")
            pr("google.com cert days left:", str(cert.get("days_remaining", "N/A")))
            pr("SSL issuer:", cert.get("issuer", {}).get("organizationName", "N/A"))
        except Exception:
            pr("SSL info:", "(network not available)")

    except Exception as e:
        pr("Internet demo:", f"Skipped ({e})")


def demo_config():
    section("⚙️ OMNISEC CONFIG")
    import tempfile, os
    from omnisec.core.config import OmniConfig

    cfg = OmniConfig(
        ai_model="claude-sonnet-4-6",
        gcs_bucket="demo-bucket",
        mft_host="sftp.example.com",
        net_timeout=15,
    )
    pr("AI model:", cfg.ai_model)
    pr("GCS bucket:", cfg.gcs_bucket)
    pr("MFT host:", cfg.mft_host)
    pr("Net timeout:", str(cfg.net_timeout))

    with tempfile.TemporaryDirectory() as d:
        cfg_file = os.path.join(d, "omnisec.json")
        cfg.save(cfg_file)
        loaded = OmniConfig.load(cfg_file)
        pr("Config save/load match:", str(loaded.ai_model == cfg.ai_model))


def main():
    print(BANNER)
    demo_security()
    demo_mft()
    demo_internet()
    demo_config()
    print(f"\n{'='*55}")
    print("  ✅ OmniSec Demo Complete")
    print('='*55)


if __name__ == "__main__":
    main()
