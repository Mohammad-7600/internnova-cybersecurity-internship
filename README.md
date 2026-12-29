# Meridian Desk — Detection Engineering SOC Platform & Purple-Team Lab

**Student:** Mohammad Balva (`INST26CS089523`)  
**Programme:** InternNova Cyber Security Internship — Batch 9 (Week 6 of 6)  
**Track:** Defensive Security — Advanced (Projects #11 & #12)  
**Safety:** 100% synthetic lab telemetry (RFC 5737 TEST-NET). No live scanning, no real malware, no production systems.

## What's Inside
- `src/components/desk/` — React UI views (Floor, Lab, Ingest, Rules, Queue, Cases, Hunt, Report)
- `src/lib/soc/` — Detection engine (5 log parsers, 14 MITRE ATT&CK rules, 6h case correlation, enrichment, 15 atomic lab techniques, automated tests)
- `screenshots/` — Live UI screenshots (Detection desk, Attack lab 15/15 caught, Case investigation, Report view)
- `docs/` — Final 10-page Technical Report PDF + exact One-Page Project Report (PDF & DOCX)

## Verified Results
- **Bastion night (`CASE-15F3D8`):** 36 events → 8 alerts → 1 correlated Critical case
- **Attack Lab:** 15 / 15 synthetic techniques caught (`assert.deepEqual` verified)
- **Quiet Monday (True Negative):** 0 alerts, 0 cases

## Screenshots
![Detection Desk](screenshots/app-builder-built.png)
![Attack Lab](screenshots/lab-desktop.png)
![Case Investigation](screenshots/case-desktop.png)
![Report View](screenshots/report-desktop.png)

## Links
- **Project Repo:** https://github.com/Mohammad-7600/Week6_Meridian_Desk
- **Internship Portfolio:** https://github.com/Mohammad-7600/internnova-cybersecurity-internship
