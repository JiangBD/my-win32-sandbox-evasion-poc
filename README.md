# my-win32-sandbox-evasion-poc
Academic (NT2oS lab) Win32 C++ PoC for behavioral anti-analysis and sandbox evasion
# Win32 Behavioral Anti-Analysis & Sandbox Evasion PoC

> **Ethical Disclaimer:** Developed strictly for academic research and defensive education under the **NT2oS – Introduction to Red Team** course. This repository contains **source code only** and reconstructs a benign proof-of-execution artifact (`recod.png`) rather than malicious shellcode or destructive payloads.

## Overview

Modern automated malware sandboxes rely on synthetic UI interaction (automated clicking, random text input, and accelerated execution) to detonate samples. This project is a native **C++ / Win32** proof-of-concept simulating the **Delivery & Exploitation** stage of the Cyber Kill Chain.

Rather than relying on fragile VM-artifact checks (e.g., registry keys or MAC addresses), the binary acts as a benign Vietnamese personal-information form (`Thông tin cá nhân`) and gates payload reconstruction behind **human-interaction timing** and **locale-aware cryptographic input verification**.

* **Course Context:** NT205 – Introduction to Red Team
* **Platform & Stack:** Windows 10/11 (Win32 API, Common Controls v6, Windows CNG `bcrypt.lib`, `normaliz.lib`)
* **VirusTotal Benchmark (Academic Lab Build):** Evaded **60 / 62** engines (**2 / 62** detection rate)

---

## Evasion Architecture

The binary avoids high-risk offensive Win32 APIs (no networking, process injection, or dynamic API hashing) and triggers its gate strictly when the user finishes their **first focus visit** (`EN_SETFOCUS` → `EN_KILLFOCUS`) to the full-name `EDIT` control:

```text
[User Focuses Name Box] ──► Start steady_clock Timer
         │
[User Leaves Name Box]  ──► Gate 1: Dwell Time Check (2.8s ≤ Δt ≤ 8.0s)
         │                      └─ Filters instant sandbox text-fillers & idle runs
         ▼
                            Gate 2: Locale-Aware SHA-256 Verification
                                └─ Normalize (NFC) → Lowercase → UTF-8 → CNG SHA-256
                                └─ Matches first token against hashed Vietnamese surnames
         │
   [Both Gates Pass]    ──► Staged Resource Reconstruction (RT_RCDATA → recod.png)
