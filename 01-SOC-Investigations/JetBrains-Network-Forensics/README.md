# JetBrains — Network Forensics Investigation

## Project Overview

This project documents a network forensic investigation conducted as part of the CyberDefenders SOC Analyst Tier 1 training path.

The objective was to analyze a packet capture (PCAP) using Wireshark, identify suspicious activity against a JetBrains TeamCity server, extract relevant indicators of compromise (IOCs), reconstruct attacker actions, and map observed behavior to the MITRE ATT&CK framework.

The investigation focuses on identifying the attacker's network activity, exploitation of a vulnerable TeamCity instance, webshell deployment, command execution, credential manipulation, and an attempted interaction with the host filesystem through Docker.

## Lab Environment

- **Platform:** CyberDefenders
- **Challenge:** JetBrains
- **Category:** Network Forensics
- **Difficulty:** Easy
- **Primary Tool:** Wireshark
- **Evidence Source:** Provided PCAP file
- **Analysis Type:** Network traffic analysis

## Investigation Objectives

- Identify the suspected attacker IP address.
- Determine the TeamCity server version.
- Identify the associated vulnerability.
- Examine HTTP authentication activity.
- Identify the uploaded webshell archive.
- Establish the first observed webshell command timestamp.
- Investigate credential manipulation activity.
- Map relevant behavior to MITRE ATT&CK.
- Identify a Docker command attempting to access the host filesystem.

## Key Findings

| Finding | Result |
|---|---|
| Attacker IP | `23.158.56.196` |
| TeamCity Version | `2023.11.3 (Build 147512)` |
| Associated Vulnerability | `CVE-2024-27198` |
| Uploaded Archive | `NSt8bHTg.zip` |
| Webshell | `NSt8bHTg.jsp` |
| First Observed Webshell Command | `2024-06-30 08:03 UTC` |
| Credential File | `/tmp/Creds.txt` |
| MITRE ATT&CK | `T1565.001 – Stored Data Manipulation` |

Sensitive credentials and authentication tokens have intentionally been excluded from this public report.

## Investigation Workflow

1. Identify suspicious HTTP activity and the source IP.
2. Analyze HTTP requests and server responses to identify the TeamCity version.
3. Correlate the identified version with the associated vulnerability.
4. Inspect HTTP authentication headers.
5. Examine multipart/form-data POST requests to identify the uploaded archive.
6. Reconstruct the first observed webshell command timestamp.
7. Inspect webshell requests to identify credential manipulation.
8. Map the relevant behavior to MITRE ATT&CK.
9. Identify the Docker command involving a host filesystem mount and `chroot`.

## Evidence

Screenshots from the investigation will be added to the `evidence/` directory.

| Evidence | Description |
|---|---|
| 01 | Attacker IP identification |
| 02 | TeamCity version identification |
| 03 | CVE identification |
| 04 | HTTP Basic authentication |
| 05 | Webshell archive upload |
| 06 | First observed webshell command |
| 07 | Credential manipulation |
| 08 | MITRE ATT&CK mapping |
| 09 | Docker host filesystem access attempt |

## Skills Demonstrated

- Network traffic analysis
- Wireshark packet inspection
- HTTP request and response analysis
- TCP stream reconstruction
- HTTP authentication analysis
- File upload investigation
- Webshell activity identification
- IOC extraction
- Attack timeline reconstruction
- MITRE ATT&CK mapping
- Incident documentation

## Disclaimer

This is an independent educational lab investigation performed using a controlled training environment and a provided packet capture.

It does not represent professional employment experience or an investigation conducted for a real organization.

The findings and conclusions are limited to the evidence available in the provided PCAP.

See [incident-report.md](incident-report.md) for the detailed technical investigation.
