# Incident Report — JetBrains TeamCity Network Forensics

**Investigation Type:** Network Forensics  
**Platform:** CyberDefenders — SOC Analyst Tier 1  
**Primary Tool:** Wireshark  
**Evidence Source:** Provided PCAP  
**Investigation Status:** Completed

---

## 1. Executive Summary

A network forensic investigation was conducted to analyze suspicious activity targeting a JetBrains TeamCity server.

The packet capture revealed HTTP activity originating from the suspected attacker IP address `23.158.56.196`. Analysis of HTTP requests and responses identified the affected TeamCity version as `2023.11.3 (Build 147512)`, which is associated with CVE-2024-27198.

The investigation identified the upload of a ZIP archive named `NSt8bHTg.zip` and subsequent interaction with a JSP webshell named `NSt8bHTg.jsp`.

Further analysis revealed commands sent through the webshell, including the creation and subsequent reading of a file containing credentials. The investigation also identified a Docker command that mounts the host root filesystem and executes `chroot`.

These findings indicate exploitation activity and attempted post-exploitation actions. However, the presence of a command in network traffic does not independently prove that the command executed successfully or that host-level access was achieved.

## 2. Lab Environment

| Attribute | Description |
|---|---|
| Training Platform | CyberDefenders |
| Challenge | JetBrains |
| Investigation Category | Network Forensics |
| Difficulty | Easy |
| Main Analysis Tool | Wireshark |
| Evidence | Provided PCAP |
| Protocols Examined | HTTP, TCP |

The investigation was performed using the packet capture supplied by the training platform.

## 3. Investigation Methodology

The investigation followed a network forensic workflow:

1. Identify suspicious network endpoints.
2. Examine HTTP traffic associated with the suspected attacker.
3. Inspect server responses for software version information.
4. Correlate the identified version with known vulnerabilities.
5. Analyze authentication-related HTTP headers.
6. Inspect file upload requests.
7. Reconstruct webshell communication.
8. Identify commands and relevant timestamps.
9. Map observed activity to MITRE ATT&CK.

Wireshark display filters, packet details, and TCP stream reconstruction were used to examine the available evidence.

## 4. Attack Timeline

| Date and Time (UTC) | Observed Activity |
|---|---|
| 2024-06-30 08:03 | First observed command sent through the webshell |
| 2024-06-30 08:13:56 | Server response associated with credential-file creation |
| 2024-06-30 08:14:04 | Server response associated with reading `/tmp/Creds.txt` |

**Timeline limitation:** The first webshell command timestamp is not necessarily the initial compromise timestamp. The available timeline reflects activity observed in the analyzed PCAP.

## 5. Indicators of Compromise

| Indicator | Value | Context |
|---|---|---|
| Suspected attacker IP | `23.158.56.196` | Source of suspicious HTTP activity |
| Target server | `3.71.79.4:8111` | Host observed in the webshell HTTP request |
| TeamCity version | `2023.11.3 (Build 147512)` | Version identified in HTTP response |
| Associated CVE | `CVE-2024-27198` | TeamCity authentication bypass vulnerability |
| Uploaded archive | `NSt8bHTg.zip` | File identified in HTTP upload traffic |
| Webshell | `NSt8bHTg.jsp` | Endpoint receiving subsequent commands |
| Credential file | `/tmp/Creds.txt` | File written and subsequently read |

Authentication credentials and Bearer tokens were recovered during the lab but are intentionally redacted from this report.

## 6. Technical Findings

### 6.1 Attacker Identification

**Objective:** Identify the source of suspicious HTTP activity.

HTTP traffic was examined using Wireshark. HTTP POST requests and endpoint statistics were used to identify the IP address responsible for the suspicious requests.

**Finding:** `23.158.56.196`

**Interpretation:** This address was identified as the suspected attacker source based on the traffic patterns observed in the PCAP.

**Evidence:** `evidence/01-attacker-identification.png`

### 6.2 TeamCity Version Identification

**Objective:** Determine the version of the targeted TeamCity server.

HTTP traffic associated with the suspected attacker was examined. A request to the following endpoint was identified:

`/hax?jsp=/app/rest/server;.jsp`

The corresponding HTTP response contained the server version information.

**Finding:** `2023.11.3 (Build 147512)`

**Evidence:** `evidence/02-teamcity-version.png`

### 6.3 Vulnerability Identification

**Objective:** Identify the vulnerability associated with the affected TeamCity version.

The identified version was correlated with the relevant JetBrains security advisory.

**Finding:** `CVE-2024-27198`

CVE-2024-27198 is an authentication bypass vulnerability affecting TeamCity versions up to and including 2023.11.3. The vulnerability was addressed in TeamCity 2023.11.4.

**Important distinction:** The version identification establishes that the server was running an affected version. The vulnerability identification and the observed activity provide context, but the version alone does not prove that a particular vulnerability was successfully exploited.

**Evidence:** `evidence/03-cve-identification.png`

### 6.4 HTTP Authentication Analysis

**Objective:** Examine authentication information transmitted in HTTP requests.

HTTP authentication headers were inspected, including the `Authorization` header.

The investigation identified authentication-related information associated with the attacker activity.

**Finding:** HTTP authentication credentials were present in the analyzed traffic.

**Security note:** Recovered credentials are intentionally excluded from this public report.

**Evidence:** `evidence/04-http-basic-auth.png`

### 6.5 Webshell Archive Upload

**Objective:** Identify the archive uploaded by the attacker.

HTTP POST requests containing multipart/form-data were examined. The `Content-Disposition` header was inspected to identify the filename associated with the uploaded file.

**Finding:** `NSt8bHTg.zip`

Subsequent requests to `NSt8bHTg.jsp` showed interaction with the webshell.

The archive name and the webshell endpoint are distinct indicators:

- Uploaded archive: `NSt8bHTg.zip`
- Webshell endpoint: `NSt8bHTg.jsp`

**Evidence:** `evidence/05-webshell-upload.png`

### 6.6 First Observed Webshell Command

**Objective:** Establish when the first command was sent through the webshell.

Requests directed to `NSt8bHTg.jsp` were examined and ordered chronologically.

Wireshark's time display was configured to show date and time of day in UTC.

**Finding:** `2024-06-30 08:03 UTC`

This timestamp represents the first observed webshell command in the analyzed traffic. It does not necessarily represent the initial compromise time.

**Evidence:** `evidence/06-first-command.png`

### 6.7 Credential File Manipulation

**Objective:** Identify commands that created and read the file `Creds.txt`.

The webshell request body contained the following command:

```bash
echo "username:[REDACTED],password:[REDACTED]" > /tmp/Creds.txt
```

A subsequent request contained:

```bash
cat /tmp/Creds.txt
```

The first command writes data to the file, while the second reads its contents.

**Finding:** The attacker used the webshell to write credential information to `/tmp/Creds.txt` and subsequently read the file.

Sensitive values have been redacted.

**Evidence:** `evidence/07-credential-manipulation.png`

### 6.8 MITRE ATT&CK Mapping

**Objective:** Classify the observed credential-file manipulation behavior.

The activity was mapped to:

**T1565.001 — Stored Data Manipulation**

The mapping follows the CyberDefenders walkthrough, which associates the modification of stored data in `/tmp/Creds.txt` with this sub-technique.

**Evidence:** `evidence/08-mitre-mapping.png`

### 6.9 Docker Host Filesystem Access Attempt

**Objective:** Identify the Docker command involving a host filesystem mount and `chroot`.

The webshell traffic contained the following command:

```bash
docker run --rm -it -v /:/host ubuntu chroot /host
```

Command interpretation:

- `docker run`: starts a container.
- `--rm`: removes the container when it exits.
- `-it`: enables interactive terminal behavior.
- `-v /:/host`: mounts the host root filesystem at `/host` inside the container.
- `ubuntu`: specifies the container image.
- `chroot /host`: changes the root directory of the process to the mounted filesystem.

**Finding:** The attacker submitted a command attempting to access the host filesystem through a Docker container.

**Limitation:** The PCAP establishes that the command was transmitted to the webshell. It does not independently establish that Docker executed it successfully or that the attacker obtained host-level access.

A separate Docker command using `--privileged` was also observed. It should not be confused with the specific host-mount and `chroot` command documented here.

**Evidence:** `evidence/09-container-access-attempt.png`

## 7. MITRE ATT&CK Summary

| Observed Behavior | Technique / Sub-technique |
|---|---|
| Authentication bypass vulnerability context | T1190 — Exploit Public-Facing Application |
| Webshell deployment and use | T1505.003 — Server Software Component: Web Shell |
| Command execution through webshell | T1059 — Command and Scripting Interpreter |
| Stored credential-file manipulation | T1565.001 — Stored Data Manipulation |
| Docker-based host filesystem access attempt | T1611 — Escape to Host |

**Mapping note:** These classifications describe the observed behavior and investigation context. They do not independently prove that every attempted action succeeded.

## 8. Impact Assessment

The observed activity indicates a potentially serious compromise involving:

- Suspicious access to a vulnerable TeamCity server.
- Upload and subsequent use of a webshell.
- Remote command submission through HTTP requests.
- Creation and retrieval of a file containing credentials.
- An attempt to interact with the host filesystem through Docker.

The PCAP provides evidence of these activities being transmitted over the network. It does not establish the full extent of system compromise, whether the credentials were reused, or whether the Docker command achieved host-level access.

## 9. Recommendations

Based on the observed activity, the following defensive actions are recommended:

1. Upgrade TeamCity to a patched version and verify that the relevant security fixes are applied.
2. Review authentication logs and investigate unauthorized administrative account creation.
3. Inspect the TeamCity installation for unauthorized plugins, JSP files, and other webshell artifacts.
4. Review server processes and command execution logs for suspicious activity.
5. Rotate credentials that may have been exposed.
6. Review Docker configuration and permissions, especially access to the host filesystem and Docker daemon.
7. Preserve relevant logs and forensic evidence for further investigation.
8. Review network traffic for additional suspicious connections and possible data exfiltration.

## 10. Conclusion

The JetBrains investigation demonstrated how network traffic analysis can reveal exploitation activity and subsequent attacker behavior.

By examining HTTP requests, server responses, multipart file uploads, and reconstructed TCP streams, it was possible to identify the suspected attacker, determine the affected TeamCity version, identify an uploaded webshell, reconstruct command activity, and document an attempted Docker-based host filesystem access operation.

This lab provided practical experience in network forensics, HTTP analysis, IOC identification, attack timeline reconstruction, and MITRE ATT&CK mapping.

**Investigation completed as an independent educational exercise using the CyberDefenders JetBrains PCAP.**
