# Nexora Scan privacy policy

Last updated: December 2026

## Summary

Nexora Scan runs locally on your computer. It has no telemetry, does not send data to the publisher and does not connect to any publisher server.

## Data the program handles

- Network data from the networks you scan: IP and MAC addresses, host names, open ports, service banners, SNMP replies and certificates. It is created on your computer and stays in the `.nexora` project file you save in a folder of your choice.
- Operator data you type: contractor name, client name, order number, notes and the confirmation of the network owner's consent.
- Program settings in `%APPDATA%\nexora-scan`: theme, recent projects, user profiles and templates, and window settings. Profiles and templates never contain SNMP communities or passwords.

## What is never stored

SNMP communities and SNMPv3 credentials exist only in memory while the program runs. They are not written to projects, settings, profiles, templates, reports or logs.

## Network connections

The program connects only to the addresses you choose to scan. The Internet egress test (queries to public DNS and TCP addresses) runs only when you switch it on. The vulnerability and vendor databases are built into the program and are not downloaded.

## Encryption

You can protect a project with a password. The file is then encrypted and the password is not stored anywhere. If you lose the password you lose access to the project.

## Reports

Reports (PDF, CSV, JSON, ZIP) contain data from your scan: hosts, services, findings, the action plan and the asset register. You save them yourself and decide who receives them. A review report comes with a `.sha256` file so that you can check the report was not altered.

## Deleting data

Delete the project file to remove scan data. Remove settings by deleting `%APPDATA%\nexora-scan` or by uninstalling the Microsoft Store version (uninstalling does not remove your projects in Documents).

## Your responsibility

Scan only networks you have the owner's permission to scan. At the first scan of a visit the program asks you to confirm that permission and records it in the project.

## Contact

Send privacy questions to the publisher at the address given in the Microsoft Store listing.
