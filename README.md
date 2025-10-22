# PowerShell Scripts

Welcome to the repository! This collection contains various PowerShell scripts developed to assist with Microsoft 365 administration, security operations, and automation tasks. These scripts are designed to streamline common workflows, enhance threat response capabilities, and support compliance efforts across Exchange Online and other Microsoft services.

## 📂 Repository Contents

### 🔐 ExchangeOnline-PhishingEmailRemover
A script to detect and purge phishing or malicious emails across Microsoft 365 mailboxes using Compliance Search and Purge actions via Exchange Online and Microsoft Purview.

- **Features:**
  - Connects to Exchange Online and Microsoft Purview Compliance Center
  - Creates and runs a compliance search
  - Displays results and optionally purges malicious emails
  - Supports hard delete purge type

## 🛠️ Requirements

- PowerShell 5.1 or later
- ExchangeOnlineManagement module
- Appropriate Microsoft 365 permissions (e.g., Compliance Admin or Security Admin roles)
