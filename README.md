# 🔎 AE_Forensic_AI 

> **An Enterprise-Grade, AI-Powered Digital Forensics & Incident Response (DFIR) Pipeline**

AE_Forensic_AI is an advanced, fully localized forensic analysis tool built to ingest, correlate, and analyze massive volumes of system and network logs. By leveraging Local Large Language Models (LLMs) and Retrieval-Augmented Generation (RAG), it acts as an autonomous Tier-3 DFIR analyst, automatically mapping attack lifecycles and generating deterministic, highly detailed forensic reports without ever sending sensitive log data to the cloud.

Developed by **Arzan Elchidana** | ✉️ aelchi91@gmail.com

---
<br>

## ✨ Key Features
<br>

* **🔒 100% Local & Secure (Zero Cloud):** Powered by Ollama, ensuring highly sensitive EVTX and CSV log files never leave your machine.
* **🧠 Hierarchical Data Compression:** Overcomes standard LLM context limits. Intelligently compresses massive log datasets in batches, ensuring zero data loss—from initial access to final exfiltration.
* **🎯 Deterministic Reporting:** Tuned with a `0.0` temperature and strict probability filters (`top_p`, `top_k`) to eliminate AI hallucinations. Generates rigid, fact-based forensic reports that are 100% repeatable.
* **💬 Forensic Q&A Chatbot (RAG):** Features an interactive chat interface allowing analysts to interrogate the ChromaDB vector store directly to trace specific IPs, hashes, or lateral movement patterns with cited evidence.
* **📂 Cross-Platform Bulk Ingestion:** Custom OS-aware folder pickers (`osascript`, `zenity`, `tkinter`) for seamless multi-file analysis across macOS, Linux, and Windows.
* **🛡️ Built-in Authentication Gatekeeper:** UI-level hash-based password protection to restrict unauthorized access to the application.

---
<br>


## 🏗️ System Architecture
<br>

```mermaid
graph TD
    A[Raw Logs <br> EVTX as CSV] --> B(Pandas Pre-Filter)
    B -->|Extract Event IDs <br> 4624, 1102, 4688, etc.| C{LangChain Chunker}
    C --> D[(Local ChromaDB <br> Vector Store)]
    D --> E(Map-Reduce <br> Triage Prompt)
    E -->|Hierarchical <br> Reduction| F[Master DFIR Prompt <br> 32k Context Window]
    F --> G[📝 Final Multi-Page <br> Incident Report]
    
    D -.->|Retrieval Augmented Generation| H[💬 Q&A Chatbot]
    User -.->|Query| H
```
---
<br>

## 💻 System Requirements
<br>
This application is optimized for high-performance computing hardware (e.g., Apple Silicon M-Series, Dedicated Nvidia GPUs) to support massive LLM context windows.

* **Memory**: 24GB+ Unified Memory / RAM recommended for bulk log ingestion.
* **AI Engine**: Ollama must be installed and running locally.
* **Environment**: Python 3.10+
---
<br>

## 🚀 Installation & Setup
1. Clone the repository (Authorized Personnel Only):

```
git clone [https://github.com/YourUsername/AE_Forensic_AI.git](https://github.com/YourUsername/AE_Forensic_AI.git)
cd AE_Forensic_AI
```
2. Install dependencies:
It is highly recommended to deploy this inside a Python virtual environment.

```
pip install -r requirements.txt
```

3. Configure Ollama:
Ensure the Ollama service is running in the background. Pull the foundational model you intend to use for forensic analysis (e.g., Llama 3, Mistral, or a custom finetuned model):
```
ollama run llama3
```
4. Set up Authorization:
By default, the application UI is locked. Open `AE_Forensic_AI_ChatBot.py` and modify the Authentication Gatekeeper block to use your preferred secure hash or Streamlit `secrets.toml` configuration to grant yourself access.
---
<br>

## 🖥️ Usage Guide
<br>

1. Launch the Application using the provided scripts `AE_Forensic_AI_ChatBot_Launcher.sh` (`Mac`/`Linux`) or  `AE_Forensic_AI_ChatBot_Launcher.bat` (`Windows`).

2. Authenticate & Ingest: Enter your secure authorization key to unlock the UI. Select individual `.csv` / `.evtx` files or select an entire directory for bulk cross-correlation.

3. Analyze: Click "Start Analysis". The pipeline will extract critical events, build the localized temporal vector database (`chromadb_storage`), and generate the comprehensive master report.

4. Interrogate: Switch to the Forensic Q&A Chat tab to interrogate the raw evidence. Ask the AI to identify initial footholds, list lateral movement targets, or extract specific encoded payloads.

5. Secure Reset: Click "New Analysis" to safely wipe the active vector store from your hard drive, clearing the session memory and resetting the environment for the next case.
---
<br>

## ⚖️ License & Intellectual Property
<br>
Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.

This software and associated documentation files (the "Software") are proprietary and confidential. Unauthorized copying, distribution, modification, public display, or use of this Software, via any medium, is strictly prohibited.

This repository is strictly private. Viewing access does not constitute permission to copy, execute, or distribute this codebase for personal, academic, or commercial use. See the `LICENSE` file for full legal restrictions.
