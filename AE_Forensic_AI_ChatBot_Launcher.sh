# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================



#!/bin/bash

echo "Checking for config.txt..."

if [ -f "config.txt" ]; then
    echo "config.txt found."
    echo "Starting Streamlit service..."
    python3 -m streamlit run AE_Forensic_AI_ChatBot.py --server.maxUploadSize=1024
else
    echo "config.txt NOT found."
    echo "Installing required packages first..."
    
    # Added 'plotly' to the list of packages to install
    python3 -m pip install --upgrade langchain langchain-community langchain-ollama langchain-huggingface sentence-transformers chromadb pandas streamlit psutil pynvml evtx watchdog plotly python-magic chardet
    python3 -m pip install evtx

    echo "Starting Streamlit service..."
    python3 -m streamlit run AE_Forensic_AI_ChatBot.py --server.maxUploadSize=1024
fi