@echo off
setlocal ENABLEDELAYEDEXPANSION

echo Checking for config.txt...

REM --- Check for config.txt in the current directory ---
if exist "config.txt" (
    echo config.txt found.
    echo Starting Streamlit service...
    REM Using python -m guarantees we use the active Python environment
    start "" python -m streamlit run AE_Forensic_AI_ChatBot.py --server.maxUploadSize=1024
    goto :EOF
) else (
    echo config.txt NOT found.
    echo Installing required packages first...
    
    REM Fixed the missing space and added python -m to force the correct environment
    python -m pip install --upgrade langchain langchain-community langchain-ollama langchain-huggingface sentence-transformers chromadb pandas streamlit psutil pynvml evtx watchdog
	python -m pip install evtx

    echo Starting Streamlit service...
    start "" python -m streamlit run AE_Forensic_AI_ChatBot.py --server.maxUploadSize=1024
    goto :EOF
)