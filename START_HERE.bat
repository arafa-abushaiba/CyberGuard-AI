@echo off
cd /d "%~dp0"
start "" cmd /c "python -m uvicorn backend.main:app --port 8000"
timeout /t 2 >nul
start "" http://localhost:8501
python -m streamlit run frontend/app.py