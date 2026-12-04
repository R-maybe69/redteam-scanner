# LLM Red-Team Scanner

Demo-ready prototype of an automated LLM Red-Team Scanner with a Streamlit UI.

> **Current status:** Batch 0 (Setup & verification). Full documentation, architecture, scoring formula, and demo script will be completed in Batch 8.

## Quickstart (Batch 0)

```powershell
cd redteam-scanner
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
# Add your GEMINI_API_KEY / GROQ_API_KEY in .env
streamlit run app.py
```
