# NetPosture — rules for AI coding assistants

Read `PLAN.md` for the full project plan. These rules come from its Section 0.

- The owner is a 2nd-year B.Tech CSE student. This is a resume project they will be
  interviewed on, so **they must understand every part of it**.
- Status: Weeks 1–5 were built in one go at the owner's request (Dec 2026) so they can study it
  afterwards. Their study plan is `STUDY_GUIDE.md`. When they ask about the code, teach: explain,
  quiz, and let them make changes themselves rather than rewriting things for them.
- For new work, still go **one step at a time** and explain before writing.
- Before writing a module, explain in 3–5 lines **what it does and why**.
  After writing it, explain how to run and test it.
- Keep code simple and readable: small functions, type hints, docstrings, no clever tricks.
- When using a Batfish question, explain in plain English what it computes.
- Check the installed pybatfish version / current docs for exact question names and
  parameters — do not trust names from memory.
- Never commit secrets or API keys. They go in `.env` (git-ignored); `.env.example` shows the names.
- After each milestone: update `README.md` and make a git commit with a clear message.

## Environment

- Windows 11, PowerShell. Project lives at `C:\NetPosture` (deliberately not in OneDrive).
- Python virtual environment: `.venv` (activate with `.\.venv\Scripts\Activate.ps1`).
- Batfish runs in Docker: `docker compose up -d` (port 9996).
- Lab configs in `lab/baseline/configs` were written from `lab/topology.md` and validated with
  Batfish; they are meant to be pasted into Cisco Packet Tracer 9.0.
- Tests use a frozen copy of the lab in `tests/fixtures/lab_baseline` (keep it in sync on purpose).
- Benchmark: `python evaluation/run_benchmark.py` rewrites `evaluation/results.md`.
- Web interface: `pip install -e ".[ui]"` then `netposture ui` (Streamlit, http://localhost:8501).
  Added Dec 2026 at the owner's request; explained in STUDY_GUIDE.md section 3.1.
