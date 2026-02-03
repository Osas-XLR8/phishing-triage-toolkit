# phishing-triage-toolkit

A small Python tool to triage suspicious emails using:
- raw headers (paste into a .txt file)
- body text (paste into a .txt file)

It extracts URLs/domains and flags common phishing indicators (Reply-To mismatch, suspicious TLDs, urgency language).

## Run
python triage_phishing.py --headers samples\headers.txt --body samples\body.txt --outdir reports

## Output
- reports\report.md (verdict + findings + next steps)

## Notes
This is intentionally lightweight heuristics for portfolio/demo use (not a full email security gateway).
