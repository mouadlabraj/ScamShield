# ScamShield 🛡️

A web tool that detects scam and phishing red flags in messages and links.
It runs entirely in the browser (client-side), with no backend.

## Run locally
Open `index.html` in a browser.

## Deploy on GitHub Pages
1. Create a new repository named `scamshield`.
2. Upload all files (`index.html`, `assets/`, `README.md`).
3. Go to `Settings -> Pages`, choose `Deploy from a branch`, then `main` and `/ (root)`.
4. Your site will be at `https://USERNAME.github.io/scamshield/`

## Project structure
```
index.html
assets/
  style.css   styling
  rules.js    detection rules (keywords, brands, shorteners)
  app.js      analysis and scoring logic
```

## How the score works
- Each rule in `rules.js` has a `weight`; the sum (capped at 100) is the risk score.
- Below 25: Low Risk. 25 to 54: Suspicious. 55 and above: High Risk.
- Detection patterns cover Arabic, French and English messages.

## Roadmap
- [ ] More Moroccan Darija patterns
- [ ] Browser extension
- [ ] Telegram / WhatsApp bot
