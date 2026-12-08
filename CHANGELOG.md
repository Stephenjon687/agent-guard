# Changelog

## 2026-12-08

### Detector (model 1.1)
- Retrained with 1,400 new examples: hidden or indirect attacks, plus harmless look-alikes.
- Catches more hidden attacks: 43% → 50% on a public benchmark (BIPIA), with fewer false alarms (7% → 5.5%).
- The hook now scores only what a tool returned, not file paths or other details around it.

### Lockdown
- Flags scoring 0.68 to 0.90 only warn. Only 0.90 and above lock the session.
- Lockdown ends on its own after 15 minutes. Both numbers can be changed in `config.toml`
  (`lockdown_score`, `lockdown_minutes`).
- The dashboard shows when a lockdown will end.
- Paste your token once and the session releases. After that, release is one click.

### Fewer false blocks
- The tamper rule no longer blocks work in a copy of the repo. Your token, your config and the installed package
  are still protected.
- The Claude app's own replies are no longer scanned.

### Unchanged
- Only you can release a lockdown, the AI still can't read your token, and everything is blocked if the server
  goes down.
