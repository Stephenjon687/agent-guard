---
title: Agent Guard
emoji: 🛡️
colorFrom: indigo
colorTo: purple
sdk: docker
app_port: 7860
pinned: true
license: mit
short_description: ML prompt-injection detector + policy firewall for AI agents
tags:
  - prompt-injection
  - security
  - text-classification
  - llm-security
  - scikit-learn
---

# Agent Guard: live demo

AI coding assistants read web pages, files and command output, and an attacker can hide instructions in any of
them (prompt injection). Agent Guard defends in two layers:

1. **ML spots the attack.** A TF-IDF + logistic-regression detector, trained on four public datasets, scores
   everything the AI reads. A flag puts the session into lockdown.
2. **Rules limit the damage.** A policy engine checks every tool call before it runs. It blocks secrets from
   leaving, and in lockdown it holds every network request for a human.

**Try it:** paste any text and watch each stage: the clean-up that undoes disguises, per-chunk scores, the
words that drove the score, the verdict, and then what a hijacked AI would try next, decided by the rules with
and without the ML layer.

This demo is read-only and runs on a fake project. The real tool runs locally as a Claude Code hook.
