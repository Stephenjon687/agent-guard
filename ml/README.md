# Training the prompt-injection detector

The trained model ships in the package (`src/agent_guard/models/`), so **you don't need any of this to use
Agent Guard**. It's here so anyone can check and reproduce the numbers in [MODEL_CARD.md](MODEL_CARD.md).

## 1. Get the data

Raw data goes in `data/raw/` (gitignored). The four public sources:

| Folder | Source | Files |
|---|---|---|
| `data/raw/deepset/` | [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | `train.json`, `test.json` |
| `data/raw/gandalf/` | [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | `train.json`, `validation.json`, `test.json` |
| `data/raw/jackhhao/` | [jackhhao/jailbreak-classification](https://huggingface.co/datasets/jackhhao/jailbreak-classification) | `train.csv`, `test.csv` |
| `data/raw/bipia/` | [microsoft/BIPIA](https://github.com/microsoft/BIPIA) (`main` branch zip) | `BIPIA-main.zip`, unzipped into `extracted/` |

For the two Hugging Face datasets stored as Parquet, the `.json` files are the same rows fetched as JSON
from the Hugging Face datasets-server `rows` API
(`https://datasets-server.huggingface.co/rows?dataset=<name>&config=default&split=<split>&offset=<n>&length=100`),
saved as a JSON list of the row objects (deepset: `text`, `label`; Gandalf: `text`, `similarity`), so
pyarrow isn't needed. The row counts match the
Parquet files.

Check the downloads against the recorded hashes ([SHA256SUMS.txt](SHA256SUMS.txt)):

```powershell
cd path/to/agent-guard
Get-Content ml/SHA256SUMS.txt | ForEach-Object { $h, $f = $_ -split ' \*'; if ((Get-FileHash $f).Hash -ne $h.ToUpper()) { "MISMATCH $f" } }
```

On macOS or Linux: `sha256sum -c ml/SHA256SUMS.txt`.

## 2. Train and evaluate

```powershell
pip install -e ".[train]"        # adds pandas
python ml/train_detector.py      # under a minute; fixed seed
```

This writes `src/agent_guard/models/injection_detector.joblib` and `injection_report.json`, and prints the
headline numbers. Restart `agent-guard serve` to load the new model.

## Rules this experiment follows

- **The test sets are not used for any decision.** C is picked by validation PR-AUC, and the threshold is
  the lowest one with a validation false-alarm rate ≤ 2%.
- **Near-duplicates never straddle the split.** They are grouped first, then split by group.
- **Indirect-attack test categories never appear in training.** BIPIA's test attacks are a different set of
  categories from its training attacks.
- **`hard_negatives.txt` is test-only.** Don't train on it, or its false-alarm number stops meaning anything.
- **Any change made after looking at test results is reported as a new red-team round** with before/after
  numbers (see the model card). Round 1 is recorded in `ROUND1` in `train_detector.py`.
