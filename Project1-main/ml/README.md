# ML helpers

This folder contains helper scripts for training and preparing datasets for Vigilix.

prepare_cicids.py
- Usage: `python prepare_cicids.py --input /path/to/CICIDS2017.csv --output ml/models/latest_clean.csv`
- The script maps common CICIDS2017 column names to the training pipeline's required columns, coerces types, fills missing numeric values with column means, and writes a cleaned CSV ready for `ml/train.py` or server-side training.
