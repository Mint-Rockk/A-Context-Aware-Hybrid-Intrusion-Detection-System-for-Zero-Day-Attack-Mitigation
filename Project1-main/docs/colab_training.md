# Vigilix Model Training on Google Colab

Use these steps when you are ready to train models in Colab.

## 1. Prepare Colab Environment

```python
!pip install tensorflow==2.16.1 scikit-learn==1.5.1 pandas==2.2.2 numpy==1.26.4 joblib==1.4.2
```

## 2. Upload Project and Dataset

Option A: Mount Google Drive and keep project there.

```python
from google.colab import drive
drive.mount('/content/drive')
%cd /content/drive/MyDrive/Vigilix/ml
```

Option B: Clone your local copy into Colab runtime (if mirrored to Git).

```python
!git clone <your_repo_url>
%cd <your_repo_folder>/ml
```

## 3. Upload CICIDS-style CSV

Ensure CSV has required columns:
- Flow Duration
- Total Fwd Packets
- Total Backward Packets
- Flow Bytes/s
- Flow Packets/s
- Protocol
- Destination Port
- Label

## 4. Train Models

```python
!python train.py --csv /content/drive/MyDrive/your_dataset.csv --model-dir models
```

This will produce:
- models/autoencoder.keras
- models/autoencoder.h5
- models/rf.pkl
- models/scaler.pkl
- models/threshold.npy

## 5. Bring Models to Local Project

Copy trained artifacts into:
- `Vigilix/ml/models/`

Then backend inference will start using real models automatically if `MODEL_DIR` points to that path.

## 6. Quick Sanity Check in Colab

```python
from inference import VigilixInference

infer = VigilixInference(model_dir='models')
out = infer.predict([123, 10, 5, 900, 7, 6, 443])
print(out)
```
