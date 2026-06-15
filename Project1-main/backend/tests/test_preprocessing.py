import pandas as pd

from app.preprocessing import preprocess_dataset


def test_preprocess_dataset_success():
    df = pd.DataFrame(
        {
            "Flow Duration": [1, 2, 2],
            "Total Fwd Packets": [10, 20, 20],
            "Total Backward Packets": [5, 6, 6],
            "Flow Bytes/s": [100, 200, 200],
            "Flow Packets/s": [1, 2, 2],
            "Protocol": ["TCP", "UDP", "UDP"],
            "Destination Port": [80, 443, 443],
            "Label": ["BENIGN", "ATTACK", "ATTACK"],
        }
    )

    clean, _ = preprocess_dataset(df)
    assert not clean.empty
    assert clean.shape[0] == 2
    assert "Label" in clean.columns
