import numpy as np
import pandas as pd

from train import load_and_preprocess


def test_load_and_preprocess_shapes(tmp_path):
    csv_path = tmp_path / "sample.csv"
    pd.DataFrame(
        {
            "Flow Duration": [1, 2],
            "Total Fwd Packets": [10, 12],
            "Total Backward Packets": [5, 4],
            "Flow Bytes/s": [100, 120],
            "Flow Packets/s": [2, 3],
            "Protocol": ["TCP", "UDP"],
            "Destination Port": [80, 443],
            "Label": ["BENIGN", "ATTACK"],
        }
    ).to_csv(csv_path, index=False)

    x, y, _ = load_and_preprocess(str(csv_path))
    assert x.shape == (2, 7)
    assert y.shape == (2,)
    assert np.all(y >= 0)
