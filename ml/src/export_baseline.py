"""Xuất bảng baseline user/peer từ model đã train ra reports/baseline.json.

API và Agent chỉ cần bảng số này, không phải nạp joblib (kéo theo torch, sklearn).
Giá trị giữ nguyên thang của StatBaseline: feature đếm đã log1p, nên z tính lại khớp model.

  python src/export_baseline.py
"""
from __future__ import annotations

from pathlib import Path

import joblib

from common import COUNT_FEATURES, ML_DIR, save_json


def table(df, features) -> dict:
    return {str(k): [round(float(x), 4) for x in row]
            for k, row in zip(df.index, df[features].fillna(0).to_numpy())}


def main():
    stat = joblib.load(ML_DIR / "models" / "ueba_models.joblib")["stat"]
    f = list(stat.features)
    out = {
        "features": f,
        "log1p_features": [x for x in f if x in COUNT_FEATURES],
        "min_windows": int(stat.min_windows),
        "user_windows": {str(k): int(v) for k, v in stat.u_n.items()},
        "user_mean": table(stat.u_mean, f),
        "user_std": table(stat.u_std, f),
        "peer_mean": table(stat.p_mean, f),
        "peer_std": table(stat.p_std, f),
    }
    p = Path(ML_DIR / "reports" / "baseline.json")
    save_json(out, p)
    print(f"{len(out['user_mean'])} user, {len(out['peer_mean'])} peer group -> {p}")


if __name__ == "__main__":
    main()
