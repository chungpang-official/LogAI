"""Step 2: find unusual time windows per device with Isolation Forest -> out/windows.csv"""
import pandas as pd
from sklearn.ensemble import IsolationForest
import config

def main():
    df = pd.read_csv(
        f"{config.OUT_DIR}/events.csv",
        usecols=["time", "device", "bad", "template", "clock_suspect"],
        parse_dates=["time"],
    )
    suspect_count = int(df["clock_suspect"].fillna(0).astype(bool).sum())
    df = df[~df["clock_suspect"].fillna(0).astype(bool)].copy()
    df["start"] = df["time"].dt.floor(config.WINDOW)
    win = df.groupby(["device", "start"]).agg(
        total=("template", "size"), bad=("bad", "sum"),
        unique=("template", "nunique")).reset_index()
    win["rare"] = 0
    win["score"] = 0.0
    win["anomaly"] = False

    for device, indices in win.groupby("device").groups.items():
        device_rows = df[df["device"] == device]
        counts = device_rows["template"].value_counts()
        rare_templates = counts[counts <= max(2, len(device_rows) * 0.0001)].index
        rare_by_start = (
            device_rows.assign(rare=device_rows["template"].isin(rare_templates))
            .groupby("start")["rare"].sum()
        )
        win.loc[indices, "rare"] = win.loc[indices, "start"].map(rare_by_start).fillna(0).astype(int).values

        group = win.loc[indices]
        if len(group) < 2:
            continue
        features = group[["total", "bad", "unique", "rare"]]
        model = IsolationForest(contamination=config.CONTAMINATION, random_state=42).fit(features)
        win.loc[indices, "score"] = -model.score_samples(features)
        # Quiet windows can be unusual too; only keep windows with bad or rare lines.
        predicted = model.predict(features) == -1
        eligible = (group["bad"] + group["rare"]) > 0
        win.loc[indices, "anomaly"] = predicted & eligible

    win.to_csv(f"{config.OUT_DIR}/windows.csv", index=False)
    print(
        f"{int(win['anomaly'].sum())} unusual windows out of {len(win)} "
        f"({suspect_count} clock-suspect events excluded)"
    )

if __name__ == "__main__":
    main()
