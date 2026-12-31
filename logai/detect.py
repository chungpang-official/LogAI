"""Step 2: find unusual time windows per device with Isolation Forest -> out/windows.csv"""
import pandas as pd
from sklearn.ensemble import IsolationForest
import config

def main():
    df = pd.read_csv(f"{config.OUT_DIR}/events.csv", usecols=["time", "device", "bad", "template"], parse_dates=["time"])
    counts = df["template"].value_counts()
    df["rare"] = df["template"].map(counts) <= max(2, len(df) * 0.0001)
    df["start"] = df["time"].dt.floor(config.WINDOW)
    win = df.groupby(["device", "start"]).agg(
        total=("template", "size"), bad=("bad", "sum"),
        unique=("template", "nunique"), rare=("rare", "sum")).reset_index()
    features = win[["total", "bad", "unique", "rare"]]
    model = IsolationForest(contamination=config.CONTAMINATION, random_state=42).fit(features)
    win["score"] = -model.score_samples(features)  # higher = more unusual
    # Quiet windows can be "unusual" too, so only keep those containing bad or rare lines
    win["anomaly"] = (model.predict(features) == -1) & ((win["bad"] + win["rare"]) > 0)
    win.to_csv(f"{config.OUT_DIR}/windows.csv", index=False)
    print(f"{int(win['anomaly'].sum())} unusual windows out of {len(win)}")

if __name__ == "__main__":
    main()
