"""Step 3: merge unusual windows that are close in time (across APs) -> out/incidents.csv"""
import pandas as pd
import config

COLUMNS = ["incident", "start", "end", "devices", "windows", "max_score"]

def main():
    win = pd.read_csv(f"{config.OUT_DIR}/windows.csv", parse_dates=["start"])
    bad = win[win["anomaly"]].sort_values("start").copy()
    size = pd.Timedelta(config.WINDOW)
    gap = pd.Timedelta(minutes=config.INCIDENT_GAP_MIN)
    rows = []
    if not bad.empty:
        bad["end"] = bad["start"] + size
        new = bad["start"] - bad["end"].cummax().shift() > gap
        for i, (_, g) in enumerate(bad.groupby(new.cumsum()), 1):
            rows.append([i, g["start"].min(), g["end"].max(), ";".join(sorted(g["device"].unique())),
                         len(g), round(g["score"].max(), 3)])
    pd.DataFrame(rows, columns=COLUMNS).to_csv(f"{config.OUT_DIR}/incidents.csv", index=False)
    print(f"{len(rows)} incidents")

if __name__ == "__main__":
    main()
