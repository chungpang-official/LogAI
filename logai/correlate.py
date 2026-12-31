"""Step 3: group per-AP incidents and merge only exactly overlapping AP windows."""
import pandas as pd
import config

COLUMNS = ["incident", "start", "end", "devices", "windows", "max_score"]

def main():
    win = pd.read_csv(f"{config.OUT_DIR}/windows.csv", parse_dates=["start"])
    bad = win[win["anomaly"]].sort_values("start").copy()
    size = pd.Timedelta(config.WINDOW)
    gap = pd.Timedelta(minutes=config.INCIDENT_GAP_MIN)
    episodes = []
    for device, group in bad.groupby("device"):
        current = None
        for row in group.sort_values("start").itertuples():
            end = row.start + size
            if current is None or row.start - current["end"] > gap:
                current = {
                    "device": device,
                    "start": row.start,
                    "end": end,
                    "starts": {row.start},
                    "windows": 1,
                    "max_score": row.score,
                }
                episodes.append(current)
            else:
                current["end"] = max(current["end"], end)
                current["starts"].add(row.start)
                current["windows"] += 1
                current["max_score"] = max(current["max_score"], row.score)

    overlapping_pairs = set()
    try:
        overlaps = pd.read_csv(f"{config.OUT_DIR}/ap_overlap.csv")
        for row in overlaps[overlaps["overlaps"].astype(str).str.lower() == "true"].itertuples():
            overlapping_pairs.add(frozenset((row.device_a, row.device_b)))
    except FileNotFoundError:
        pass

    parents = list(range(len(episodes)))

    def find(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def union(left, right):
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parents[right_root] = left_root

    for left_index, left in enumerate(episodes):
        for right_index in range(left_index + 1, len(episodes)):
            right = episodes[right_index]
            if left["device"] == right["device"]:
                continue
            if frozenset((left["device"], right["device"])) not in overlapping_pairs:
                continue
            if left["starts"].intersection(right["starts"]):
                union(left_index, right_index)

    groups = {}
    for index, episode in enumerate(episodes):
        groups.setdefault(find(index), []).append(episode)
    rows = []
    for group in groups.values():
        rows.append([
            min(item["start"] for item in group),
            max(item["end"] for item in group),
            ";".join(sorted({item["device"] for item in group})),
            sum(item["windows"] for item in group),
            round(max(item["max_score"] for item in group), 3),
        ])
    rows.sort(key=lambda row: row[0])
    rows = [[index, *row] for index, row in enumerate(rows, 1)]

    pd.DataFrame(rows, columns=COLUMNS).to_csv(f"{config.OUT_DIR}/incidents.csv", index=False)
    cross_ap = sum(";" in row[3] for row in rows)
    print(f"{len(rows)} incidents ({cross_ap} time-coincident across APs)")

if __name__ == "__main__":
    main()
