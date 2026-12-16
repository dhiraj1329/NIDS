"""Summarize CSV data without treating supplied labels as rule alerts."""
from collections import Counter
from io import BytesIO
import pandas as pd
from .packet_analyzer import csv_info, FIELDS
from .ml_schema import layout, read_frame, KDD_FEATURES


def profile(raw):
    _, _, headerless, _ = layout(raw)
    encoding, sep, keys = csv_info(raw)
    if headerless or {k.replace("_","") for k in KDD_FEATURES} <= set(keys):
        frame = read_frame(raw)
        if "label" in frame:
            mask = frame["label"].eq(1)
            total = int(mask.sum())
        else:
            mask = pd.Series(False,index=frame.index)
            total = 0
        selected = frame[mask].head(100)
        suspicious = [{"CSV row":int(i)+frame.attrs.get("csv_row_offset",2),
                       "Evidence source":"Dataset label",**row.to_dict()} for i,row in selected.iterrows()]
        metrics = {"CSV rows":len(frame),"Columns":frame.attrs.get("source_columns",len(frame.columns))}
        if "label" in frame:
            metrics.update({"Suspicious labeled flows":total, "Normal flows":len(frame)-total,
                            "Attack-labeled flows":total})
        category = "attack_cat" if "attack_cat" in frame else "label" if "label" in frame else None
        return dict(format="KDD / NSL-KDD",metrics=metrics,suspicious_preview=suspicious,
                    categories={} if category is None else {str(k):int(v) for k,v in frame[category].value_counts().items()},
                    protocols={str(k):int(v) for k,v in frame["protocol_type"].value_counts().items()}), frame.head(100).to_dict("records")
    if set(FIELDS).issubset(keys):
        return None
    unsw = {"spkts","dpkts","protocol","attackcat","label","dur"} <= set(keys)
    categories, protocols = Counter(), Counter()
    count = packets = 0
    preview, suspicious = [], []
    suspicious_total = 0
    for chunk in pd.read_csv(BytesIO(raw), encoding=encoding, sep=sep, chunksize=10000,
                             dtype=str, keep_default_na=False):
        if chunk.empty:
            continue
        if len(chunk.columns)!=len(keys) or not isinstance(chunk.index,pd.RangeIndex):
            raise ValueError("Check CSV field counts.")
        if not preview:
            preview = chunk.head(100).to_dict("records")
        count += len(chunk)

        def column(key):
            return chunk.iloc[:,keys.index(key)].str.strip()

        label_key = next((k for k in ("attackcat","attackcategory","label","class") if k in keys), None)
        if label_key:
            labels = column(label_key).str.casefold()
            mask = ~labels.isin(["normal","benign","0","0.0","false","","unknown","nan"])
            if unsw:
                mask = mask | column("label").eq("1")
            suspicious_total += int(mask.sum())
            if len(suspicious) < 100:
                selected = chunk.loc[mask].head(100-len(suspicious))
                for index, row in selected.iterrows():
                    suspicious.append({"CSV row": int(index)+2, "Evidence source": "Dataset label", **row.to_dict()})

        if unsw:
            for key in ("spkts","dpkts"):
                values = pd.to_numeric(column(key), errors="coerce")
                if not (values.between(0, 4294967295) & (values % 1 == 0)).all():
                    raise ValueError("Invalid flow packet count.")
                packets += int(values.sum())
        for options, target in [(("protocol",), protocols),
                                (("attackcat","attackcategory","label","class"), categories)]:
            key = next((k for k in options if k in keys),None)
            if key:
                values = column(key).str.slice(0,64).replace("", "Unknown")
                for value,n in values.value_counts().items():
                    target[value if value in target or len(target)<1000 else "Other values"] += int(n)
    if not count:
        raise ValueError("CSV has no data rows.")
    metrics = {"CSV rows":count, "Columns":len(keys)}
    if label_key:
        metrics["Suspicious labeled flows"] = suspicious_total
    if unsw:
        metrics.update({"Flow packets":packets,"Normal flows":categories["Normal"],
                        "Attack-labeled flows":count-categories["Normal"]-categories["Unknown"]})
    return dict(format="UNSW-NB15" if unsw else "CSV overview", metrics=metrics,
                suspicious_preview=suspicious, categories=dict(categories.most_common()), protocols=dict(protocols.most_common())), preview
