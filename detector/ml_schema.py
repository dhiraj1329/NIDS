"""CSV layouts for supported flow benchmarks, including headerless KDD files."""
import csv
import io
import re
import pandas as pd
from .packet_analyzer import validate

KDD_FEATURES = '''duration protocol_type service flag src_bytes dst_bytes land wrong_fragment
urgent hot num_failed_logins logged_in num_compromised root_shell su_attempted num_root
num_file_creations num_shells num_access_files num_outbound_cmds is_host_login is_guest_login
count srv_count serror_rate srv_serror_rate rerror_rate srv_rerror_rate same_srv_rate
diff_srv_rate srv_diff_host_rate dst_host_count dst_host_srv_count dst_host_same_srv_rate
dst_host_diff_srv_rate dst_host_same_src_port_rate dst_host_srv_diff_host_rate
dst_host_serror_rate dst_host_srv_serror_rate dst_host_rerror_rate dst_host_srv_rerror_rate'''.split()
KDD_CATEGORICAL = ['protocol_type', 'service', 'flag']


def layout(raw):
    validate(raw)
    encoding = 'utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig'
    first = io.TextIOWrapper(io.BytesIO(raw), encoding=encoding).readline(65537)
    if not first.strip() or len(first)>65536 or '\x00' in first:
        raise ValueError('Expected CSV text with a valid first row.')
    separator = max([',',';','\t','|'],key=first.count)
    row = next(csv.reader([first],delimiter=separator,strict=True))
    if len(row)>1024:
        raise ValueError('Maximum 1,024 CSV columns.')
    headerless = False
    if len(row) in (41,42,43) and row[1].strip().lower() in ('tcp','udp','icmp'):
        try:
            float(row[0])
            headerless = True
        except ValueError:
            pass
    names = None
    if headerless:
        names = KDD_FEATURES + (['label'] if len(row)>41 else []) + (['difficulty'] if len(row)>42 else [])
    return encoding,separator,headerless,names


def read_frame(raw):
    encoding,separator,headerless,names = layout(raw)
    frame = pd.read_csv(io.BytesIO(raw), encoding=encoding,sep=separator,
                        header=None if headerless else 0,names=names,low_memory=False)
    frame.columns = [re.sub(r'[\s-]+','_',str(c).strip().lower()) for c in frame.columns]
    if frame.columns.duplicated().any() or frame.empty or not isinstance(frame.index,pd.RangeIndex):
        raise ValueError('CSV must have unique columns, consistent field counts and data rows.')
    frame.attrs['source_columns'] = len(frame.columns)
    frame.attrs['csv_row_offset'] = 1 if headerless else 2
    if set(KDD_FEATURES) <= set(frame):
        target = next((c for c in ('label','class','attack','attack_type','attack_cat') if c in frame),None)
        if target:
            values = frame[target].fillna('').astype(str).str.strip().str.lower().str.rstrip('.')
            if values.isin(['0','1','0.0','1.0']).all():
                frame['label'] = pd.to_numeric(values).astype(int)
            else:
                if values.isin(['','nan','unknown']).any():
                    raise ValueError('KDD labels contain missing values.')
                frame['attack_cat'] = values.where(values!='normal','Normal')
                frame['label'] = (values!='normal').astype(int)
    return frame
